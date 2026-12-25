"""Closed core runner for headless Ghidra extraction (`.twdll/extract/`)."""

from __future__ import annotations

import contextlib
import json
import subprocess
import tempfile
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from twdll import database
from twdll._ghidra import (
    ENRICH_PASSES,
    EXTRACT_PASSES,
    MAX_ERROR_SHARE,
    build_injection_report_from_passes,
    collect_program_function_addresses,
    ghidra_temp_dir,
    launch_ghidra_gui,
    open_ghidra_program_copy,
    replace_ghidra_project,
    require_ghidra_toolchain,
    start_ghidra,
)
from twdll.domain import (
    BINARY_SPECS,
    Address,
    BinaryName,
    ExtractMeta,
    ExtractPassName,
    ExtractResult,
    ExtractTargetResult,
    OpenGhidraResult,
    PassStats,
    ProgressCallback,
    WorkspaceContext,
    emit_step,
    format_provenance_warning,
    is_analyze_project_ready,
    is_extract_ghidra_meta_valid,
    noop_progress,
    read_analyze_timestamp,
    read_analyze_timestamp_raw,
    read_ghidra_version,
    read_twdll_rev,
    require_file_sha256,
    resolve_dwarf_exporter,
    resolve_staged_targets,
    write_json_atomic,
)

__all__ = ["extract", "open_ghidra"]


def _write_extract_ghidra_meta(
    meta_path: Path,
    binary: BinaryName,
    binary_sha256: str,
    analyzed_at: str,
    *,
    ghidra_version: str,
    twdll_rev: str | None,
) -> None:
    payload: dict[str, object] = {
        "binary": binary.value,
        "binary_sha256": binary_sha256,
        "analyzed_at": analyzed_at,
        "ghidra_version": ghidra_version,
    }
    if twdll_rev is not None:
        payload["twdll_rev"] = twdll_rev
    write_json_atomic(meta_path, payload)


def _is_enriched_ghidra_ready(
    ctx: WorkspaceContext,
    binary: BinaryName,
    expected_sha256: str,
    expected_analyzed_at: str | None,
    *,
    expected_ghidra_version: str | None = None,
) -> bool:
    gpr_path = ctx.paths.extract_ghidra_gpr_path(binary)
    rep_dir = ctx.paths.extract_ghidra_rep_dir(binary)
    if not (gpr_path.is_file() and rep_dir.is_dir()):
        return False
    meta_path = ctx.paths.extract_ghidra_meta_path(binary)
    return is_extract_ghidra_meta_valid(
        meta_path,
        binary,
        expected_sha256,
        expected_analyzed_at,
        expected_ghidra_version=expected_ghidra_version,
    )


def _pseudocode_counts(extract_stats: Sequence[PassStats]) -> tuple[int, int, int, int, int]:
    for stats in extract_stats:
        if stats.pass_name == ExtractPassName.PSEUDOCODE.value:
            counts = dict(stats.counts)
            return (
                counts.get("functions_total", 0),
                counts.get("ok", 0),
                counts.get("timeout", 0),
                counts.get("error", 0),
                counts.get("skipped", 0),
            )
    return 0, 0, 0, 0, 0


def _core_functions_count(extract_stats: Sequence[PassStats]) -> int | None:
    for stats in extract_stats:
        if stats.pass_name == ExtractPassName.CORE_TABLES.value:
            return dict(stats.counts).get("functions", 0)
    return None


def _run_dwarf_exporter(
    ctx: WorkspaceContext,
    binary: BinaryName,
    db_path: Path,
    prefix: str,
    on_progress: ProgressCallback,
) -> None:
    exporter = resolve_dwarf_exporter(ctx)
    emit_step(
        on_progress,
        "extract_detail",
        f"{prefix}: exporting DWARF via {exporter.name}...",
    )
    try:
        subprocess.run(
            [str(exporter), str(ctx.paths.staged_binary_path(binary)), str(db_path)],
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        msg = (
            f"DWARF export failed for {binary.value} "
            f"({exporter} exited with code {exc.returncode})."
        )
        raise RuntimeError(msg) from exc
    except OSError as exc:
        msg = f"Failed to run DWARF exporter {exporter} for {binary.value}: {exc}"
        raise RuntimeError(msg) from exc


def _run_enrich_passes(
    program: Any,
    binary: BinaryName,
    dwarf_db_path: Path,
    prefix: str,
    on_progress: ProgressCallback,
) -> list[PassStats]:
    spec = BINARY_SPECS[binary]
    if spec.has_dwarf:
        initial_addrs = collect_program_function_addresses(program)
        if database.count_function_dwarf_overlap(dwarf_db_path, initial_addrs) == 0:
            image_base = Address(int(program.getImageBase().getOffset()))
            msg = (
                f"Zero address overlap between Ghidra functions and DWARF symbols for "
                f"{binary.value} (image_base=0x{int(image_base):x})."
            )
            raise RuntimeError(msg)
    enrich_stats: list[PassStats] = []
    for enrich_fn in ENRICH_PASSES[binary]:
        emit_step(
            on_progress,
            "extract_detail",
            f"{prefix}: {enrich_fn.__name__}...",
        )
        enrich_stats.append(enrich_fn(program, dwarf_db_path))
    return enrich_stats


def _run_program_passes(
    ctx: WorkspaceContext,
    binary: BinaryName,
    staging_path: Path,
    prefix: str,
    on_progress: ProgressCallback,
    max_payload_mb: int = 512,
    decompile_timeout: int = 30,
    save_to: tuple[Path, Path] | None = None,
) -> tuple[Address, int, str | None, tuple[int, int, int, int, int], int | None]:
    spec = BINARY_SPECS[binary]
    staged_path = ctx.paths.staged_binary_path(binary)
    gpr_path = ctx.paths.ghidra_gpr_path(binary)
    rep_dir = ctx.paths.ghidra_rep_dir(binary)
    extract_stats: list[PassStats] = []

    copy_cm = (
        open_ghidra_program_copy(
            gpr_path,
            rep_dir,
            staged_path.name,
            ctx.host_os,
            save_to=save_to,
        )
        if save_to is not None
        else open_ghidra_program_copy(gpr_path, rep_dir, staged_path.name, ctx.host_os)
    )
    with copy_cm as program:
        image_base = Address(int(program.getImageBase().getOffset()))
        pointer_size = int(program.getDefaultPointerSize())
        enrich_stats = _run_enrich_passes(program, binary, staging_path, prefix, on_progress)
        with database.ExtractStagingWriter(staging_path) as writer:
            for extract_fn in EXTRACT_PASSES[binary]:
                extract_stats.append(
                    extract_fn(
                        program,
                        writer,
                        ctx,
                        prefix=prefix,
                        on_progress=on_progress,
                        max_payload_mb=max_payload_mb,
                        decompile_timeout=decompile_timeout,
                    )
                )

    dwarf_report = (
        json.dumps(build_injection_report_from_passes(enrich_stats).to_dict())
        if spec.has_dwarf and enrich_stats
        else None
    )
    return (
        image_base,
        pointer_size,
        dwarf_report,
        _pseudocode_counts(extract_stats),
        _core_functions_count(extract_stats),
    )


def _build_enriched_ghidra_project(
    ctx: WorkspaceContext,
    binary: BinaryName,
    expected_sha256: str,
    prefix: str,
    on_progress: ProgressCallback,
    *,
    ghidra_version: str,
    twdll_rev: str | None,
) -> Path:
    """Create `.twdll/extract/<binary>.gpr`/`.rep` from `.twdll/analyze/` plus `ENRICH_PASSES`."""
    dst_gpr = ctx.paths.extract_ghidra_gpr_path(binary)
    dst_rep = ctx.paths.extract_ghidra_rep_dir(binary)
    src_gpr = ctx.paths.ghidra_gpr_path(binary)
    src_rep = ctx.paths.ghidra_rep_dir(binary)
    spec = BINARY_SPECS[binary]

    if not ENRICH_PASSES[binary]:
        return src_gpr

    meta_path = ctx.paths.analyze_meta_path(binary)
    analyzed_at_raw = read_analyze_timestamp_raw(meta_path)
    if analyzed_at_raw is None:
        msg = f"Missing 'analyzed_at' in {meta_path}; re-run 'twdll analyze {binary.value}'"
        raise RuntimeError(msg)

    extract_meta_path = ctx.paths.extract_ghidra_meta_path(binary)
    existing_db = ctx.paths.extract_db_path(binary)
    staged_path = ctx.paths.staged_binary_path(binary)
    analyzed_at = read_analyze_timestamp(meta_path)
    if database.is_extract_db_complete(
        existing_db,
        expected_sha256,
        min_extracted_at=analyzed_at,
        expected_ghidra_version=ghidra_version,
    ):
        with open_ghidra_program_copy(
            src_gpr,
            src_rep,
            staged_path.name,
            ctx.host_os,
            save_to=(dst_gpr, dst_rep),
        ) as program:
            _run_enrich_passes(program, binary, existing_db, prefix, on_progress)
        _write_extract_ghidra_meta(
            extract_meta_path,
            binary,
            expected_sha256,
            analyzed_at_raw,
            ghidra_version=ghidra_version,
            twdll_rev=twdll_rev,
        )
        return dst_gpr

    with tempfile.TemporaryDirectory(prefix="twdll_dwarf_enrich_") as tmp_str:
        tmp_db = Path(tmp_str) / f"{binary.value}.sqlite"
        database.init_extract_staging_db(tmp_db, spec=spec)
        if spec.has_dwarf:
            _run_dwarf_exporter(ctx, binary, tmp_db, prefix, on_progress)
        with open_ghidra_program_copy(
            src_gpr,
            src_rep,
            staged_path.name,
            ctx.host_os,
            save_to=(dst_gpr, dst_rep),
        ) as program:
            _run_enrich_passes(program, binary, tmp_db, prefix, on_progress)
        _write_extract_ghidra_meta(
            extract_meta_path,
            binary,
            expected_sha256,
            analyzed_at_raw,
            ghidra_version=ghidra_version,
            twdll_rev=twdll_rev,
        )
    return dst_gpr


def _extract_single_binary(
    ctx: WorkspaceContext,
    binary: BinaryName,
    expected_sha256: str,
    progress_pos: tuple[int, int],
    on_progress: ProgressCallback,
    *,
    ghidra_version: str,
    twdll_rev: str | None,
    max_payload_mb: int = 512,
    decompile_timeout: int = 30,
    save_ghidra_project: bool = False,
    analyzed_at: str | None = None,
) -> ExtractTargetResult:
    will_save_project = save_ghidra_project and bool(ENRICH_PASSES[binary])
    if will_save_project and analyzed_at is None:
        meta_path = ctx.paths.analyze_meta_path(binary)
        msg = f"Missing 'analyzed_at' in {meta_path}; re-run 'twdll analyze {binary.value}'"
        raise RuntimeError(msg)

    index, total = progress_pos
    prefix = f"[{index}/{total}] {binary.value}"
    spec = BINARY_SPECS[binary]
    staging_path = ctx.paths.extract_staging_db_path(binary)
    final_path = ctx.paths.extract_db_path(binary)
    dst_gpr = ctx.paths.extract_ghidra_gpr_path(binary)
    dst_rep = ctx.paths.extract_ghidra_rep_dir(binary)

    started = time.monotonic()
    emit_step(on_progress, "extract", f"{prefix}: extracting...", completed=index - 1, total=total)
    try:
        with contextlib.ExitStack() as stack:
            staged_project: tuple[Path, Path] | None = None
            if will_save_project:
                stage_dir = stack.enter_context(ghidra_temp_dir(ctx.host_os))
                staged_project = (stage_dir / dst_gpr.name, stage_dir / dst_rep.name)

            database.init_extract_staging_db(staging_path, spec=spec)
            if spec.has_dwarf:
                _run_dwarf_exporter(ctx, binary, staging_path, prefix, on_progress)

            (
                image_base,
                pointer_size,
                dwarf_report_json,
                counts,
                core_functions_cnt,
            ) = _run_program_passes(
                ctx,
                binary,
                staging_path,
                prefix,
                on_progress,
                max_payload_mb=max_payload_mb,
                decompile_timeout=decompile_timeout,
                save_to=staged_project,
            )
            funcs_total, ok_cnt, timeout_cnt, err_cnt, skip_cnt = counts
            if core_functions_cnt is not None and funcs_total != core_functions_cnt:
                msg = (
                    f"Extraction incomplete for {binary.value}: decompiled {funcs_total} of "
                    f"{core_functions_cnt} core functions; staging DB was not promoted."
                )
                raise RuntimeError(msg)
            failed_cnt = timeout_cnt + err_cnt
            if funcs_total > 0 and (ok_cnt == 0 or failed_cnt > funcs_total * MAX_ERROR_SHARE):
                reasons = "".join(
                    f"\n  {count}x {message}"
                    for count, message in database.common_decompile_errors(staging_path)
                )
                msg = (
                    f"Extraction failed for {binary.value}: "
                    f"{funcs_total - ok_cnt} of {funcs_total} functions have no text "
                    f"(timeout={timeout_cnt}, error={err_cnt}); "
                    f"the database was not saved, an earlier one stays{reasons}"
                )
                raise RuntimeError(msg)

            emit_step(
                on_progress,
                "extract_detail",
                f"{prefix}: finalizing SQLite indexes & WAL...",
            )
            database.finalize_extract_staging_db(
                staging_path,
                final_path,
                meta=ExtractMeta(
                    binary=binary,
                    arch=spec.arch,
                    pointer_size=pointer_size,
                    binary_sha256=expected_sha256,
                    image_base=image_base,
                    extracted_at=datetime.now(UTC).isoformat(),
                    dwarf_injection_report=dwarf_report_json,
                    ghidra_version=ghidra_version,
                    twdll_rev=twdll_rev,
                ),
            )
            if staged_project is not None:
                assert analyzed_at is not None
                replace_ghidra_project(staged_project[0], staged_project[1], dst_gpr, dst_rep)
                _write_extract_ghidra_meta(
                    ctx.paths.extract_ghidra_meta_path(binary),
                    binary,
                    expected_sha256,
                    analyzed_at,
                    ghidra_version=ghidra_version,
                    twdll_rev=twdll_rev,
                )
    except BaseException:
        database.cleanup_extract_staging_db(staging_path)
        raise

    duration = round(time.monotonic() - started, 2)
    emit_step(
        on_progress, "extract", f"{prefix}: done ({duration:.2f}s)", completed=index, total=total
    )
    return ExtractTargetResult(
        binary=binary,
        db_path=final_path,
        skipped=False,
        duration_seconds=duration,
        functions_total=funcs_total,
        pseudocode_ok=ok_cnt,
        pseudocode_timeout=timeout_cnt,
        pseudocode_error=err_cnt,
        pseudocode_skipped=skip_cnt,
        ghidra_project_path=dst_gpr if will_save_project else None,
    )


def _skipped_result(
    ctx: WorkspaceContext,
    binary: BinaryName,
    *,
    ghidra_project_path: Path | None = None,
    duration_seconds: float = 0.0,
) -> ExtractTargetResult:
    return ExtractTargetResult(
        binary=binary,
        db_path=ctx.paths.extract_db_path(binary),
        skipped=True,
        duration_seconds=duration_seconds,
        ghidra_project_path=ghidra_project_path,
    )


def extract(
    ctx: WorkspaceContext,
    binaries: tuple[BinaryName, ...] = (),
    *,
    force: bool = False,
    save_ghidra_project: bool | None = None,
    redirect_java_stdout: bool = False,
    on_progress: ProgressCallback = noop_progress,
    max_payload_mb: int = 512,
    decompile_timeout: int = 30,
) -> ExtractResult:
    """Extract structural facts and decompiled pseudocode into `.twdll/extract/*.sqlite`."""
    if max_payload_mb < 1:
        raise ValueError(f"max_payload_mb must be >= 1, got {max_payload_mb}")
    if decompile_timeout < 1:
        raise ValueError(f"decompile_timeout must be >= 1, got {decompile_timeout}")
    ghidra_dir, _ = require_ghidra_toolchain(ctx)
    ghidra_version = read_ghidra_version(ghidra_dir)
    twdll_rev = read_twdll_rev(ctx.root)
    targets = resolve_staged_targets(ctx, binaries)
    hashes = {
        binary: require_file_sha256(ctx.paths.staged_binary_path(binary)) for binary in targets
    }
    for binary in targets:
        if not is_analyze_project_ready(
            ctx,
            binary,
            hashes[binary],
            expected_ghidra_version=ghidra_version,
        ):
            raise FileNotFoundError(
                f"Analyzed Ghidra project not found or stale for {binary.value}; "
                f"run 'twdll analyze {binary.value}' first."
            )

    should_save_ghidra = (
        ctx.config.save_ghidra_projects if save_ghidra_project is None else save_ghidra_project
    )
    analyzed_times = {
        binary: read_analyze_timestamp(ctx.paths.analyze_meta_path(binary)) for binary in targets
    }
    analyzed_raw_times = {
        binary: read_analyze_timestamp_raw(ctx.paths.analyze_meta_path(binary))
        for binary in targets
    }
    skippable = {
        binary: (
            not force
            and database.is_extract_db_complete(
                ctx.paths.extract_db_path(binary),
                hashes[binary],
                min_extracted_at=analyzed_times[binary],
                expected_ghidra_version=ghidra_version,
            )
        )
        for binary in targets
    }
    needs_ghidra_only = {
        binary: (
            skippable[binary]
            and should_save_ghidra
            and bool(ENRICH_PASSES[binary])
            and not _is_enriched_ghidra_ready(
                ctx,
                binary,
                hashes[binary],
                analyzed_raw_times[binary],
                expected_ghidra_version=ghidra_version,
            )
        )
        for binary in targets
    }
    needs_jvm = any(not skippable[b] for b in targets) or any(
        needs_ghidra_only[b] and bool(ENRICH_PASSES[b]) for b in targets
    )
    if needs_jvm:
        started_dir = start_ghidra(ctx, redirect_stdout=redirect_java_stdout)
        emit_step(on_progress, "extract", f"Starting Ghidra ({started_dir})...")

    total = len(targets)
    results: list[ExtractTargetResult] = []
    for idx, binary in enumerate(targets, start=1):
        if skippable[binary]:
            if needs_ghidra_only[binary]:
                started = time.monotonic()
                prefix = f"[{idx}/{total}] {binary.value}"
                emit_step(
                    on_progress,
                    "extract",
                    f"{prefix}: saving enriched Ghidra project...",
                    completed=idx - 1,
                    total=total,
                )
                proj_path = _build_enriched_ghidra_project(
                    ctx,
                    binary,
                    hashes[binary],
                    prefix,
                    on_progress,
                    ghidra_version=ghidra_version,
                    twdll_rev=twdll_rev,
                )
                dur = round(time.monotonic() - started, 2)
                emit_step(
                    on_progress,
                    "extract",
                    f"{prefix}: saved Ghidra project ({dur:.2f}s)",
                    completed=idx,
                    total=total,
                )
                results.append(
                    _skipped_result(
                        ctx, binary, ghidra_project_path=proj_path, duration_seconds=dur
                    )
                )
                continue
            rec_ghidra, rec_rev = database.read_extract_db_provenance(
                ctx.paths.extract_db_path(binary)
            )
            warning = format_provenance_warning(
                rec_rev, twdll_rev, recorded_ghidra_version=rec_ghidra
            )
            detail = f"already extracted; {warning}" if warning else "already extracted"
            emit_step(
                on_progress,
                "extract",
                f"[{idx}/{total}] {binary.value}: skipped ({detail})",
                completed=idx,
                total=total,
            )
            existing_proj = (
                ctx.paths.extract_ghidra_gpr_path(binary)
                if ENRICH_PASSES[binary]
                and _is_enriched_ghidra_ready(
                    ctx,
                    binary,
                    hashes[binary],
                    analyzed_raw_times[binary],
                    expected_ghidra_version=ghidra_version,
                )
                else None
            )
            results.append(_skipped_result(ctx, binary, ghidra_project_path=existing_proj))
            continue
        results.append(
            _extract_single_binary(
                ctx,
                binary,
                hashes[binary],
                (idx, total),
                on_progress,
                ghidra_version=ghidra_version,
                twdll_rev=twdll_rev,
                max_payload_mb=max_payload_mb,
                decompile_timeout=decompile_timeout,
                save_ghidra_project=should_save_ghidra,
                analyzed_at=analyzed_raw_times[binary],
            )
        )
    return ExtractResult(targets=tuple(results))


def open_ghidra(
    ctx: WorkspaceContext,
    binary: BinaryName,
    *,
    redirect_java_stdout: bool = False,
    on_progress: ProgressCallback = noop_progress,
) -> OpenGhidraResult:
    """Open a binary's Ghidra project in GUI (`.twdll/analyze/` when no enrich passes exist)."""
    ghidra_dir, _ = require_ghidra_toolchain(ctx)
    ghidra_version = read_ghidra_version(ghidra_dir)
    twdll_rev = read_twdll_rev(ctx.root)
    started = time.monotonic()

    staged = ctx.paths.staged_binary_path(binary)
    if not staged.is_file():
        raise FileNotFoundError(f"Staged binary not found for {binary.value}: {staged}")
    expected_sha256 = require_file_sha256(staged)

    if not ENRICH_PASSES[binary]:
        if not is_analyze_project_ready(
            ctx,
            binary,
            expected_sha256,
            expected_ghidra_version=ghidra_version,
        ):
            raise FileNotFoundError(
                f"Analyzed Ghidra project not found or stale for {binary.value}; "
                f"run 'twdll analyze {binary.value}' first."
            )
        gpr_path = ctx.paths.ghidra_gpr_path(binary)
        emit_step(on_progress, "extract", f"{binary.value}: launching Ghidra GUI...")
        launch_ghidra_gui(ctx, gpr_path)
        duration = round(time.monotonic() - started, 2)
        return OpenGhidraResult(
            binary=binary,
            project_path=gpr_path,
            built=False,
            duration_seconds=duration,
        )

    gpr_path = ctx.paths.extract_ghidra_gpr_path(binary)
    built = False

    expected_analyzed_at = read_analyze_timestamp_raw(ctx.paths.analyze_meta_path(binary))
    if not _is_enriched_ghidra_ready(
        ctx,
        binary,
        expected_sha256,
        expected_analyzed_at,
        expected_ghidra_version=ghidra_version,
    ):
        if not is_analyze_project_ready(
            ctx,
            binary,
            expected_sha256,
            expected_ghidra_version=ghidra_version,
        ):
            raise FileNotFoundError(
                f"Analyzed Ghidra project not found or stale for {binary.value}; "
                f"run 'twdll analyze {binary.value}' first."
            )
        started_dir = start_ghidra(ctx, redirect_stdout=redirect_java_stdout)
        emit_step(on_progress, "extract", f"Starting Ghidra ({started_dir})...")
        emit_step(on_progress, "extract", f"{binary.value}: building enriched Ghidra project...")
        gpr_path = _build_enriched_ghidra_project(
            ctx,
            binary,
            expected_sha256,
            binary.value,
            on_progress,
            ghidra_version=ghidra_version,
            twdll_rev=twdll_rev,
        )
        built = True

    emit_step(on_progress, "extract", f"{binary.value}: launching Ghidra GUI...")
    launch_ghidra_gui(ctx, gpr_path)
    duration = round(time.monotonic() - started, 2)
    return OpenGhidraResult(
        binary=binary,
        project_path=gpr_path,
        built=built,
        duration_seconds=duration,
    )
