"""Closed core runner for headless Ghidra extraction (`.twdll/extract/`)."""

from __future__ import annotations

import json
import os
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
    build_injection_report_from_passes,
    collect_program_function_addresses,
    launch_ghidra_gui,
    open_ghidra_program_copy,
    require_ghidra_toolchain,
    start_ghidra,
)
from twdll.domain import (
    BINARY_SPECS,
    Address,
    BinaryArch,
    BinaryName,
    ExtractMeta,
    ExtractPassName,
    ExtractResult,
    ExtractTargetResult,
    OpenGhidraResult,
    PassStats,
    ProgressCallback,
    ProgressEvent,
    ProgressKind,
    WorkspaceContext,
    active_binaries,
    compute_file_sha256,
    is_analyze_meta_valid,
    is_extract_ghidra_meta_valid,
    noop_progress,
    read_analyze_timestamp,
    read_analyze_timestamp_raw,
    resolve_dwarf_exporter,
)

__all__ = ["extract", "open_ghidra"]


def _emit(
    on_progress: ProgressCallback,
    label: str,
    *,
    task_key: str = "extract",
    completed: int = 0,
    total: int | None = None,
) -> None:
    on_progress(
        ProgressEvent(
            kind=ProgressKind.STEP,
            task_key=task_key,
            label=label,
            completed=completed,
            total=total,
        )
    )


def _require_sha256(path: Path) -> str:
    digest = compute_file_sha256(path)
    if digest is None:
        raise FileNotFoundError(f"Unable to hash staged binary: {path}")
    return digest


def _is_analyze_ready(ctx: WorkspaceContext, binary: BinaryName, expected_sha256: str) -> bool:
    gpr_path = ctx.paths.ghidra_gpr_path(binary)
    rep_dir = ctx.paths.ghidra_rep_dir(binary)
    meta_path = ctx.paths.analyze_meta_path(binary)
    return (
        gpr_path.is_file()
        and rep_dir.is_dir()
        and is_analyze_meta_valid(meta_path, binary, expected_sha256)
    )


def _write_extract_ghidra_meta_atomic(
    meta_path: Path,
    binary: BinaryName,
    binary_sha256: str,
    analyzed_at: str,
) -> None:
    payload = {
        "binary": binary.value,
        "binary_sha256": binary_sha256,
        "analyzed_at": analyzed_at,
    }
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=meta_path.parent,
        prefix=f"{meta_path.stem}_",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
        tmp_path.replace(meta_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _is_enriched_ghidra_ready(
    ctx: WorkspaceContext,
    binary: BinaryName,
    expected_sha256: str,
    expected_analyzed_at: str | None,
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
    )


def _resolve_targets(
    ctx: WorkspaceContext,
    binaries: tuple[BinaryName, ...],
) -> tuple[BinaryName, ...]:
    if binaries:
        unique: list[BinaryName] = []
        for binary in binaries:
            if binary not in unique:
                staged = ctx.paths.staged_binary_path(binary)
                if not staged.is_file():
                    raise FileNotFoundError(f"Staged binary not found for {binary.value}: {staged}")
                unique.append(binary)
        return tuple(unique)

    configured = active_binaries(ctx.config)
    staged_targets = tuple(
        sorted(
            (binary for binary in configured if ctx.paths.staged_binary_path(binary).is_file()),
            key=lambda b: 0 if BINARY_SPECS[b].arch == BinaryArch.PE32 else 1,
        )
    )
    if not staged_targets:
        raise FileNotFoundError(
            f"No staged binaries found in {ctx.paths.binaries_dir}; run 'twdll init' first."
        )
    return staged_targets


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
    _emit(
        on_progress,
        f"{prefix}: exporting DWARF via {exporter.name}...",
        task_key="extract_detail",
    )
    subprocess.run(
        [str(exporter), str(ctx.paths.staged_binary_path(binary)), str(db_path)],
        check=True,
    )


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
        _emit(
            on_progress,
            f"{prefix}: {enrich_fn.__name__}...",
            task_key="extract_detail",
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
    save_ghidra_project: bool = False,
) -> tuple[Address, int, str | None, tuple[int, int, int, int, int], int | None]:
    spec = BINARY_SPECS[binary]
    staged_path = ctx.paths.staged_binary_path(binary)
    gpr_path = ctx.paths.ghidra_gpr_path(binary)
    rep_dir = ctx.paths.ghidra_rep_dir(binary)
    extract_stats: list[PassStats] = []
    save_to = (
        (ctx.paths.extract_ghidra_gpr_path(binary), ctx.paths.extract_ghidra_rep_dir(binary))
        if save_ghidra_project and ENRICH_PASSES[binary]
        else None
    )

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
    ):
        with open_ghidra_program_copy(
            src_gpr,
            src_rep,
            staged_path.name,
            ctx.host_os,
            save_to=(dst_gpr, dst_rep),
        ) as program:
            _run_enrich_passes(program, binary, existing_db, prefix, on_progress)
        _write_extract_ghidra_meta_atomic(
            extract_meta_path,
            binary,
            expected_sha256,
            analyzed_at_raw,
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
        _write_extract_ghidra_meta_atomic(
            extract_meta_path,
            binary,
            expected_sha256,
            analyzed_at_raw,
        )
    return dst_gpr


def _extract_single_binary(
    ctx: WorkspaceContext,
    binary: BinaryName,
    expected_sha256: str,
    progress_pos: tuple[int, int],
    on_progress: ProgressCallback,
    max_payload_mb: int = 512,
    decompile_timeout: int = 30,
    save_ghidra_project: bool = False,
    analyzed_at: str | None = None,
) -> ExtractTargetResult:
    if save_ghidra_project and bool(ENRICH_PASSES[binary]) and analyzed_at is None:
        meta_path = ctx.paths.analyze_meta_path(binary)
        msg = f"Missing 'analyzed_at' in {meta_path}; re-run 'twdll analyze {binary.value}'"
        raise RuntimeError(msg)

    index, total = progress_pos
    prefix = f"[{index}/{total}] {binary.value}"
    spec = BINARY_SPECS[binary]
    staging_path = ctx.paths.extract_staging_db_path(binary)
    final_path = ctx.paths.extract_db_path(binary)

    started = time.monotonic()
    _emit(on_progress, f"{prefix}: extracting...", completed=index - 1, total=total)
    database.init_extract_staging_db(staging_path, spec=spec)
    if spec.has_dwarf:
        _run_dwarf_exporter(ctx, binary, staging_path, prefix, on_progress)

    image_base, pointer_size, dwarf_report_json, counts, core_functions_cnt = _run_program_passes(
        ctx,
        binary,
        staging_path,
        prefix,
        on_progress,
        max_payload_mb=max_payload_mb,
        decompile_timeout=decompile_timeout,
        save_ghidra_project=save_ghidra_project,
    )
    funcs_total, ok_cnt, timeout_cnt, err_cnt, skip_cnt = counts
    if core_functions_cnt is not None and funcs_total != core_functions_cnt:
        msg = (
            f"Extraction incomplete for {binary.value}: decompiled {funcs_total} of "
            f"{core_functions_cnt} core functions; staging DB was not promoted."
        )
        raise RuntimeError(msg)
    if funcs_total > 0 and ok_cnt == 0:
        msg = (
            f"Extraction failed for {binary.value}: 0/{funcs_total} functions decompiled "
            f"(timeout={timeout_cnt}, error={err_cnt}); staging DB was not promoted."
        )
        raise RuntimeError(msg)

    _emit(on_progress, f"{prefix}: finalizing SQLite indexes & WAL...", task_key="extract_detail")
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
        ),
    )
    if save_ghidra_project and bool(ENRICH_PASSES[binary]):
        assert analyzed_at is not None
        _write_extract_ghidra_meta_atomic(
            ctx.paths.extract_ghidra_meta_path(binary),
            binary,
            expected_sha256,
            analyzed_at,
        )

    duration = round(time.monotonic() - started, 2)
    _emit(on_progress, f"{prefix}: done ({duration:.2f}s)", completed=index, total=total)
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
        ghidra_project_path=(
            ctx.paths.extract_ghidra_gpr_path(binary)
            if save_ghidra_project and ENRICH_PASSES[binary]
            else None
        ),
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
    require_ghidra_toolchain(ctx)
    targets = _resolve_targets(ctx, binaries)
    hashes = {binary: _require_sha256(ctx.paths.staged_binary_path(binary)) for binary in targets}
    for binary in targets:
        if not _is_analyze_ready(ctx, binary, hashes[binary]):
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
                ctx, binary, hashes[binary], analyzed_raw_times[binary]
            )
        )
        for binary in targets
    }
    needs_jvm = any(not skippable[b] for b in targets) or any(
        needs_ghidra_only[b] and bool(ENRICH_PASSES[b]) for b in targets
    )
    if needs_jvm:
        ghidra_dir = start_ghidra(ctx, redirect_stdout=redirect_java_stdout)
        _emit(on_progress, f"Starting Ghidra ({ghidra_dir})...")

    total = len(targets)
    results: list[ExtractTargetResult] = []
    for idx, binary in enumerate(targets, start=1):
        if skippable[binary]:
            if needs_ghidra_only[binary]:
                started = time.monotonic()
                prefix = f"[{idx}/{total}] {binary.value}"
                _emit(
                    on_progress,
                    f"{prefix}: saving enriched Ghidra project...",
                    completed=idx - 1,
                    total=total,
                )
                proj_path = _build_enriched_ghidra_project(
                    ctx, binary, hashes[binary], prefix, on_progress
                )
                dur = round(time.monotonic() - started, 2)
                _emit(
                    on_progress,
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
            _emit(
                on_progress,
                f"[{idx}/{total}] {binary.value}: skipped (already extracted)",
                completed=idx,
                total=total,
            )
            existing_proj = (
                ctx.paths.extract_ghidra_gpr_path(binary)
                if ENRICH_PASSES[binary]
                and _is_enriched_ghidra_ready(
                    ctx, binary, hashes[binary], analyzed_raw_times[binary]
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
    require_ghidra_toolchain(ctx)
    started = time.monotonic()

    staged = ctx.paths.staged_binary_path(binary)
    if not staged.is_file():
        raise FileNotFoundError(f"Staged binary not found for {binary.value}: {staged}")
    expected_sha256 = _require_sha256(staged)

    if not ENRICH_PASSES[binary]:
        if not _is_analyze_ready(ctx, binary, expected_sha256):
            raise FileNotFoundError(
                f"Analyzed Ghidra project not found or stale for {binary.value}; "
                f"run 'twdll analyze {binary.value}' first."
            )
        gpr_path = ctx.paths.ghidra_gpr_path(binary)
        _emit(on_progress, f"{binary.value}: launching Ghidra GUI...")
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
    if not _is_enriched_ghidra_ready(ctx, binary, expected_sha256, expected_analyzed_at):
        if not _is_analyze_ready(ctx, binary, expected_sha256):
            raise FileNotFoundError(
                f"Analyzed Ghidra project not found or stale for {binary.value}; "
                f"run 'twdll analyze {binary.value}' first."
            )
        ghidra_dir = start_ghidra(ctx, redirect_stdout=redirect_java_stdout)
        _emit(on_progress, f"Starting Ghidra ({ghidra_dir})...")
        _emit(on_progress, f"{binary.value}: building enriched Ghidra project...")
        gpr_path = _build_enriched_ghidra_project(
            ctx, binary, expected_sha256, binary.value, on_progress
        )
        built = True

    _emit(on_progress, f"{binary.value}: launching Ghidra GUI...")
    launch_ghidra_gui(ctx, gpr_path)
    duration = round(time.monotonic() - started, 2)
    return OpenGhidraResult(
        binary=binary,
        project_path=gpr_path,
        built=built,
        duration_seconds=duration,
    )
