"""Closed core runner for headless Ghidra extraction (`.twdll/extract/`)."""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from twdll import database
from twdll._ghidra import (
    ENRICH_PASSES,
    EXTRACT_PASSES,
    build_injection_report_from_passes,
    collect_program_function_addresses,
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
    PassStats,
    ProgressCallback,
    ProgressEvent,
    ProgressKind,
    WorkspaceContext,
    active_binaries,
    compute_file_sha256,
    is_analyze_meta_valid,
    noop_progress,
    resolve_dwarf_exporter,
)

__all__ = ["extract"]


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


def _run_program_passes(
    ctx: WorkspaceContext,
    binary: BinaryName,
    staging_path: Path,
    prefix: str,
    on_progress: ProgressCallback,
    max_payload_mb: int = 512,
    decompile_timeout: int = 30,
) -> tuple[Address, int, str | None, tuple[int, int, int, int, int]]:
    spec = BINARY_SPECS[binary]
    staged_path = ctx.paths.staged_binary_path(binary)
    gpr_path = ctx.paths.ghidra_gpr_path(binary)
    rep_dir = ctx.paths.ghidra_rep_dir(binary)
    enrich_stats: list[PassStats] = []
    extract_stats: list[PassStats] = []

    with open_ghidra_program_copy(gpr_path, rep_dir, staged_path.name, ctx.host_os) as program:
        image_base = Address(int(program.getImageBase().getOffset()))
        pointer_size = int(program.getDefaultPointerSize())
        if spec.has_dwarf:
            initial_addrs = collect_program_function_addresses(program)
            if database.count_function_dwarf_overlap(staging_path, initial_addrs) == 0:
                msg = (
                    f"Zero address overlap between Ghidra functions and DWARF symbols for "
                    f"{binary.value} (image_base=0x{int(image_base):x})."
                )
                raise RuntimeError(msg)
        for enrich_fn in ENRICH_PASSES[spec.arch]:
            _emit(
                on_progress,
                f"{prefix}: {enrich_fn.__name__}...",
                task_key="extract_detail",
            )
            enrich_stats.append(enrich_fn(program, staging_path))
        with database.ExtractStagingWriter(staging_path) as writer:
            for extract_fn in EXTRACT_PASSES[spec.arch]:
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
    return image_base, pointer_size, dwarf_report, _pseudocode_counts(extract_stats)


def _extract_single_binary(
    ctx: WorkspaceContext,
    binary: BinaryName,
    expected_sha256: str,
    progress_pos: tuple[int, int],
    on_progress: ProgressCallback,
    max_payload_mb: int = 512,
    decompile_timeout: int = 30,
) -> ExtractTargetResult:
    index, total = progress_pos
    prefix = f"[{index}/{total}] {binary.value}"
    spec = BINARY_SPECS[binary]
    staging_path = ctx.paths.extract_staging_db_path(binary)
    final_path = ctx.paths.extract_db_path(binary)

    started = time.monotonic()
    _emit(on_progress, f"{prefix}: extracting...", completed=index - 1, total=total)
    database.init_extract_staging_db(staging_path, include_dwarf=spec.has_dwarf)
    if spec.has_dwarf:
        exporter = resolve_dwarf_exporter(ctx)
        _emit(
            on_progress,
            f"{prefix}: exporting DWARF via {exporter.name}...",
            task_key="extract_detail",
        )
        subprocess.run(
            [str(exporter), str(ctx.paths.staged_binary_path(binary)), str(staging_path)],
            check=True,
        )

    image_base, pointer_size, dwarf_report_json, counts = _run_program_passes(
        ctx,
        binary,
        staging_path,
        prefix,
        on_progress,
        max_payload_mb=max_payload_mb,
        decompile_timeout=decompile_timeout,
    )
    funcs_total, ok_cnt, timeout_cnt, err_cnt, skip_cnt = counts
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
    )


def _skipped_result(ctx: WorkspaceContext, binary: BinaryName) -> ExtractTargetResult:
    return ExtractTargetResult(
        binary=binary,
        db_path=ctx.paths.extract_db_path(binary),
        skipped=True,
        duration_seconds=0.0,
    )


def extract(
    ctx: WorkspaceContext,
    binaries: tuple[BinaryName, ...] = (),
    *,
    force: bool = False,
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

    skippable = {
        binary: (
            not force
            and database.is_extract_db_complete(ctx.paths.extract_db_path(binary), hashes[binary])
        )
        for binary in targets
    }
    if not all(skippable.values()):
        ghidra_dir = start_ghidra(ctx, redirect_stdout=redirect_java_stdout)
        _emit(on_progress, f"Starting Ghidra ({ghidra_dir})...")

    total = len(targets)
    results: list[ExtractTargetResult] = []
    for idx, binary in enumerate(targets, start=1):
        if skippable[binary]:
            _emit(
                on_progress,
                f"[{idx}/{total}] {binary.value}: skipped (already extracted)",
                completed=idx,
                total=total,
            )
            results.append(_skipped_result(ctx, binary))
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
            )
        )
    return ExtractResult(targets=tuple(results))
