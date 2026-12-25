"""Closed core runner for headless Ghidra analysis (`.twdll/analyze/`)."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from twdll._ghidra import (
    ANALYZE_PASSES,
    ANALYZER_PROFILES,
    AnalyzeSessionOptions,
    analyze_and_save_project,
    apply_analyzer_profile,
    ghidra_temp_dir,
    make_task_monitor,
    replace_ghidra_project,
    require_ghidra_toolchain,
    start_ghidra,
)
from twdll.domain import (
    AnalyzeResult,
    AnalyzeTargetResult,
    BinaryName,
    ProgressCallback,
    WorkspaceContext,
    emit_step,
    format_provenance_warning,
    is_analyze_project_ready,
    noop_progress,
    read_ghidra_version,
    read_meta_provenance,
    read_twdll_rev,
    require_file_sha256,
    resolve_staged_targets,
    write_json_atomic,
)

__all__ = ["analyze"]


def _write_analyze_meta(
    meta_path: Path,
    binary: BinaryName,
    binary_sha256: str,
    *,
    ghidra_version: str,
    twdll_rev: str | None,
) -> None:
    payload: dict[str, object] = {
        "binary": binary.value,
        "binary_sha256": binary_sha256,
        "analyzed_at": datetime.now(UTC).isoformat(),
        "ghidra_version": ghidra_version,
    }
    if twdll_rev is not None:
        payload["twdll_rev"] = twdll_rev
    write_json_atomic(meta_path, payload)


_ANALYZE_STAGES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("importing binary", ("importing", "loading")),
    ("disassembling code", ("disassembl", "call-fixup")),
    ("non-returning functions", ("non-returning", "shared return", "external entry")),
    ("subroutines & switch tables", ("subroutine", "decompiling", "finding function")),
    ("function start search", ("function start", "pattern")),
    ("constant references", ("constant", "propagat")),
    ("operand & scalar refs", ("scalar", "reference", "operand")),
    ("data archives & symbols", ("applying", "archive", "external symbol")),
    ("demangling & strings", ("demangl", "string")),
    ("saving project", ("saving project",)),
)
_STEPS_PER_BINARY = len(_ANALYZE_STAGES)


def _make_stage_tracker(
    on_progress: ProgressCallback,
    prefix: str,
    binary_index: int,
    total_binaries: int,
) -> Callable[[str], None]:
    total_steps = total_binaries * _STEPS_PER_BINARY
    base_step = (binary_index - 1) * _STEPS_PER_BINARY
    current_stage = 0

    def _on_message(message: str) -> None:
        nonlocal current_stage
        lower = message.lower()
        for idx in range(current_stage, _STEPS_PER_BINARY):
            stage_label, keywords = _ANALYZE_STAGES[idx]
            if any(kw in lower for kw in keywords):
                current_stage = idx
                step_num = idx + 1
                emit_step(
                    on_progress,
                    "analyze",
                    f"{prefix}: stage {step_num}/{_STEPS_PER_BINARY} - {stage_label}",
                    completed=base_step + idx,
                    total=total_steps,
                )
                return

    return _on_message


def _analyze_single_binary(
    ctx: WorkspaceContext,
    binary: BinaryName,
    expected_sha256: str,
    progress_pos: tuple[int, int],
    on_progress: ProgressCallback,
    *,
    ghidra_version: str,
    twdll_rev: str | None,
) -> AnalyzeTargetResult:
    index, total = progress_pos
    prefix = f"[{index}/{total}] {binary.value}"
    total_steps = total * _STEPS_PER_BINARY
    base_step = (index - 1) * _STEPS_PER_BINARY
    gpr_path = ctx.paths.ghidra_gpr_path(binary)
    rep_dir = ctx.paths.ghidra_rep_dir(binary)
    meta_path = ctx.paths.analyze_meta_path(binary)

    ctx.paths.analyze_dir.mkdir(parents=True, exist_ok=True)
    staged_path = ctx.paths.staged_binary_path(binary)
    profile = ANALYZER_PROFILES[binary]
    options = AnalyzeSessionOptions(
        loader_args=profile.loader_args,
        configure_program=lambda prog: apply_analyzer_profile(prog, profile),
        passes=ANALYZE_PASSES[binary],
    )

    first_stage = _ANALYZE_STAGES[0][0]
    emit_step(
        on_progress,
        "analyze",
        f"{prefix}: stage 1/{_STEPS_PER_BINARY} - {first_stage}",
        completed=base_step,
        total=total_steps,
    )
    started = time.monotonic()
    on_stage = _make_stage_tracker(on_progress, prefix, index, total)
    with ghidra_temp_dir(ctx.host_os) as tmp_dir:
        monitor = make_task_monitor(
            binary,
            on_progress,
            task_key="analyze_detail",
            on_message=on_stage,
        )
        passes = analyze_and_save_project(tmp_dir, staged_path, binary.value, monitor, options)
        replace_ghidra_project(tmp_dir / gpr_path.name, tmp_dir / rep_dir.name, gpr_path, rep_dir)
    _write_analyze_meta(
        meta_path,
        binary,
        expected_sha256,
        ghidra_version=ghidra_version,
        twdll_rev=twdll_rev,
    )
    duration = round(time.monotonic() - started, 2)
    emit_step(
        on_progress,
        "analyze",
        f"{prefix}: done ({duration:.2f}s)",
        completed=index * _STEPS_PER_BINARY,
        total=total_steps,
    )

    return AnalyzeTargetResult(
        binary=binary,
        project_path=gpr_path,
        analyzed=True,
        skipped=False,
        duration_seconds=duration,
        passes=passes,
    )


def _skipped_result(ctx: WorkspaceContext, binary: BinaryName) -> AnalyzeTargetResult:
    return AnalyzeTargetResult(
        binary=binary,
        project_path=ctx.paths.ghidra_gpr_path(binary),
        analyzed=True,
        skipped=True,
        duration_seconds=0.0,
    )


def analyze(
    ctx: WorkspaceContext,
    binaries: tuple[BinaryName, ...] = (),
    *,
    force: bool = False,
    on_progress: ProgressCallback = noop_progress,
) -> AnalyzeResult:
    """Run headless Ghidra analysis on selected or active staged binaries."""
    ghidra_dir, _ = require_ghidra_toolchain(ctx)
    ghidra_version = read_ghidra_version(ghidra_dir)
    twdll_rev = read_twdll_rev(ctx.root)
    targets = resolve_staged_targets(ctx, binaries)
    hashes = {
        binary: require_file_sha256(ctx.paths.staged_binary_path(binary)) for binary in targets
    }
    skippable = {
        binary: (
            not force
            and is_analyze_project_ready(
                ctx,
                binary,
                hashes[binary],
                expected_ghidra_version=ghidra_version,
            )
        )
        for binary in targets
    }

    if not all(skippable.values()):
        started_dir = start_ghidra(ctx)
        emit_step(on_progress, "analyze", f"Starting Ghidra ({started_dir})...")

    total = len(targets)
    results: list[AnalyzeTargetResult] = []
    for idx, binary in enumerate(targets, start=1):
        if skippable[binary]:
            rec_ghidra, rec_rev = read_meta_provenance(ctx.paths.analyze_meta_path(binary))
            warning = format_provenance_warning(
                rec_rev, twdll_rev, recorded_ghidra_version=rec_ghidra
            )
            detail = f"already analyzed; {warning}" if warning else "already analyzed"
            emit_step(
                on_progress,
                "analyze",
                f"[{idx}/{total}] {binary.value}: skipped ({detail})",
                completed=idx,
                total=total,
            )
            results.append(_skipped_result(ctx, binary))
            continue
        results.append(
            _analyze_single_binary(
                ctx,
                binary,
                hashes[binary],
                (idx, total),
                on_progress,
                ghidra_version=ghidra_version,
                twdll_rev=twdll_rev,
            )
        )
    return AnalyzeResult(targets=tuple(results))
