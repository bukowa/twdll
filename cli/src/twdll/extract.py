"""Headless decompiler extraction step (`.twdll/extract/`)."""

from __future__ import annotations

import json
import os
import subprocess
import time
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from twdll import database
from twdll._ghidra import (
    DecompileOptions,
    DwarfLayoutInputs,
    DwarfLocalInputs,
    DwarfSignatureInputs,
    build_injection_report,
    detect_host_ram_bytes,
    iter_functions,
    iter_pseudocode,
    iter_sections,
    iter_strings,
    iter_symbols,
    iter_xrefs,
    open_ghidra_program_copy,
    pass1_type_shells,
    pass2_vtables_and_structs,
    pass3_signatures,
    pass4_locals_and_inlines,
    recommended_worker_count,
    require_ghidra_toolchain,
    start_ghidra,
)
from twdll.domain import (
    BINARY_SPECS,
    Address,
    BinaryArch,
    BinaryName,
    Decompiler,
    DecompileStatus,
    ExtractMeta,
    ExtractResult,
    ExtractTargetResult,
    FunctionRow,
    ProgressCallback,
    ProgressEvent,
    ProgressKind,
    PseudocodeRow,
    WorkspaceContext,
    active_binaries,
    compute_file_sha256,
    is_analyze_meta_valid,
    noop_progress,
    resolve_dwarf_exporter,
)

_BATCH_SIZE = 500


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
    meta_path = ctx.paths.analyze_meta_path(Decompiler.GHIDRA, binary)
    return (
        gpr_path.is_file()
        and rep_dir.is_dir()
        and is_analyze_meta_valid(meta_path, binary, expected_sha256, Decompiler.GHIDRA)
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


def _write_batches[T](
    rows: Iterable[T],
    insert_fn: Callable[[Sequence[T]], None],
    *,
    label_prefix: str | None = None,
    on_progress: ProgressCallback | None = None,
) -> int:
    batch: list[T] = []
    total = 0
    last_emit = 0.0
    for row in rows:
        batch.append(row)
        if len(batch) >= _BATCH_SIZE:
            insert_fn(batch)
            total += len(batch)
            batch.clear()
            now = time.monotonic()
            if label_prefix and on_progress is not None and (now - last_emit) >= 0.25:
                last_emit = now
                _emit(on_progress, f"{label_prefix} ({total:,})", task_key="extract_detail")
    if batch:
        insert_fn(batch)
        total += len(batch)
    return total


def _write_functions_and_collect_addrs(
    program: Any,
    writer: database.ExtractStagingWriter,
) -> list[Address]:
    addrs: list[Address] = []
    batch: list[FunctionRow] = []
    for row in iter_functions(program):
        addrs.append(row.address)
        batch.append(row)
        if len(batch) >= _BATCH_SIZE:
            writer.insert_functions_batch(batch)
            batch.clear()
    if batch:
        writer.insert_functions_batch(batch)
    return addrs


def _run_dwarf_passes(
    program: Any,
    staging_path: Path,
    prefix: str,
    on_progress: ProgressCallback,
) -> str:
    _emit(on_progress, f"{prefix}: DWARF Pass 1 (types)...", task_key="extract_detail")
    types, enums = database.load_dwarf_type_shells(staging_path)
    type_map, type_rows, p1 = pass1_type_shells(program, types, enums)
    del types, enums

    _emit(on_progress, f"{prefix}: DWARF Pass 2 (layouts & vtables)...", task_key="extract_detail")
    vtables, members, inheritances = database.load_dwarf_struct_layouts(staging_path)
    sec_vtables = database.load_dwarf_secondary_vtables(staging_path)
    vt_funcs, vt_params = database.load_dwarf_vtable_function_signatures(staging_path)
    globals_ = database.load_dwarf_globals(staging_path)
    p2 = pass2_vtables_and_structs(
        program,
        DwarfLayoutInputs(
            type_map=type_map,
            type_rows=type_rows,
            members=members,
            inheritances=inheritances,
            vtables=vtables,
            secondary_vtables=sec_vtables,
            vtable_funcs=vt_funcs,
            vtable_params=vt_params,
            globals_=globals_,
        ),
    )
    del vtables, sec_vtables, members, inheritances, vt_funcs, vt_params, globals_

    _emit(on_progress, f"{prefix}: DWARF Pass 3 (signatures)...", task_key="extract_detail")
    funcs, params = database.load_dwarf_function_signatures(staging_path)
    empty_struct_ids = database.load_empty_struct_type_ids(staging_path)
    p3 = pass3_signatures(
        program,
        DwarfSignatureInputs(
            type_map=type_map,
            type_rows=type_rows,
            functions=funcs,
            parameters=params,
            empty_struct_type_ids=empty_struct_ids,
        ),
    )
    del params, empty_struct_ids

    _emit(on_progress, f"{prefix}: DWARF Pass 4 (locals & inlines)...", task_key="extract_detail")
    variables, inlines = database.load_dwarf_locals_and_inlines(staging_path)
    p4 = pass4_locals_and_inlines(
        program,
        DwarfLocalInputs(
            type_map=type_map,
            functions=funcs,
            variables=variables,
            inlines=inlines,
        ),
    )
    del variables, inlines, funcs, type_map, type_rows
    return json.dumps(build_injection_report(p1, p2, p3, p4).to_dict())


def _flush_pseudocode_batch(
    batch: list[PseudocodeRow],
    writer: database.ExtractStagingWriter,
) -> None:
    if not batch:
        return
    batch.sort(key=lambda r: int(r.function_address))
    writer.insert_pseudocode_batch(batch)
    batch.clear()


def _write_pseudocode_stream(
    rows: Iterable[PseudocodeRow],
    writer: database.ExtractStagingWriter,
    total: int,
    prefix: str,
    on_progress: ProgressCallback,
) -> tuple[int, int, int, int]:
    counts: Counter[DecompileStatus] = Counter()
    batch: list[PseudocodeRow] = []
    started = time.monotonic()
    last_emit = 0.0
    for done, row in enumerate(rows, start=1):
        counts[row.status] += 1
        batch.append(row)
        if len(batch) >= _BATCH_SIZE:
            _flush_pseudocode_batch(batch, writer)
        now = time.monotonic()
        if done == total or (now - last_emit) >= 0.25:
            last_emit = now
            rate = done / max(now - started, 0.001)
            label = (
                f"{prefix}: decompiling "
                f"(ok={counts[DecompileStatus.OK]} "
                f"err={counts[DecompileStatus.ERROR]} "
                f"to={counts[DecompileStatus.TIMEOUT]} "
                f"{rate:.1f}/s)"
            )
            _emit(on_progress, label, task_key="extract_detail", completed=done, total=total)
    _flush_pseudocode_batch(batch, writer)
    return (
        counts[DecompileStatus.OK],
        counts[DecompileStatus.TIMEOUT],
        counts[DecompileStatus.ERROR],
        counts[DecompileStatus.SKIPPED],
    )


def _populate_staging_from_program(
    ctx: WorkspaceContext,
    program: Any,
    staging_path: Path,
    prefix: str,
    on_progress: ProgressCallback,
) -> tuple[int, int, int, int, int]:
    with database.ExtractStagingWriter(staging_path) as writer:
        _emit(
            on_progress, f"{prefix}: extracting sections & functions...", task_key="extract_detail"
        )
        _write_batches(iter_sections(program), writer.insert_sections_batch)
        func_addrs = _write_functions_and_collect_addrs(program, writer)
        _write_batches(
            iter_symbols(program),
            writer.insert_symbols_batch,
            label_prefix=f"{prefix}: extracting symbols",
            on_progress=on_progress,
        )
        _write_batches(
            iter_strings(program),
            writer.insert_strings_batch,
            label_prefix=f"{prefix}: extracting strings",
            on_progress=on_progress,
        )
        _write_batches(
            iter_xrefs(program),
            writer.insert_xrefs_batch,
            label_prefix=f"{prefix}: extracting xrefs",
            on_progress=on_progress,
        )

        workers = recommended_worker_count(
            ctx.host_os,
            os.cpu_count(),
            detect_host_ram_bytes(ctx.host_os),
        )
        options = DecompileOptions(timeout_seconds=30, recycle_every=2000, max_workers=workers)
        ok_cnt, timeout_cnt, err_cnt, skip_cnt = _write_pseudocode_stream(
            iter_pseudocode(program, func_addrs, options),
            writer,
            len(func_addrs),
            prefix,
            on_progress,
        )
    return len(func_addrs), ok_cnt, timeout_cnt, err_cnt, skip_cnt


def _run_program_extraction(
    ctx: WorkspaceContext,
    binary: BinaryName,
    staging_path: Path,
    prefix: str,
    on_progress: ProgressCallback,
) -> tuple[Address, int, str | None, tuple[int, int, int, int, int]]:
    spec = BINARY_SPECS[binary]
    staged_path = ctx.paths.staged_binary_path(binary)
    gpr_path = ctx.paths.ghidra_gpr_path(binary)
    rep_dir = ctx.paths.ghidra_rep_dir(binary)
    dwarf_report_json: str | None = None

    with open_ghidra_program_copy(gpr_path, rep_dir, staged_path.name, ctx.host_os) as program:
        image_base = Address(int(program.getImageBase().getOffset()))
        pointer_size = int(program.getDefaultPointerSize())
        if spec.has_dwarf:
            initial_addrs = [fn.address for fn in iter_functions(program)]
            if database.count_function_dwarf_overlap(staging_path, initial_addrs) == 0:
                msg = (
                    f"Zero address overlap between Ghidra functions and DWARF symbols for "
                    f"{binary.value} (image_base=0x{int(image_base):x})."
                )
                raise RuntimeError(msg)
            dwarf_report_json = _run_dwarf_passes(program, staging_path, prefix, on_progress)
        counts = _populate_staging_from_program(ctx, program, staging_path, prefix, on_progress)
    return image_base, pointer_size, dwarf_report_json, counts


def _extract_single_binary(
    ctx: WorkspaceContext,
    binary: BinaryName,
    expected_sha256: str,
    progress_pos: tuple[int, int],
    on_progress: ProgressCallback,
) -> ExtractTargetResult:
    index, total = progress_pos
    prefix = f"[{index}/{total}] {binary.value}"
    spec = BINARY_SPECS[binary]
    staging_path = ctx.paths.extract_staging_db_path(Decompiler.GHIDRA, binary)
    final_path = ctx.paths.extract_db_path(Decompiler.GHIDRA, binary)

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

    image_base, pointer_size, dwarf_report_json, counts = _run_program_extraction(
        ctx, binary, staging_path, prefix, on_progress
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
            decompiler=Decompiler.GHIDRA,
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
        decompiler=Decompiler.GHIDRA,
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
        decompiler=Decompiler.GHIDRA,
        db_path=ctx.paths.extract_db_path(Decompiler.GHIDRA, binary),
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
) -> ExtractResult:
    """Extract structural facts and decompiled pseudocode into `.twdll/extract/*.sqlite`."""
    match ctx.decompiler:
        case Decompiler.IDA:
            raise NotImplementedError("IDA extraction is not implemented yet.")
        case Decompiler.GHIDRA:
            pass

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
            and database.is_extract_db_complete(
                ctx.paths.extract_db_path(Decompiler.GHIDRA, binary), hashes[binary]
            )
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
            _extract_single_binary(ctx, binary, hashes[binary], (idx, total), on_progress)
        )
    return ExtractResult(decompiler=ctx.decompiler, targets=tuple(results))
