"""Extract pass: PE32 tables (`pe_imports`, `pe_function_exits`, `pe_reloc_code_ptrs`)."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import Any, cast

from iced_x86 import Decoder, FlowControl, Mnemonic

from twdll.database import ExtractStagingWriter
from twdll.domain import (
    Address,
    ExtractPassName,
    PassStats,
    PeFunctionExitRow,
    PeImportRow,
    PeRelocCodePtrRow,
    ProgressCallback,
    ProgressEvent,
    ProgressKind,
    WorkspaceContext,
    noop_progress,
)

_BATCH_SIZE = 500
_IMAGE_REL_BASED_HIGHLOW = 3


def _iter_java_or_py(obj: Any) -> Iterator[Any]:
    if isinstance(obj, Iterable):
        yield from obj
        return
    if hasattr(obj, "hasNext") and hasattr(obj, "next"):
        while bool(obj.hasNext()):
            yield obj.next()


def _emit(
    on_progress: ProgressCallback,
    label: str,
    completed: int = 0,
    total: int | None = None,
) -> None:
    on_progress(
        ProgressEvent(
            kind=ProgressKind.STEP,
            task_key="extract_detail",
            label=label,
            completed=completed,
            total=total,
        )
    )


def _flush_batches[RowT](
    rows: Iterable[RowT],
    insert_batch: Callable[[Sequence[RowT]], None],
    *,
    batch_size: int = _BATCH_SIZE,
) -> int:
    total = 0
    batch: list[RowT] = []
    for row in rows:
        batch.append(row)
        if len(batch) >= batch_size:
            insert_batch(batch)
            total += len(batch)
            batch.clear()
    if batch:
        insert_batch(batch)
        total += len(batch)
    return total


def _read_block_bytes(block: Any, size: int) -> bytes:
    try:
        import jpype

        jp = cast("Any", jpype)
        if bool(jp.isJVMStarted()):
            jbuf = jp.JArray(jp.JByte)(size)
            n_read = int(block.getBytes(block.getStart(), jbuf))
            return bytes(jbuf)[:n_read]
    except ImportError:
        pass
    buf = bytearray(size)
    res = block.getBytes(block.getStart(), buf)
    if isinstance(res, bytes | bytearray):
        return bytes(res[:size])
    return bytes(buf[: int(res) if isinstance(res, int) else size])


def _load_exec_block_bytes(program: Any) -> list[tuple[int, int, bytes]]:
    chunks: list[tuple[int, int, bytes]] = []
    for block in _iter_java_or_py(program.getMemory().getBlocks()):
        if not (
            bool(block.isLoaded())
            and not bool(block.isOverlay())
            and bool(block.isInitialized())
            and bool(block.isExecute())
        ):
            continue
        start_addr = block.getStart()
        if not bool(start_addr.isMemoryAddress()):
            continue
        start_va = int(start_addr.getOffset())
        size = int(block.getSize())
        if size <= 0:
            continue
        data = _read_block_bytes(block, size)
        if data:
            chunks.append((start_va, start_va + len(data), data))
    chunks.sort(key=lambda item: item[0])
    return chunks


def _slice_block_bytes(
    exec_blocks: Sequence[tuple[int, int, bytes]], lo: int, hi: int
) -> bytes | None:
    if hi <= lo:
        return b""
    for start, end, data in exec_blocks:
        if start <= lo and hi <= end:
            return data[lo - start : hi - start]
    return None


def iter_pe_imports(program: Any) -> Iterator[PeImportRow]:
    """Yield IAT import slot rows backed by Ghidra `ExternalReference`s in non-exec blocks."""
    mem = program.getMemory()
    listing = program.getListing()
    rm = program.getReferenceManager()
    by_slot: dict[int, PeImportRow] = {}

    for ref in _iter_java_or_py(rm.getExternalReferences()):
        if not bool(ref.isExternalReference()):
            continue
        from_addr = ref.getFromAddress()
        if not bool(from_addr.isMemoryAddress()):
            continue
        blk = mem.getBlock(from_addr)
        if (
            blk is None
            or not bool(blk.isLoaded())
            or not bool(blk.isInitialized())
            or bool(blk.isExecute())
        ):
            continue
        if listing.getInstructionAt(from_addr) is not None:
            continue
        slot_va = int(from_addr.getOffset())
        if slot_va in by_slot:
            continue
        dll_name = str(ref.getLibraryName())
        label = str(ref.getLabel())
        import_name: str | None
        ordinal: int | None
        if label.startswith("Ordinal_") and label[len("Ordinal_") :].isdigit():
            import_name = None
            ordinal = int(label[len("Ordinal_") :])
        else:
            import_name = label or None
            ordinal = None
        if import_name is None and ordinal is None:
            continue
        by_slot[slot_va] = PeImportRow(
            iat_slot_address=Address(slot_va),
            dll_name=dll_name,
            import_name=import_name,
            ordinal=ordinal,
        )

    for slot_va in sorted(by_slot):
        yield by_slot[slot_va]


def iter_pe_reloc_code_ptrs(program: Any) -> Iterator[PeRelocCodePtrRow]:
    """Yield flat non-exec -> exec `HIGHLOW` relocation pointer rows (no grouping heuristics)."""
    mem = program.getMemory()
    fm = program.getFunctionManager()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()

    raw_highlow: list[tuple[int, int, str, bool, bool]] = []
    reloc_slots: set[int] = set()
    for reloc in _iter_java_or_py(program.getRelocationTable().getRelocations()):
        if int(reloc.getType()) != _IMAGE_REL_BASED_HIGHLOW:
            continue
        slot_addr = reloc.getAddress()
        slot_blk = mem.getBlock(slot_addr)
        if slot_blk is None or not bool(slot_blk.isInitialized()):
            continue
        slot_va = int(slot_addr.getOffset())
        reloc_slots.add(slot_va)
        target_va = int(mem.getInt(slot_addr)) & 0xFFFFFFFF
        target_blk = mem.getBlock(addr_space.getAddress(target_va))
        target_is_exec = (
            target_blk is not None
            and bool(target_blk.isLoaded())
            and bool(target_blk.isInitialized())
            and bool(target_blk.isExecute())
        )
        raw_highlow.append(
            (
                slot_va,
                target_va,
                str(slot_blk.getName()),
                bool(slot_blk.isExecute()),
                target_is_exec,
            )
        )

    by_slot: dict[int, PeRelocCodePtrRow] = {}
    for slot_va, target_va, src_section, src_exec, dst_exec in raw_highlow:
        if src_exec or not dst_exec or target_va in reloc_slots:
            continue
        target_fn = fm.getFunctionContaining(addr_space.getAddress(target_va))
        target_fn_addr: Address | None = None
        if target_fn is not None and not bool(target_fn.isExternal()):
            ep = target_fn.getEntryPoint()
            if bool(ep.isMemoryAddress()):
                target_fn_addr = Address(int(ep.getOffset()))
        by_slot[slot_va] = PeRelocCodePtrRow(
            slot_address=Address(slot_va),
            target_address=Address(target_va),
            source_section=src_section,
            target_function_address=target_fn_addr,
        )

    for slot_va in sorted(by_slot):
        yield by_slot[slot_va]


def iter_pe_function_exits(program: Any) -> Iterator[PeFunctionExitRow]:
    """Decode every PE32 memory function body with `iced_x86` to record physical exit mechanics."""
    exec_blocks = _load_exec_block_bytes(program)
    fm = program.getFunctionManager()

    for fn in _iter_java_or_py(fm.getFunctions(True)):
        if bool(fn.isExternal()):
            continue
        ep = fn.getEntryPoint()
        if not bool(ep.isMemoryAddress()):
            continue
        ep_va = int(ep.getOffset())
        body_ranges: list[tuple[int, int]] = []
        for rng in _iter_java_or_py(fn.getBody().getAddressRanges()):
            lo = int(rng.getMinAddress().getOffset())
            hi = int(rng.getMaxAddress().getOffset()) + 1
            if hi > lo:
                body_ranges.append((lo, hi))

        ret_count = 0
        ret_imms: set[int] = set()
        has_ret_zero = False
        has_ret_imm16 = False
        has_tail_jump = False
        has_int3_or_ud2 = False

        for lo, hi in body_ranges:
            chunk = _slice_block_bytes(exec_blocks, lo, hi)
            if not chunk:
                continue
            for insn in Decoder(32, chunk, ip=lo):
                mnem = insn.mnemonic
                if mnem == Mnemonic.RET:
                    ret_count += 1
                    if insn.op_count == 1 and insn.immediate16 > 0:
                        has_ret_imm16 = True
                        ret_imms.add(int(insn.immediate16))
                    else:
                        has_ret_zero = True
                elif insn.flow_control == FlowControl.UNCONDITIONAL_BRANCH:
                    target = int(insn.near_branch_target)
                    if target != 0 and not any(r_lo <= target < r_hi for r_lo, r_hi in body_ranges):
                        has_tail_jump = True
                elif mnem in (Mnemonic.INT3, Mnemonic.UD2):
                    has_int3_or_ud2 = True

        callee_pop_bytes: int | None
        if len(ret_imms) == 1:
            callee_pop_bytes = next(iter(ret_imms))
        elif len(ret_imms) == 0 and has_ret_zero:
            callee_pop_bytes = 0
        else:
            callee_pop_bytes = None

        yield PeFunctionExitRow(
            function_address=Address(ep_va),
            ret_count=ret_count,
            callee_pop_bytes=callee_pop_bytes,
            has_ret_zero=has_ret_zero,
            has_ret_imm16=has_ret_imm16,
            has_tail_jump=has_tail_jump,
            has_int3_or_ud2=has_int3_or_ud2,
        )


def run_pe32_metadata(
    program: Any,
    writer: ExtractStagingWriter,
    ctx: WorkspaceContext,
    *,
    prefix: str = "",
    on_progress: ProgressCallback = noop_progress,
    max_payload_mb: int = 512,
    decompile_timeout: int = 30,
) -> PassStats:
    """Extract PE32 physical tables (`pe_imports`, `pe_reloc_code_ptrs`, `pe_function_exits`)."""
    _ = (ctx, max_payload_mb, decompile_timeout)
    started = time.monotonic()

    _emit(on_progress, f"{prefix}: extracting pe_imports...")
    imp_cnt = _flush_batches(iter_pe_imports(program), writer.insert_pe_imports_batch)

    _emit(on_progress, f"{prefix}: extracting pe_reloc_code_ptrs...")
    reloc_cnt = _flush_batches(
        iter_pe_reloc_code_ptrs(program), writer.insert_pe_reloc_code_ptrs_batch
    )

    _emit(on_progress, f"{prefix}: extracting pe_function_exits...")
    exit_cnt = _flush_batches(
        iter_pe_function_exits(program), writer.insert_pe_function_exits_batch
    )

    return PassStats(
        pass_name=ExtractPassName.PE32_METADATA,
        duration_seconds=round(time.monotonic() - started, 3),
        counts=(
            ("pe_imports", imp_cnt),
            ("pe_reloc_code_ptrs", reloc_cnt),
            ("pe_function_exits", exit_cnt),
        ),
    )
