"""PE32 post-auto-analysis recovery pass: `.reloc` code targets, direct branches, and DATA xrefs."""

from __future__ import annotations

import bisect
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import Any, cast

from iced_x86 import Decoder, FlowControl, OpKind

from twdll._ghidra import runtime
from twdll.domain import AnalyzePassName, PassStats

_IMAGE_REL_BASED_HIGHLOW = 3
_DEFAULT_MAX_ROUNDS = 4


def _iter_java_or_py(obj: Any) -> Iterator[Any]:
    if isinstance(obj, Iterable):
        yield from obj
        return
    if hasattr(obj, "hasNext") and hasattr(obj, "next"):
        while bool(obj.hasNext()):
            yield obj.next()


_CLEARABLE_STRING_TYPES = frozenset({"string", "terminatedcstring", "unicode", "terminatedunicode"})


def _is_clearable_blocking_data(data: Any) -> bool:
    if data is None:
        return False
    dt = data.getDataType()
    name = str(dt.getName()).strip().lower() if dt is not None else ""
    if name == "undefined":
        return True
    if name.startswith("undefined") and name[len("undefined") :].isdigit():
        return True
    return name in _CLEARABLE_STRING_TYPES


def _merge_intervals(intervals: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged: list[tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        if end <= start:
            continue
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return merged


def _va_in_merged(va: int, merged: Sequence[tuple[int, int]], starts: Sequence[int]) -> bool:
    idx = bisect.bisect_right(starts, va) - 1
    return idx >= 0 and merged[idx][0] <= va < merged[idx][1]


def slice_block_bytes(
    exec_blocks: Sequence[tuple[int, int, bytes]], lo: int, hi: int
) -> bytes | None:
    if hi <= lo:
        return b""
    for start, end, data in exec_blocks:
        if start <= lo and hi <= end:
            return data[lo - start : hi - start]
    return None


def _read_block_bytes(block: Any, size: int) -> bytes:
    """Read `size` bytes from an initialized Ghidra `MemoryBlock`."""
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


def load_exec_block_bytes(program: Any) -> list[tuple[int, int, bytes]]:
    """Return sorted `(start_va, end_excl, raw_bytes)` for initialized executable blocks."""
    return load_block_bytes(program, lambda block: bool(block.isExecute()))


def load_block_bytes(
    program: Any, is_wanted: Callable[[Any], bool]
) -> list[tuple[int, int, bytes]]:
    """Return sorted `(start_va, end_excl, raw_bytes)` for the initialized blocks that qualify."""
    chunks: list[tuple[int, int, bytes]] = []
    mem = program.getMemory()
    for block in _iter_java_or_py(mem.getBlocks()):
        if not (
            bool(block.isLoaded())
            and not bool(block.isOverlay())
            and bool(block.isInitialized())
            and is_wanted(block)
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


def _collect_highlow_relocs(
    program: Any,
) -> tuple[list[tuple[int, int]], list[int], dict[int, int]]:
    """Return `(d2e_pairs, d2e_targets, e2e_by_slot)` for PE32 `HIGHLOW` relocations.

    Excludes targets that are themselves `HIGHLOW` relocation slots (embedded pointer tables
    inside executable sections).
    """
    mem = program.getMemory()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()
    highlow: list[tuple[int, int, bool, bool]] = []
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
        highlow.append((slot_va, target_va, bool(slot_blk.isExecute()), target_is_exec))

    d2e_pairs = [
        (slot_va, target_va)
        for slot_va, target_va, src_exec, dst_exec in highlow
        if not src_exec and dst_exec and target_va not in reloc_slots
    ]
    d2e_targets = sorted({target_va for _, target_va in d2e_pairs})
    e2e_by_slot = {
        slot_va: target_va
        for slot_va, target_va, src_exec, dst_exec in highlow
        if src_exec and dst_exec and target_va not in reloc_slots
    }
    return d2e_pairs, d2e_targets, e2e_by_slot


def _match_e2e_imm32_target(insn: Any, e2e_by_slot: dict[int, int]) -> int | None:
    """Return relocated exec target VA when `insn` carries a `.text->.text` `IMMEDIATE32`."""
    if not e2e_by_slot:
        return None
    if insn.op0_kind == OpKind.IMMEDIATE32 or insn.op1_kind == OpKind.IMMEDIATE32:
        imm_val = int(insn.immediate32) & 0xFFFFFFFF
        ip_va = int(insn.ip)
        for off in range(1, int(insn.len)):
            if e2e_by_slot.get(ip_va + off) == imm_val:
                return imm_val
    return None


def _find_direct_branch_and_imm_gaps(
    program: Any,
    exec_blocks: Sequence[tuple[int, int, bytes]],
    e2e_by_slot: dict[int, int],
) -> tuple[set[int], set[int], set[int], list[tuple[int, int]]]:
    """Find direct near `CALL`/`JMP`/`Jcc` gaps and `.text->.text` `IMMEDIATE32` code targets."""
    fm = program.getFunctionManager()
    listing = program.getListing()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()

    entry_addrs: set[int] = set()
    body_intervals: list[tuple[int, int]] = []
    zero_addr = addr_space.getAddress(0)
    body_set = program.getAddressFactory().getAddressSet(zero_addr, zero_addr)
    body_set.clear()

    for fn in _iter_java_or_py(fm.getFunctions(True)):
        if bool(fn.isExternal()):
            continue
        ep = fn.getEntryPoint()
        if bool(ep.isMemoryAddress()):
            entry_addrs.add(int(ep.getOffset()))
        body = fn.getBody()
        body_set.add(body)
        for rng in _iter_java_or_py(body.getAddressRanges()):
            lo = int(rng.getMinAddress().getOffset())
            hi = int(rng.getMaxAddress().getOffset()) + 1
            if hi > lo:
                body_intervals.append((lo, hi))

    merged_bodies = _merge_intervals(body_intervals)
    body_starts = [lo for lo, _ in merged_bodies]
    decoded_starts: set[int] = set()
    branch_candidates: list[tuple[int, int]] = []
    missing_call_targets: set[int] = set()
    missing_branch_targets: set[int] = set()
    missing_e2e_imm_targets: set[int] = set()
    e2e_imm_edges: list[tuple[int, int]] = []

    for lo, hi in merged_bodies:
        chunk = slice_block_bytes(exec_blocks, lo, hi)
        if not chunk:
            continue
        for insn in Decoder(32, chunk, ip=lo):
            if insn.is_invalid:
                continue
            ip_va = int(insn.ip)
            decoded_starts.add(ip_va)
            imm_target = _match_e2e_imm32_target(insn, e2e_by_slot)
            if (
                imm_target is not None
                and listing.getInstructionAt(addr_space.getAddress(ip_va)) is not None
            ):
                e2e_imm_edges.append((ip_va, imm_target))
                if fm.getFunctionContaining(addr_space.getAddress(imm_target)) is None:
                    missing_e2e_imm_targets.add(imm_target)
            fc = insn.flow_control
            target = int(insn.near_branch_target)
            if target == 0:
                continue
            if fc == FlowControl.CALL:
                if (
                    target != int(insn.next_ip)
                    and target not in entry_addrs
                    and listing.getInstructionAt(addr_space.getAddress(ip_va)) is not None
                ):
                    missing_call_targets.add(target)
            elif fc in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.CONDITIONAL_BRANCH):
                branch_candidates.append((ip_va, target))

    for src_va, target in branch_candidates:
        if target in decoded_starts and _va_in_merged(target, merged_bodies, body_starts):
            continue
        if listing.getInstructionAt(addr_space.getAddress(src_va)) is None:
            continue
        t_addr = addr_space.getAddress(target)
        if listing.getInstructionAt(t_addr) is None or fm.getFunctionContaining(t_addr) is None:
            missing_branch_targets.add(target)

    # Also close direct branches and imm32 code refs from loose instructions outside any function.
    addr_set_cls = program.getMemory().getLoadedAndInitializedAddressSet()
    for start, end, _ in exec_blocks:
        if end <= start:
            continue
        sec_set = addr_set_cls.intersectRange(
            addr_space.getAddress(start), addr_space.getAddress(end - 1)
        )
        uncovered = sec_set.subtract(body_set)
        for cu in _iter_java_or_py(listing.getInstructions(uncovered, True)):
            src_va = int(cu.getMinAddress().getOffset())
            cu_len = int(cu.getLength())
            chunk = slice_block_bytes(exec_blocks, src_va, src_va + cu_len)
            if not chunk:
                continue
            insn = Decoder(32, chunk, ip=src_va).decode()
            if insn.is_invalid:
                continue
            imm_target = _match_e2e_imm32_target(insn, e2e_by_slot)
            if imm_target is not None:
                e2e_imm_edges.append((src_va, imm_target))
                if fm.getFunctionContaining(addr_space.getAddress(imm_target)) is None:
                    missing_e2e_imm_targets.add(imm_target)
            fc = insn.flow_control
            target = int(insn.near_branch_target)
            if target == 0:
                continue
            if fc == FlowControl.CALL:
                if target != int(insn.next_ip) and target not in entry_addrs:
                    missing_call_targets.add(target)
            elif fc in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.CONDITIONAL_BRANCH):
                t_addr = addr_space.getAddress(target)
                if (
                    listing.getInstructionAt(t_addr) is None
                    or fm.getFunctionContaining(t_addr) is None
                ):
                    missing_branch_targets.add(target)

    return missing_call_targets, missing_branch_targets, missing_e2e_imm_targets, e2e_imm_edges


def _repair_outdated_bodies(program: Any) -> int:
    """Recompute every function that reaches code which belongs to no function."""
    address_set_cls = runtime.jclass("ghidra.program.model.address.AddressSet")
    create_fn_cmd_cls = runtime.jclass("ghidra.app.cmd.function.CreateFunctionCmd")
    monitor = runtime.jclass("ghidra.util.task.TaskMonitor").DUMMY
    functions = [
        fn
        for fn in _iter_java_or_py(program.getFunctionManager().getFunctions(True))
        if not bool(fn.isExternal())
    ]
    owned = address_set_cls()
    for fn in functions:
        owned.add(fn.getBody())

    repaired = 0
    tx_id = program.startTransaction("Repair outdated function bodies")
    committed = False
    try:
        for fn in functions:
            reached = create_fn_cmd_cls.getFunctionBody(program, fn.getEntryPoint(), False, monitor)
            if bool(reached.equals(fn.getBody())) or bool(reached.subtract(owned).isEmpty()):
                continue
            if bool(create_fn_cmd_cls.fixupFunctionBody(program, fn, monitor)):
                owned.add(fn.getBody())
                repaired += 1
        committed = True
    finally:
        program.endTransaction(tx_id, committed)
    return repaired


def run_pe32_reloc_recovery(
    program: Any,
    *,
    max_rounds: int = _DEFAULT_MAX_ROUNDS,
) -> PassStats:
    """Recover PE32 `.reloc` code targets, direct branch targets, and missing `DATA` xrefs."""
    started = time.monotonic()
    d2e_pairs, d2e_targets, e2e_by_slot = _collect_highlow_relocs(program)
    exec_blocks = load_exec_block_bytes(program)

    if not d2e_targets and not e2e_by_slot and not exec_blocks:
        return PassStats(
            pass_name=AnalyzePassName.PE32_RELOC_RECOVERY,
            duration_seconds=round(time.monotonic() - started, 3),
            counts=(
                ("rounds", 0),
                ("cleared_data", 0),
                ("disasm_seeds", 0),
                ("d2e_functions_created", 0),
                ("e2e_imm_functions_created", 0),
                ("branch_functions_created", 0),
                ("xrefs_added", 0),
                ("bodies_repaired", 0),
            ),
        )

    address_set_cls = runtime.jclass("ghidra.program.model.address.AddressSet")
    disassemble_cmd_cls = runtime.jclass("ghidra.app.cmd.disassemble.DisassembleCommand")
    create_fn_cmd_cls = runtime.jclass("ghidra.app.cmd.function.CreateFunctionCmd")
    task_monitor_cls = runtime.jclass("ghidra.util.task.TaskMonitor")
    ref_type_cls = runtime.jclass("ghidra.program.model.symbol.RefType")
    source_type_cls = runtime.jclass("ghidra.program.model.symbol.SourceType")

    addr_space = program.getAddressFactory().getDefaultAddressSpace()
    listing = program.getListing()
    fm = program.getFunctionManager()
    rm = program.getReferenceManager()

    rounds_run = 0
    total_cleared = 0
    total_disasm_seeds = 0
    total_d2e_fns = 0
    total_e2e_imm_fns = 0
    total_branch_fns = 0
    xrefs_added = 0
    converged_e2e_edges: list[tuple[int, int]] = []
    created_vas: list[int] = []

    tx_id = program.startTransaction("PE32 relocation and direct-branch recovery")
    committed = False
    try:
        for rnd in range(1, max_rounds + 1):
            rounds_run = rnd
            rnd_cleared = 0
            rnd_disasm = 0
            rnd_d2e_fns = 0
            rnd_e2e_imm_fns = 0
            rnd_branch_fns = 0

            if rnd == 1 and d2e_targets:
                d2e_seeds = address_set_cls()
                for va in d2e_targets:
                    addr = addr_space.getAddress(va)
                    if listing.getInstructionAt(addr) is None:
                        data = listing.getDefinedDataContaining(addr)
                        if _is_clearable_blocking_data(data):
                            listing.clearCodeUnits(
                                data.getMinAddress(), data.getMaxAddress(), False
                            )
                            rnd_cleared += 1
                            d2e_seeds.add(addr)
                        elif data is None:
                            d2e_seeds.add(addr)
                if not bool(d2e_seeds.isEmpty()):
                    rnd_disasm += int(d2e_seeds.getNumAddresses())
                    disassemble_cmd_cls(d2e_seeds, None, True).applyTo(
                        program, task_monitor_cls.DUMMY
                    )
                for va in d2e_targets:
                    addr = addr_space.getAddress(va)
                    if (
                        listing.getInstructionAt(addr) is not None
                        and fm.getFunctionContaining(addr) is None
                        and bool(create_fn_cmd_cls(addr).applyTo(program, task_monitor_cls.DUMMY))
                    ):
                        rnd_d2e_fns += 1
                        created_vas.append(va)

            missing_calls, missing_branches, missing_e2e_imm, e2e_imm_edges = (
                _find_direct_branch_and_imm_gaps(program, exec_blocks, e2e_by_slot)
            )
            converged_e2e_edges = e2e_imm_edges
            branch_seeds = address_set_cls()
            for va in sorted(missing_calls | missing_e2e_imm):
                addr = addr_space.getAddress(va)
                if listing.getInstructionAt(addr) is None:
                    data = listing.getDefinedDataContaining(addr)
                    if _is_clearable_blocking_data(data):
                        listing.clearCodeUnits(data.getMinAddress(), data.getMaxAddress(), False)
                        rnd_cleared += 1
                        branch_seeds.add(addr)
                    elif data is None:
                        branch_seeds.add(addr)
            for va in sorted(missing_branches):
                addr = addr_space.getAddress(va)
                if (
                    listing.getInstructionAt(addr) is None
                    and listing.getDefinedDataContaining(addr) is None
                ):
                    branch_seeds.add(addr)
            if not bool(branch_seeds.isEmpty()):
                rnd_disasm += int(branch_seeds.getNumAddresses())
                disassemble_cmd_cls(branch_seeds, None, True).applyTo(
                    program, task_monitor_cls.DUMMY
                )

            for va in sorted(missing_e2e_imm):
                addr = addr_space.getAddress(va)
                if (
                    listing.getInstructionAt(addr) is not None
                    and fm.getFunctionContaining(addr) is None
                    and bool(create_fn_cmd_cls(addr).applyTo(program, task_monitor_cls.DUMMY))
                ):
                    rnd_e2e_imm_fns += 1
                    created_vas.append(va)
            for va in sorted(missing_calls):
                addr = addr_space.getAddress(va)
                if (
                    listing.getInstructionAt(addr) is not None
                    and fm.getFunctionAt(addr) is None
                    and bool(create_fn_cmd_cls(addr).applyTo(program, task_monitor_cls.DUMMY))
                ):
                    rnd_branch_fns += 1
                    created_vas.append(va)
            for va in sorted(missing_branches):
                addr = addr_space.getAddress(va)
                if (
                    listing.getInstructionAt(addr) is not None
                    and fm.getFunctionContaining(addr) is None
                    and bool(create_fn_cmd_cls(addr).applyTo(program, task_monitor_cls.DUMMY))
                ):
                    rnd_branch_fns += 1
                    created_vas.append(va)

            total_cleared += rnd_cleared
            total_disasm_seeds += rnd_disasm
            total_d2e_fns += rnd_d2e_fns
            total_e2e_imm_fns += rnd_e2e_imm_fns
            total_branch_fns += rnd_branch_fns

            if (
                rnd_cleared == 0
                and rnd_disasm == 0
                and rnd_d2e_fns == 0
                and rnd_e2e_imm_fns == 0
                and rnd_branch_fns == 0
            ):
                break

        for src_va, target_va in (*d2e_pairs, *sorted(set(converged_e2e_edges))):
            s_addr = addr_space.getAddress(src_va)
            t_addr = addr_space.getAddress(target_va)
            exists = False
            for ref in _iter_java_or_py(rm.getReferencesFrom(s_addr)):
                to_addr = ref.getToAddress()
                if bool(to_addr.isMemoryAddress()) and int(to_addr.getOffset()) == target_va:
                    exists = True
                    break
            if not exists:
                rm.addMemoryReference(
                    s_addr, t_addr, ref_type_cls.DATA, source_type_cls.ANALYSIS, 0
                )
                xrefs_added += 1

        committed = True
    finally:
        program.endTransaction(tx_id, committed)

    if created_vas:
        created_bodies = address_set_cls()
        for va in created_vas:
            created_bodies.add(fm.getFunctionAt(addr_space.getAddress(va)).getBody())
        runtime.analyze_address_set(program, created_bodies)
    # Analysis redraws some boundaries and can leave out code that the function jumps to.
    bodies_repaired = _repair_outdated_bodies(program)

    return PassStats(
        pass_name=AnalyzePassName.PE32_RELOC_RECOVERY,
        duration_seconds=round(time.monotonic() - started, 3),
        counts=(
            ("rounds", rounds_run),
            ("cleared_data", total_cleared),
            ("disasm_seeds", total_disasm_seeds),
            ("d2e_functions_created", total_d2e_fns),
            ("e2e_imm_functions_created", total_e2e_imm_fns),
            ("branch_functions_created", total_branch_fns),
            ("xrefs_added", xrefs_added),
            ("bodies_repaired", bodies_repaired),
        ),
    )
