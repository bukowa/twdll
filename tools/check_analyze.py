"""Binary-physics, coverage, and empirical census checks for `.twdll/analyze/`."""

from __future__ import annotations

import bisect
import json
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from _pe32 import Pe32Info, inspect_pe32_file
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from iced_x86 import Decoder, FlowControl, Mnemonic, OpKind
from twdll._ghidra import open_ghidra_program_readonly, start_ghidra
from twdll.domain import (
    BINARY_SPECS,
    BinaryArch,
    BinaryName,
    BinarySpec,
    WorkspaceContext,
    active_binaries,
    compute_file_sha256,
)

_PAD_BYTES = frozenset({0x00, 0x90, 0xCC})
_PE32_INFO_CACHE: dict[tuple[Path, int, int], Pe32Info] = {}


def _get_pe32_info(binary_path: Path) -> Pe32Info:
    st = binary_path.stat()
    key = (binary_path.resolve(), st.st_mtime_ns, st.st_size)
    cached = _PE32_INFO_CACHE.get(key)
    if cached is None:
        cached = inspect_pe32_file(binary_path)
        _PE32_INFO_CACHE[key] = cached
    return cached


def _iter_java_or_py(obj: Any) -> Iterator[Any]:
    if hasattr(obj, "hasNext") and hasattr(obj, "next"):
        while bool(obj.hasNext()):
            yield obj.next()
    else:
        yield from obj


def _collect_memory_function_entries(program: Any) -> set[int]:
    entries: set[int] = set()
    for fn in _iter_java_or_py(program.getFunctionManager().getFunctions(True)):
        if bool(fn.isExternal()):
            continue
        ep = fn.getEntryPoint()
        if bool(ep.isMemoryAddress()):
            entries.add(int(ep.getOffset()))
    return entries


def _load_exec_section_bytes(
    binary_path: Path, sections: Sequence[_SectionInfo]
) -> list[tuple[int, int, bytes]]:
    chunks: list[tuple[int, int, bytes]] = []
    with binary_path.open("rb") as stream:
        for sec in sections:
            if not sec.is_exec or not sec.is_initialized or sec.file_offset is None:
                continue
            read_len = min(sec.size, sec.raw_size)
            if read_len <= 0:
                continue
            stream.seek(sec.file_offset)
            data = stream.read(read_len)
            chunks.append((sec.start, sec.start + len(data), data))
    chunks.sort(key=lambda item: item[0])
    return chunks


def _slice_sec_bytes(
    sec_bytes_map: Sequence[tuple[int, int, bytes]], lo: int, hi: int
) -> bytes | None:
    if hi <= lo:
        return b""
    for start, end, data in sec_bytes_map:
        if start <= lo and hi <= end:
            return data[lo - start : hi - start]
    return None


def _va_in_merged(
    va: int, merged: Sequence[tuple[int, int]], starts: Sequence[int]
) -> bool:
    idx = bisect.bisect_right(starts, va) - 1
    return idx >= 0 and merged[idx][0] <= va < merged[idx][1]


def _read_program_range_bytes(program: Any, lo: int, hi: int) -> bytes:
    size = hi - lo
    if size <= 0:
        return b""
    mem = program.getMemory()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()
    buf = bytearray(size)
    if hasattr(mem, "getBytes"):
        read_fn = mem.getBytes
        res = read_fn(addr_space.getAddress(lo), buf)
        if isinstance(res, bytes | bytearray):
            return bytes(res[:size])
        return bytes(buf)
    for idx in range(size):
        buf[idx] = int(mem.getByte(addr_space.getAddress(lo + idx))) & 0xFF
    return bytes(buf)


@dataclass(frozen=True)
class AnalyzeCheckContext:
    ctx: WorkspaceContext
    spec: BinarySpec
    binary_path: Path
    gpr_path: Path
    rep_dir: Path
    meta_path: Path
    report_path: Path


@dataclass(frozen=True)
class AnalyzeRule:
    name: str
    fn: Callable[[AnalyzeCheckContext, Any | None], list[str]]
    arch: BinaryArch | None = None
    binaries: tuple[BinaryName, ...] | None = None
    requires_program: bool = False


@dataclass(frozen=True)
class _SectionInfo:
    name: str
    start: int
    end_excl: int
    size: int
    is_read: bool
    is_write: bool
    is_exec: bool
    is_initialized: bool
    file_offset: int | None
    raw_size: int


_ANALYZE_RULES: list[AnalyzeRule] = []


def analyze_rule(
    name: str,
    *,
    arch: BinaryArch | None = None,
    binaries: tuple[BinaryName, ...] | None = None,
    requires_program: bool = False,
) -> Callable[
    [Callable[[AnalyzeCheckContext, Any | None], list[str]]],
    Callable[[AnalyzeCheckContext, Any | None], list[str]],
]:
    def _register(
        fn: Callable[[AnalyzeCheckContext, Any | None], list[str]],
    ) -> Callable[[AnalyzeCheckContext, Any | None], list[str]]:
        _ANALYZE_RULES.append(
            AnalyzeRule(
                name=name,
                fn=fn,
                arch=arch,
                binaries=binaries,
                requires_program=requires_program,
            )
        )
        return fn

    return _register


def _build_check_context(
    ctx: WorkspaceContext, spec: BinarySpec
) -> AnalyzeCheckContext:
    return AnalyzeCheckContext(
        ctx=ctx,
        spec=spec,
        binary_path=ctx.paths.staged_binary_path(spec.name),
        gpr_path=ctx.paths.ghidra_gpr_path(spec.name),
        rep_dir=ctx.paths.ghidra_rep_dir(spec.name),
        meta_path=ctx.paths.analyze_meta_path(spec.name),
        report_path=ctx.paths.analyze_report_path(spec.name),
    )


def _extract_binary_sections(
    spec: BinarySpec,
    binary_path: Path,
    *,
    pe_info: Pe32Info | None = None,
) -> list[_SectionInfo]:
    """Return physical allocated sections (`[start, end_excl)`) from ELF64 or PE32."""
    sections: list[_SectionInfo] = []
    match spec.arch:
        case BinaryArch.ELF64:
            with binary_path.open("rb") as stream:
                elf = ELFFile(stream)
                for sec in elf.iter_sections():
                    flags = int(sec["sh_flags"])
                    if not (flags & SH_FLAGS.SHF_ALLOC):
                        continue
                    vaddr = int(sec["sh_addr"])
                    size = int(sec["sh_size"])
                    if vaddr <= 0 or size <= 0:
                        continue
                    is_init = str(sec["sh_type"]) != "SHT_NOBITS"
                    foff = int(sec["sh_offset"]) if is_init else None
                    sections.append(
                        _SectionInfo(
                            name=str(sec.name),
                            start=vaddr,
                            end_excl=vaddr + size,
                            size=size,
                            is_read=True,
                            is_write=bool(flags & SH_FLAGS.SHF_WRITE),
                            is_exec=bool(flags & SH_FLAGS.SHF_EXECINSTR),
                            is_initialized=is_init,
                            file_offset=foff,
                            raw_size=size if is_init else 0,
                        )
                    )
        case BinaryArch.PE32:
            info = pe_info if pe_info is not None else _get_pe32_info(binary_path)
            for sec in info.sections:
                size = max(sec.virtual_size, sec.raw_size)
                is_init = sec.raw_size > 0 and sec.raw_offset > 0
                sections.append(
                    _SectionInfo(
                        name=sec.name,
                        start=sec.va,
                        end_excl=sec.va + size,
                        size=size,
                        is_read=sec.is_read,
                        is_write=sec.is_write,
                        is_exec=sec.is_exec,
                        is_initialized=is_init,
                        file_offset=sec.raw_offset if is_init else None,
                        raw_size=sec.raw_size,
                    )
                )
    return sections


def _parse_elf64_defined_func_addrs(binary_path: Path) -> set[int]:
    """Return defined `.text` `STT_FUNC` (`st_size > 0`) virtual addresses from ELF64 `.symtab`."""
    func_addrs: set[int] = set()
    with binary_path.open("rb") as stream:
        elf = ELFFile(stream)
        exec_sh_indices = {
            idx
            for idx, sec in enumerate(elf.iter_sections())
            if int(sec["sh_flags"]) & SH_FLAGS.SHF_EXECINSTR
        }
        for sec in elf.iter_sections():
            if (
                not isinstance(sec, SymbolTableSection)
                or sec["sh_type"] != "SHT_SYMTAB"
            ):
                continue
            for sym in sec.iter_symbols():
                entry = sym.entry
                shndx = entry["st_shndx"]
                if (
                    entry["st_info"]["type"] == "STT_FUNC"
                    and isinstance(shndx, int)
                    and shndx in exec_sh_indices
                    and int(entry["st_size"]) > 0
                    and int(entry["st_value"]) > 0
                ):
                    func_addrs.add(int(entry["st_value"]))
    return func_addrs


def _parse_pe32_reloc_code_targets(
    binary_path: Path,
    *,
    pe_info: Pe32Info | None = None,
) -> set[int]:
    """Return exec code target VAs pointed to by `.reloc` (`HIGHLOW`) slots in non-exec sections.

    Excludes target VAs that are themselves `HIGHLOW` relocation slots (embedded pointer tables
    inside `.text`, such as `0x10001000`/`0x10001070`).
    """
    info = pe_info if pe_info is not None else _get_pe32_info(binary_path)
    reloc_slots = {reloc.slot_va for reloc in info.relocs}
    return {
        reloc.target_va
        for reloc in info.relocs
        if not reloc.source_is_exec
        and reloc.target_is_exec
        and reloc.target_va not in reloc_slots
    }


def _merge_intervals(intervals: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge half-open `[start, end)` intervals."""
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


def _subtract_intervals(
    base: Sequence[tuple[int, int]], remove: Sequence[tuple[int, int]]
) -> list[tuple[int, int]]:
    """Return `base \\ remove` for sorted disjoint half-open `[start, end)` intervals."""
    if not base or not remove:
        return list(base)
    out: list[tuple[int, int]] = []
    r_idx = 0
    r_len = len(remove)
    for b_start, b_end in base:
        cur = b_start
        while r_idx < r_len and remove[r_idx][1] <= cur:
            r_idx += 1
        scan = r_idx
        while scan < r_len and remove[scan][0] < b_end:
            r_start, r_end = remove[scan]
            if r_start > cur:
                out.append((cur, min(r_start, b_end)))
            cur = max(cur, r_end)
            if cur >= b_end:
                break
            scan += 1
        if cur < b_end:
            out.append((cur, b_end))
    return out


def _intersect_intervals(
    left: Sequence[tuple[int, int]], right: Sequence[tuple[int, int]]
) -> list[tuple[int, int]]:
    """Return `left & right` for sorted disjoint half-open `[start, end)` intervals."""
    out: list[tuple[int, int]] = []
    i = 0
    j = 0
    while i < len(left) and j < len(right):
        lo = max(left[i][0], right[j][0])
        hi = min(left[i][1], right[j][1])
        if lo < hi:
            out.append((lo, hi))
        if left[i][1] < right[j][1]:
            i += 1
        else:
            j += 1
    return out


def _interval_bytes(intervals: Sequence[tuple[int, int]]) -> int:
    return sum(end - start for start, end in intervals)


def _in_sections(va: int, sections: Sequence[_SectionInfo]) -> _SectionInfo | None:
    for sec in sections:
        if sec.start <= va < sec.end_excl:
            return sec
    return None


@analyze_rule("project_meta_and_hash")
def _rule_project_meta_and_hash(
    actx: AnalyzeCheckContext, _program: Any | None
) -> list[str]:
    failures: list[str] = []
    if not actx.binary_path.is_file():
        return [f"staged binary missing: {actx.binary_path}"]
    if not actx.gpr_path.is_file() or not actx.rep_dir.is_dir():
        return [f"Ghidra project missing: {actx.gpr_path}"]
    if not actx.meta_path.is_file():
        return [f"analyze metadata missing: {actx.meta_path}"]

    meta = json.loads(actx.meta_path.read_text(encoding="utf-8"))
    actual_sha = compute_file_sha256(actx.binary_path)
    if meta.get("binary_sha256") != actual_sha:
        failures.append(
            f"meta binary_sha256={meta.get('binary_sha256')} != staged sha256={actual_sha}"
        )
    return failures


@analyze_rule("ghidra_analyzed_and_coverage", requires_program=True)
def _rule_ghidra_analyzed_and_coverage(
    actx: AnalyzeCheckContext, program: Any | None
) -> list[str]:
    assert program is not None
    failures: list[str] = []
    props = program.getOptions("Program Information")
    if not bool(props.getBoolean("Analyzed", False)):
        failures.append("Ghidra Program Information 'Analyzed' flag is False")

    fm = program.getFunctionManager()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()
    entry_addrs: set[int] = set()
    for fn in fm.getFunctions(True):
        if bool(fn.isExternal()):
            continue
        ep = fn.getEntryPoint()
        if bool(ep.isMemoryAddress()):
            entry_addrs.add(int(ep.getOffset()))

    if not entry_addrs:
        return [*failures, "Ghidra FunctionManager contains 0 memory functions"]

    match actx.spec.arch:
        case BinaryArch.ELF64:
            sym_funcs = _parse_elf64_defined_func_addrs(actx.binary_path)
            missing = [
                va
                for va in sorted(sym_funcs)
                if va not in entry_addrs
                and fm.getFunctionContaining(addr_space.getAddress(va)) is None
            ]
            if missing:
                sample = [hex(x) for x in missing[:8]]
                failures.append(
                    f"{len(missing)}/{len(sym_funcs)} ELF .symtab STT_FUNC addresses missing in Ghidra: {sample}"
                )
        case BinaryArch.PE32:
            reloc_targets = _parse_pe32_reloc_code_targets(actx.binary_path)
            missing_entries = [
                va
                for va in sorted(reloc_targets)
                if va not in entry_addrs
                and fm.getFunctionContaining(addr_space.getAddress(va)) is None
            ]
            if missing_entries:
                sample = [hex(x) for x in missing_entries[:8]]
                failures.append(
                    f"{len(missing_entries)}/{len(reloc_targets)} PE32 .reloc data->.text pointers "
                    f"lack any Ghidra function (vtable/callback gap): {sample}"
                )
    return failures


@analyze_rule("program_structural_integrity", requires_program=True)
def _rule_program_structural_integrity(
    actx: AnalyzeCheckContext, program: Any | None
) -> list[str]:
    assert program is not None
    failures: list[str] = []
    pe_info = (
        _get_pe32_info(actx.binary_path) if actx.spec.arch == BinaryArch.PE32 else None
    )
    binary_sections = _extract_binary_sections(
        actx.spec, actx.binary_path, pe_info=pe_info
    )
    phys_exec = [s for s in binary_sections if s.is_exec and s.is_initialized]

    if actx.spec.arch == BinaryArch.PE32:
        # PE32 sections map 1:1 to OS page permissions (unlike ELF64 PT_LOAD RX segments).
        parity = _collect_section_parity(program, binary_sections)
        exec_mismatches = parity["exec_mismatches"]
        assert isinstance(exec_mismatches, list)
        if exec_mismatches:
            failures.append(
                f"{len(exec_mismatches)} section exec-permission mismatch(es): {exec_mismatches[:5]}"
            )

    fn_summary, _, _, _ = _collect_function_census(program, phys_exec)
    overlap_pairs = fn_summary["overlapping_body_pairs"]
    assert isinstance(overlap_pairs, int)
    if overlap_pairs > 0:
        failures.append(
            f"{overlap_pairs} overlapping function body pair(s): "
            f"{fn_summary['overlapping_body_samples']}"
        )
    null_thunks = fn_summary["null_target_thunks"]
    assert isinstance(null_thunks, int)
    if null_thunks > 0:
        failures.append(f"{null_thunks} thunk function(s) have NULL thunk target")

    mem = program.getMemory()
    outside_exec: list[str] = []
    for fn in _iter_java_or_py(program.getFunctionManager().getFunctions(True)):
        if bool(fn.isExternal()):
            continue
        ep = fn.getEntryPoint()
        if not bool(ep.isMemoryAddress()):
            continue
        ep_va = int(ep.getOffset())
        blk = mem.getBlock(ep)
        if (
            blk is not None
            and str(blk.getName()) == "EXTERNAL"
            and not bool(blk.isInitialized())
        ):
            continue
        if actx.spec.arch == BinaryArch.PE32:
            if _in_sections(ep_va, phys_exec) is not None:
                continue
        elif blk is not None and bool(blk.isExecute()) and bool(blk.isInitialized()):
            continue
        blk_name = str(blk.getName()) if blk is not None else "<none>"
        outside_exec.append(f"{hex(ep_va)} ({fn.getName()} in {blk_name})")

    if outside_exec:
        failures.append(
            f"{len(outside_exec)} function(s) outside initialized executable sections: "
            f"{outside_exec[:8]}"
        )
    return failures


@analyze_rule("pe32_reloc_table_parity", arch=BinaryArch.PE32, requires_program=True)
def _rule_pe32_reloc_table_parity(
    actx: AnalyzeCheckContext, program: Any | None
) -> list[str]:
    assert program is not None
    pe_info = _get_pe32_info(actx.binary_path)
    expected = {(reloc.slot_va, reloc.target_va) for reloc in pe_info.relocs}

    mem = program.getMemory()
    ghidra_pairs: set[tuple[int, int]] = set()
    unreadable: list[str] = []
    for reloc in _iter_java_or_py(program.getRelocationTable().getRelocations()):
        if int(reloc.getType()) != 3:
            continue
        addr = reloc.getAddress()
        slot_va = int(addr.getOffset())
        blk = mem.getBlock(addr)
        if blk is None or not bool(blk.isInitialized()):
            unreadable.append(hex(slot_va))
            continue
        target_va = int(mem.getInt(addr)) & 0xFFFFFFFF
        ghidra_pairs.add((slot_va, target_va))

    failures: list[str] = []
    if unreadable:
        failures.append(
            f"{len(unreadable)} Ghidra HIGHLOW relocation slot(s) unreadable: {unreadable[:8]}"
        )
    missing = sorted(expected - ghidra_pairs)
    extra = sorted(ghidra_pairs - expected)
    if missing:
        sample = [(hex(s), hex(t)) for s, t in missing[:8]]
        failures.append(
            f"{len(missing)}/{len(expected)} PE32 HIGHLOW relocations missing/mismatched in Ghidra: {sample}"
        )
    if extra:
        sample = [(hex(s), hex(t)) for s, t in extra[:8]]
        failures.append(
            f"{len(extra)} unexpected Ghidra HIGHLOW relocation(s) absent from PE32 .reloc: {sample}"
        )
    return failures


@analyze_rule("pe32_exec_roots", arch=BinaryArch.PE32, requires_program=True)
def _rule_pe32_exec_roots(actx: AnalyzeCheckContext, program: Any | None) -> list[str]:
    assert program is not None
    pe_info = _get_pe32_info(actx.binary_path)
    entry_addrs = _collect_memory_function_entries(program)
    missing = sorted(va for va in pe_info.exec_root_vas if va not in entry_addrs)
    if not missing:
        return []
    sample = [hex(x) for x in missing[:8]]
    return [
        (
            f"{len(missing)}/{len(pe_info.exec_root_vas)} PE32 executable root(s) "
            f"missing exact Ghidra function entry: {sample}"
        )
    ]


@analyze_rule("pe32_rtti_slot0", arch=BinaryArch.PE32, requires_program=True)
def _rule_pe32_rtti_slot0(actx: AnalyzeCheckContext, program: Any | None) -> list[str]:
    assert program is not None
    pe_info = _get_pe32_info(actx.binary_path)
    expected = {
        col.vtable_slot0_va
        for col in pe_info.rtti_cols
        if col.vtable_slot0_va is not None
    }
    entry_addrs = _collect_memory_function_entries(program)
    missing = sorted(va for va in expected if va not in entry_addrs)
    if not missing:
        return []
    sample = [hex(x) for x in missing[:8]]
    return [
        (
            f"{len(missing)}/{len(expected)} PE32 RTTI vtable slot-0 target(s) "
            f"missing exact Ghidra function entry: {sample}"
        )
    ]


@analyze_rule(
    "pe32_reloc_data_to_text_defined",
    arch=BinaryArch.PE32,
    requires_program=True,
)
def _rule_pe32_reloc_data_to_text_defined(
    actx: AnalyzeCheckContext, program: Any | None
) -> list[str]:
    assert program is not None
    pe_info = _get_pe32_info(actx.binary_path)
    targets = sorted(_parse_pe32_reloc_code_targets(actx.binary_path, pe_info=pe_info))
    listing = program.getListing()
    fm = program.getFunctionManager()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()

    missing_insn: list[int] = []
    missing_func: list[int] = []
    for va in targets:
        addr = addr_space.getAddress(va)
        if listing.getInstructionAt(addr) is None:
            missing_insn.append(va)
        if fm.getFunctionContaining(addr) is None:
            missing_func.append(va)

    failures: list[str] = []
    if missing_insn:
        sample = [hex(x) for x in missing_insn[:8]]
        failures.append(
            f"{len(missing_insn)}/{len(targets)} non-exec->exec HIGHLOW target(s) "
            f"lack a defined Ghidra instruction: {sample}"
        )
    if missing_func:
        sample = [hex(x) for x in missing_func[:8]]
        failures.append(
            f"{len(missing_func)}/{len(targets)} non-exec->exec HIGHLOW target(s) "
            f"not inside any Ghidra function: {sample}"
        )
    return failures


def _check_pe32_direct_branch_closure(
    program: Any,
    *,
    sec_bytes_map: Sequence[tuple[int, int, bytes]] | None = None,
) -> list[str]:
    """Verify direct near CALL/JMP/Jcc targets across Ghidra decoded instructions."""
    fm = program.getFunctionManager()
    listing = program.getListing()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()

    entry_addrs: set[int] = set()
    body_intervals: list[tuple[int, int]] = []
    body_set: Any | None = None
    if sec_bytes_map is not None:
        zero_addr = addr_space.getAddress(0)
        body_set = program.getAddressFactory().getAddressSet(zero_addr, zero_addr)
        body_set.clear()

    for fn in _iter_java_or_py(fm.getFunctions(True)):
        if bool(fn.isExternal()):
            continue
        ep = fn.getEntryPoint()
        if bool(ep.isMemoryAddress()):
            entry_addrs.add(int(ep.getOffset()))
        if sec_bytes_map is not None:
            body = fn.getBody()
            assert body_set is not None
            body_set.add(body)
            for r in _iter_java_or_py(body.getAddressRanges()):
                lo = int(r.getMinAddress().getOffset())
                hi = int(r.getMaxAddress().getOffset()) + 1
                if hi > lo:
                    body_intervals.append((lo, hi))

    bad_calls: list[tuple[int, int]] = []
    bad_branches: list[tuple[int, int]] = []

    def _check_insn(insn: Any, *, confirm_src: bool) -> None:
        fc = insn.flow_control
        target = int(insn.near_branch_target)
        if target == 0:
            return
        src_va = int(insn.ip)
        if fc == FlowControl.CALL:
            if target == int(insn.next_ip):
                return
            if target not in entry_addrs:
                if (
                    confirm_src
                    and listing.getInstructionAt(addr_space.getAddress(src_va)) is None
                ):
                    return
                bad_calls.append((src_va, target))
        elif fc in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.CONDITIONAL_BRANCH):
            if confirm_src:
                # Checked in bulk after collecting decoded_starts for fast path.
                return
            t_addr = addr_space.getAddress(target)
            if (
                listing.getInstructionAt(t_addr) is None
                or fm.getFunctionContaining(t_addr) is None
            ):
                bad_branches.append((src_va, target))

    if sec_bytes_map is None:
        for cu in _iter_java_or_py(listing.getInstructions(True)):
            src_va = int(cu.getMinAddress().getOffset())
            raw = bytes(int(b) & 0xFF for b in cu.getBytes())
            if not raw:
                continue
            insn = Decoder(32, raw, ip=src_va).decode()
            _check_insn(insn, confirm_src=False)
    else:
        merged_bodies = _merge_intervals(body_intervals)
        body_starts = [lo for lo, _ in merged_bodies]
        decoded_starts: set[int] = set()
        branch_candidates: list[tuple[int, int]] = []

        for lo, hi in merged_bodies:
            chunk = _slice_sec_bytes(sec_bytes_map, lo, hi)
            if chunk is None:
                continue
            for insn in Decoder(32, chunk, ip=lo):
                ip_va = int(insn.ip)
                decoded_starts.add(ip_va)
                fc = insn.flow_control
                if fc == FlowControl.CALL:
                    _check_insn(insn, confirm_src=True)
                elif fc in (
                    FlowControl.UNCONDITIONAL_BRANCH,
                    FlowControl.CONDITIONAL_BRANCH,
                ):
                    target = int(insn.near_branch_target)
                    if target != 0:
                        branch_candidates.append((ip_va, target))

        for src_va, target in branch_candidates:
            if target in decoded_starts and _va_in_merged(
                target, merged_bodies, body_starts
            ):
                continue
            if listing.getInstructionAt(addr_space.getAddress(src_va)) is None:
                continue
            t_addr = addr_space.getAddress(target)
            if (
                listing.getInstructionAt(t_addr) is None
                or fm.getFunctionContaining(t_addr) is None
            ):
                bad_branches.append((src_va, target))

        # Also inspect decoded instructions outside any function body.
        assert body_set is not None
        addr_set_cls = program.getMemory().getLoadedAndInitializedAddressSet()
        for start, end, _ in sec_bytes_map:
            if end <= start:
                continue
            sec_set = addr_set_cls.intersectRange(
                addr_space.getAddress(start), addr_space.getAddress(end - 1)
            )
            uncovered = sec_set.subtract(body_set)
            for cu in _iter_java_or_py(listing.getInstructions(uncovered, True)):
                src_va = int(cu.getMinAddress().getOffset())
                cu_len = int(cu.getLength())
                chunk = _slice_sec_bytes(sec_bytes_map, src_va, src_va + cu_len)
                if not chunk:
                    continue
                insn = Decoder(32, chunk, ip=src_va).decode()
                _check_insn(insn, confirm_src=False)

    failures: list[str] = []
    if bad_calls:
        sample = [f"{hex(s)}->{hex(t)}" for s, t in bad_calls[:8]]
        failures.append(
            f"{len(bad_calls)} direct CALL instruction(s) do not target a Ghidra function entry: {sample}"
        )
    if bad_branches:
        sample = [f"{hex(s)}->{hex(t)}" for s, t in bad_branches[:8]]
        failures.append(
            f"{len(bad_branches)} direct JMP/Jcc instruction(s) miss a defined instruction inside a function: {sample}"
        )
    return failures


@analyze_rule("pe32_direct_branch_closure", arch=BinaryArch.PE32, requires_program=True)
def _rule_pe32_direct_branch_closure(
    actx: AnalyzeCheckContext, program: Any | None
) -> list[str]:
    assert program is not None
    pe_info = _get_pe32_info(actx.binary_path)
    binary_sections = _extract_binary_sections(
        actx.spec, actx.binary_path, pe_info=pe_info
    )
    sec_bytes_map = _load_exec_section_bytes(actx.binary_path, binary_sections)
    return _check_pe32_direct_branch_closure(program, sec_bytes_map=sec_bytes_map)


def _check_pe32_reloc_text_imm32_defined(
    program: Any,
    e2e_by_slot: dict[int, int],
    *,
    sec_bytes_map: Sequence[tuple[int, int, bytes]],
) -> list[str]:
    """Verify every `.text->.text` `IMMEDIATE32` reloc target is defined inside a function."""
    if not e2e_by_slot:
        return []
    fm = program.getFunctionManager()
    listing = program.getListing()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()

    body_intervals: list[tuple[int, int]] = []
    zero_addr = addr_space.getAddress(0)
    body_set = program.getAddressFactory().getAddressSet(zero_addr, zero_addr)
    body_set.clear()

    for fn in _iter_java_or_py(fm.getFunctions(True)):
        if bool(fn.isExternal()):
            continue
        body = fn.getBody()
        body_set.add(body)
        for r in _iter_java_or_py(body.getAddressRanges()):
            lo = int(r.getMinAddress().getOffset())
            hi = int(r.getMaxAddress().getOffset()) + 1
            if hi > lo:
                body_intervals.append((lo, hi))

    merged_bodies = _merge_intervals(body_intervals)
    imm_targets: set[int] = set()

    def _collect_imm(insn: Any, *, confirm_src: bool) -> None:
        if insn.is_invalid:
            return
        if insn.op0_kind == OpKind.IMMEDIATE32 or insn.op1_kind == OpKind.IMMEDIATE32:
            imm_val = int(insn.immediate32) & 0xFFFFFFFF
            ip_va = int(insn.ip)
            if any(
                e2e_by_slot.get(ip_va + off) == imm_val
                for off in range(1, int(insn.len))
            ):
                if (
                    confirm_src
                    and listing.getInstructionAt(addr_space.getAddress(ip_va)) is None
                ):
                    return
                imm_targets.add(imm_val)

    for lo, hi in merged_bodies:
        chunk = _slice_sec_bytes(sec_bytes_map, lo, hi)
        if not chunk:
            continue
        for insn in Decoder(32, chunk, ip=lo):
            _collect_imm(insn, confirm_src=True)

    addr_set_cls = program.getMemory().getLoadedAndInitializedAddressSet()
    for start, end, _ in sec_bytes_map:
        if end <= start:
            continue
        sec_set = addr_set_cls.intersectRange(
            addr_space.getAddress(start), addr_space.getAddress(end - 1)
        )
        uncovered = sec_set.subtract(body_set)
        for cu in _iter_java_or_py(listing.getInstructions(uncovered, True)):
            src_va = int(cu.getMinAddress().getOffset())
            cu_len = int(cu.getLength())
            chunk = _slice_sec_bytes(sec_bytes_map, src_va, src_va + cu_len)
            if not chunk:
                continue
            _collect_imm(Decoder(32, chunk, ip=src_va).decode(), confirm_src=False)

    missing_insn: list[int] = []
    missing_func: list[int] = []
    for va in sorted(imm_targets):
        addr = addr_space.getAddress(va)
        if listing.getInstructionAt(addr) is None:
            missing_insn.append(va)
        if fm.getFunctionContaining(addr) is None:
            missing_func.append(va)

    failures: list[str] = []
    if missing_insn:
        sample = [hex(x) for x in missing_insn[:8]]
        failures.append(
            f"{len(missing_insn)}/{len(imm_targets)} exec->exec IMMEDIATE32 HIGHLOW target(s) "
            f"lack a defined Ghidra instruction: {sample}"
        )
    if missing_func:
        sample = [hex(x) for x in missing_func[:8]]
        failures.append(
            f"{len(missing_func)}/{len(imm_targets)} exec->exec IMMEDIATE32 HIGHLOW target(s) "
            f"not inside any Ghidra function: {sample}"
        )
    return failures


@analyze_rule(
    "pe32_reloc_text_imm32_defined",
    arch=BinaryArch.PE32,
    requires_program=True,
)
def _rule_pe32_reloc_text_imm32_defined(
    actx: AnalyzeCheckContext, program: Any | None
) -> list[str]:
    assert program is not None
    pe_info = _get_pe32_info(actx.binary_path)
    reloc_slots = {reloc.slot_va for reloc in pe_info.relocs}
    e2e_by_slot = {
        reloc.slot_va: reloc.target_va
        for reloc in pe_info.relocs
        if reloc.source_is_exec
        and reloc.target_is_exec
        and reloc.target_va not in reloc_slots
    }
    binary_sections = _extract_binary_sections(
        actx.spec, actx.binary_path, pe_info=pe_info
    )
    sec_bytes_map = _load_exec_section_bytes(actx.binary_path, binary_sections)
    return _check_pe32_reloc_text_imm32_defined(
        program, e2e_by_slot, sec_bytes_map=sec_bytes_map
    )


def _check_pe32_ret_imm16_boundary_consistency(
    program: Any,
    *,
    sec_bytes_map: Sequence[tuple[int, int, bytes]] | None = None,
) -> list[str]:
    """Flag any PE32 function whose body contains >1 distinct non-zero `RET imm16` values."""
    conflicts: list[str] = []
    for fn in _iter_java_or_py(program.getFunctionManager().getFunctions(True)):
        if bool(fn.isExternal()):
            continue
        ep = fn.getEntryPoint()
        if not bool(ep.isMemoryAddress()):
            continue
        ret_imms: set[int] = set()
        for r in _iter_java_or_py(fn.getBody().getAddressRanges()):
            lo = int(r.getMinAddress().getOffset())
            hi = int(r.getMaxAddress().getOffset()) + 1
            if hi <= lo:
                continue
            chunk = (
                _slice_sec_bytes(sec_bytes_map, lo, hi)
                if sec_bytes_map is not None
                else _read_program_range_bytes(program, lo, hi)
            )
            if not chunk:
                continue
            for insn in Decoder(32, chunk, ip=lo):
                if (
                    insn.mnemonic == Mnemonic.RET
                    and insn.op_count == 1
                    and insn.immediate16 > 0
                ):
                    ret_imms.add(int(insn.immediate16))
        if len(ret_imms) > 1:
            conflicts.append(
                f"{hex(int(ep.getOffset()))} ({fn.getName()}): RET imm16={sorted(ret_imms)}"
            )
    if not conflicts:
        return []
    return [
        f"{len(conflicts)} PE32 function(s) have conflicting non-zero RET imm16 values: {conflicts[:8]}"
    ]


@analyze_rule(
    "pe32_ret_imm16_boundary_consistency",
    arch=BinaryArch.PE32,
    requires_program=True,
)
def _rule_pe32_ret_imm16_boundary_consistency(
    actx: AnalyzeCheckContext, program: Any | None
) -> list[str]:
    assert program is not None
    pe_info = _get_pe32_info(actx.binary_path)
    binary_sections = _extract_binary_sections(
        actx.spec, actx.binary_path, pe_info=pe_info
    )
    sec_bytes_map = _load_exec_section_bytes(actx.binary_path, binary_sections)
    return _check_pe32_ret_imm16_boundary_consistency(
        program, sec_bytes_map=sec_bytes_map
    )


def _collect_section_parity(
    program: Any, binary_sections: Sequence[_SectionInfo]
) -> dict[str, object]:
    ghidra_blocks: list[_SectionInfo] = []
    for block in program.getMemory().getBlocks():
        if not (bool(block.isLoaded()) and not bool(block.isOverlay())):
            continue
        start_addr = block.getStart()
        if not bool(start_addr.isMemoryAddress()):
            continue
        start = int(start_addr.getOffset())
        size = int(block.getSize())
        ghidra_blocks.append(
            _SectionInfo(
                name=str(block.getName()),
                start=start,
                end_excl=start + size,
                size=size,
                is_read=bool(block.isRead()),
                is_write=bool(block.isWrite()),
                is_exec=bool(block.isExecute()),
                is_initialized=bool(block.isInitialized()),
                file_offset=None,
                raw_size=0,
            )
        )

    sec_align = 0
    if hasattr(program, "getOptions"):
        props = program.getOptions("Program Information")
        raw_align = (
            props.getObject("SectionAlignment", None)
            if hasattr(props, "getObject")
            else None
        )
        if raw_align is not None:
            try:
                parsed_align = int(str(raw_align).strip())
                if parsed_align > 0:
                    sec_align = parsed_align
            except ValueError:
                sec_align = 0

    def _aligned_size(sz: int) -> int:
        if sec_align <= 0 or sz <= 0:
            return sz
        return ((sz + sec_align - 1) // sec_align) * sec_align

    bin_by_key = {(s.start, _aligned_size(s.size), s.name): s for s in binary_sections}
    gh_by_key = {(b.start, b.size, b.name): b for b in ghidra_blocks}

    exact_matches = 0
    attr_diffs: list[dict[str, object]] = []
    exec_mismatches: list[dict[str, object]] = []
    for key, bsec in bin_by_key.items():
        gblk = gh_by_key.get(key)
        if gblk is None:
            continue
        b_attrs = {
            "read": bsec.is_read,
            "write": bsec.is_write,
            "exec": bsec.is_exec,
            "initialized": bsec.is_initialized,
        }
        g_attrs = {
            "read": gblk.is_read,
            "write": gblk.is_write,
            "exec": gblk.is_exec,
            "initialized": gblk.is_initialized,
        }
        if b_attrs == g_attrs:
            exact_matches += 1
        else:
            diff = {
                "name": bsec.name,
                "start": hex(bsec.start),
                "size": bsec.size,
                "binary": b_attrs,
                "ghidra": g_attrs,
            }
            attr_diffs.append(diff)
            if bsec.is_exec != gblk.is_exec:
                exec_mismatches.append(diff)

    ghidra_only = [
        {
            "name": b.name,
            "start": hex(b.start),
            "size": b.size,
            "exec": b.is_exec,
            "initialized": b.is_initialized,
        }
        for k, b in sorted(gh_by_key.items())
        if k not in bin_by_key
    ]
    binary_only = [
        {"name": s.name, "start": hex(s.start), "size": s.size}
        for k, s in sorted(bin_by_key.items())
        if k not in gh_by_key
    ]
    return {
        "ghidra_loaded_blocks": len(ghidra_blocks),
        "binary_alloc_sections": len(binary_sections),
        "exact_matches": exact_matches,
        "ghidra_only": ghidra_only,
        "binary_only": binary_only,
        "attr_diffs": attr_diffs,
        "exec_mismatches": exec_mismatches,
    }


def _collect_function_census(
    program: Any, phys_exec_sections: Sequence[_SectionInfo]
) -> tuple[dict[str, object], list[tuple[int, int]], set[int], Any]:
    fm = program.getFunctionManager()
    mem = program.getMemory()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()
    zero_addr = addr_space.getAddress(0)
    body_set = program.getAddressFactory().getAddressSet(zero_addr, zero_addr)
    body_set.clear()

    ram_count = 0
    thunks = 0
    null_target_thunks = 0
    noreturn_ram = 0
    varargs_ram = 0
    cc_counts: Counter[str] = Counter()
    default_fun_samples: list[dict[str, str]] = []
    default_fun_count = 0
    outside_exec_samples: list[dict[str, str]] = []
    outside_exec_count = 0

    entry_addrs: set[int] = set()
    body_slices: list[tuple[int, int, int]] = []
    all_body_intervals: list[tuple[int, int]] = []

    for fn in fm.getFunctions(True):
        if bool(fn.isExternal()):
            continue
        ram_count += 1
        ep = fn.getEntryPoint()
        ep_va = int(ep.getOffset()) if bool(ep.isMemoryAddress()) else -1
        if ep_va >= 0:
            entry_addrs.add(ep_va)
        name = str(fn.getName())
        if name.startswith("FUN_"):
            default_fun_count += 1
            if len(default_fun_samples) < 10:
                blk = mem.getBlock(ep) if ep_va >= 0 else None
                default_fun_samples.append(
                    {
                        "address": hex(ep_va),
                        "name": name,
                        "ghidra_block": str(blk.getName())
                        if blk is not None
                        else "<none>",
                    }
                )
        if bool(fn.isThunk()):
            thunks += 1
            if fn.getThunkedFunction(False) is None:
                null_target_thunks += 1
        if bool(fn.hasNoReturn()):
            noreturn_ram += 1
        if bool(fn.hasVarArgs()):
            varargs_ram += 1
        cc_counts[str(fn.getCallingConventionName())] += 1

        if ep_va >= 0 and _in_sections(ep_va, phys_exec_sections) is None:
            outside_exec_count += 1
            if len(outside_exec_samples) < 10:
                blk = mem.getBlock(ep)
                outside_exec_samples.append(
                    {
                        "address": hex(ep_va),
                        "name": name,
                        "ghidra_block": str(blk.getName())
                        if blk is not None
                        else "<none>",
                    }
                )

        body = fn.getBody()
        body_set.add(body)
        for r in body.getAddressRanges():
            lo = int(r.getMinAddress().getOffset())
            hi = int(r.getMaxAddress().getOffset()) + 1
            if hi > lo:
                body_slices.append((lo, hi, ep_va))
                all_body_intervals.append((lo, hi))

    body_slices.sort()
    overlap_pairs = 0
    overlap_samples: list[dict[str, object]] = []
    active_end = -1
    active_fn = -1
    for lo, hi, fn_va in body_slices:
        if lo < active_end and fn_va != active_fn:
            overlap_pairs += 1
            if len(overlap_samples) < 10:
                overlap_samples.append(
                    {
                        "fn_a": hex(active_fn),
                        "fn_b": hex(fn_va),
                        "overlap_start": hex(lo),
                        "overlap_end": hex(min(hi, active_end)),
                    }
                )
        if hi > active_end:
            active_end = hi
            active_fn = fn_va

    ext_count = 0
    for _ in fm.getExternalFunctions():
        ext_count += 1

    merged_bodies = _merge_intervals(all_body_intervals)
    summary: dict[str, object] = {
        "ram_functions": ram_count,
        "external_functions": ext_count,
        "thunks": thunks,
        "null_target_thunks": null_target_thunks,
        "default_fun_names": default_fun_count,
        "default_fun_samples": default_fun_samples,
        "noreturn_ram": noreturn_ram,
        "varargs_ram": varargs_ram,
        "calling_conventions": dict(cc_counts.most_common()),
        "overlapping_body_pairs": overlap_pairs,
        "overlapping_body_samples": overlap_samples,
        "body_union_bytes": _interval_bytes(merged_bodies),
        "ram_outside_physical_exec": outside_exec_count,
        "ram_outside_physical_exec_samples": outside_exec_samples,
    }
    return summary, merged_bodies, entry_addrs, body_set


def _collect_bookmarks(
    program: Any, phys_exec_sections: Sequence[_SectionInfo]
) -> dict[str, object]:
    bm_mgr = program.getBookmarkManager()
    mem = program.getMemory()
    in_exec_counts: Counter[str] = Counter()
    out_exec_counts: Counter[str] = Counter()
    in_exec_errors: list[dict[str, str]] = []
    out_exec_errors: list[dict[str, str]] = []

    for bm in bm_mgr.getBookmarksIterator():
        addr = bm.getAddress()
        va = int(addr.getOffset()) if bool(addr.isMemoryAddress()) else -1
        btype = str(bm.getTypeString())
        cat = str(bm.getCategory())
        key = f"{btype}:{cat}"
        in_phys_exec = va >= 0 and _in_sections(va, phys_exec_sections) is not None
        if in_phys_exec:
            in_exec_counts[key] += 1
            if btype == "Error" and len(in_exec_errors) < 10:
                blk = mem.getBlock(addr)
                in_exec_errors.append(
                    {
                        "address": hex(va),
                        "block": str(blk.getName()) if blk is not None else "<none>",
                        "category": cat,
                        "comment": str(bm.getComment()),
                    }
                )
        else:
            out_exec_counts[key] += 1
            if btype == "Error" and len(out_exec_errors) < 10:
                blk = mem.getBlock(addr) if va >= 0 else None
                out_exec_errors.append(
                    {
                        "address": hex(va) if va >= 0 else str(addr),
                        "block": str(blk.getName()) if blk is not None else "<none>",
                        "category": cat,
                        "comment": str(bm.getComment()),
                    }
                )

    return {
        "in_physical_exec": dict(in_exec_counts.most_common()),
        "outside_physical_exec": dict(out_exec_counts.most_common()),
        "error_samples_in_physical_exec": in_exec_errors,
        "error_samples_outside_physical_exec": out_exec_errors,
    }


def _parse_elf64_defined_func_intervals(binary_path: Path) -> list[tuple[int, int]]:
    """Return merged `[st_value, st_value + st_size)` intervals for ELF64 exec `STT_FUNC`s."""
    intervals: list[tuple[int, int]] = []
    with binary_path.open("rb") as stream:
        elf = ELFFile(stream)
        exec_sh_indices = {
            idx
            for idx, sec in enumerate(elf.iter_sections())
            if int(sec["sh_flags"]) & SH_FLAGS.SHF_EXECINSTR
        }
        for sec in elf.iter_sections():
            if (
                not isinstance(sec, SymbolTableSection)
                or sec["sh_type"] != "SHT_SYMTAB"
            ):
                continue
            for sym in sec.iter_symbols():
                entry = sym.entry
                shndx = entry["st_shndx"]
                st_val = int(entry["st_value"])
                st_sz = int(entry["st_size"])
                if (
                    entry["st_info"]["type"] == "STT_FUNC"
                    and isinstance(shndx, int)
                    and shndx in exec_sh_indices
                    and st_sz > 0
                    and st_val > 0
                ):
                    intervals.append((st_val, st_val + st_sz))
    return _merge_intervals(intervals)


def _is_whole_span_pad_or_nop(chunk: bytes, base_va: int, bitness: int) -> bool:
    """Return True iff 100% of `chunk` decodes as `{0x00, 0x90, 0xCC}` or multi-byte `NOP`."""
    n = len(chunk)
    if n == 0:
        return True
    if all(b in _PAD_BYTES for b in chunk):
        return True
    dec = Decoder(bitness, chunk, ip=base_va)
    pos = 0
    while pos < n:
        if chunk[pos] in _PAD_BYTES:
            pos += 1
            continue
        dec.position = pos
        dec.ip = base_va + pos
        insn = dec.decode()
        if insn.mnemonic == Mnemonic.NOP and insn.len > 1 and pos + insn.len <= n:
            pos += insn.len
            continue
        return False
    return True


def _classify_undefined_runs(
    runs: Sequence[tuple[int, int]],
    sec_start: int,
    sec_bytes: bytes,
    bitness: int,
) -> tuple[int, int, int, int, int, int, list[tuple[int, int, int]]]:
    """Classify undefined `[lo, hi)` runs into single-byte pad, multi-byte NOP, and non-pad."""
    single_pad_runs = 0
    single_pad_bytes = 0
    pad_and_nop_runs = 0
    pad_and_nop_bytes = 0
    non_pad_runs = 0
    non_pad_bytes = 0
    largest_non_pad: list[tuple[int, int, int]] = []

    for u_lo, u_hi in runs:
        rel_lo = u_lo - sec_start
        rel_hi = min(u_hi - sec_start, len(sec_bytes))
        span = u_hi - u_lo
        if rel_hi <= rel_lo or rel_hi - rel_lo != span:
            non_pad_runs += 1
            non_pad_bytes += span
            largest_non_pad.append((span, u_lo, u_hi))
            continue
        chunk = sec_bytes[rel_lo:rel_hi]
        if all(b in _PAD_BYTES for b in chunk):
            single_pad_runs += 1
            single_pad_bytes += span
            pad_and_nop_runs += 1
            pad_and_nop_bytes += span
        elif _is_whole_span_pad_or_nop(chunk, u_lo, bitness):
            pad_and_nop_runs += 1
            pad_and_nop_bytes += span
        else:
            non_pad_runs += 1
            non_pad_bytes += span
            largest_non_pad.append((span, u_lo, u_hi))

    largest_non_pad.sort(reverse=True)
    return (
        single_pad_runs,
        single_pad_bytes,
        pad_and_nop_runs,
        pad_and_nop_bytes,
        non_pad_runs,
        non_pad_bytes,
        largest_non_pad,
    )


def _collect_exec_byte_accounting(
    actx: AnalyzeCheckContext,
    program: Any,
    phys_exec_sections: Sequence[_SectionInfo],
    merged_bodies: Sequence[tuple[int, int]],
    body_set: Any,
) -> dict[str, object]:
    listing = program.getListing()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()
    addr_set_cls = program.getMemory().getLoadedAndInitializedAddressSet()
    bitness = 64 if actx.spec.arch == BinaryArch.ELF64 else 32
    symtab_union = (
        _parse_elf64_defined_func_intervals(actx.binary_path)
        if actx.spec.arch == BinaryArch.ELF64
        else None
    )

    per_section: dict[str, object] = {}
    with actx.binary_path.open("rb") as stream:
        for sec in phys_exec_sections:
            if not sec.is_initialized or sec.file_offset is None:
                continue
            sec_range = [(sec.start, sec.end_excl)]
            covered = _intersect_intervals(merged_bodies, sec_range)
            covered_bytes = _interval_bytes(covered)

            gh_set = addr_set_cls.intersectRange(
                addr_space.getAddress(sec.start),
                addr_space.getAddress(sec.end_excl - 1),
            )
            uncovered_gh_set = gh_set.subtract(body_set)
            insn_raw: list[tuple[int, int]] = []
            insn_it = listing.getInstructions(uncovered_gh_set, True)
            while insn_it.hasNext():
                cu = insn_it.next()
                lo = int(cu.getMinAddress().getOffset())
                hi = int(cu.getMaxAddress().getOffset()) + 1
                insn_raw.append((lo, hi))
            insn_uncovered = _subtract_intervals(_merge_intervals(insn_raw), covered)

            data_raw: list[tuple[int, int]] = []
            data_it = listing.getDefinedData(uncovered_gh_set, True)
            while data_it.hasNext():
                cu = data_it.next()
                lo = int(cu.getMinAddress().getOffset())
                hi = int(cu.getMaxAddress().getOffset()) + 1
                data_raw.append((lo, hi))
            data_uncovered = _subtract_intervals(_merge_intervals(data_raw), covered)

            defined_all = _merge_intervals([*covered, *insn_uncovered, *data_uncovered])
            undefined_runs = _subtract_intervals(sec_range, defined_all)

            stream.seek(sec.file_offset)
            sec_bytes = stream.read(min(sec.size, sec.raw_size))
            (
                single_pad_runs,
                single_pad_bytes,
                pad_and_nop_runs,
                pad_and_nop_bytes,
                non_pad_runs,
                non_pad_bytes,
                largest_non_pad,
            ) = _classify_undefined_runs(undefined_runs, sec.start, sec_bytes, bitness)

            sec_payload: dict[str, object] = {
                "start": hex(sec.start),
                "total_bytes": sec.size,
                "covered_by_functions_bytes": covered_bytes,
                "coverage_pct": round(100.0 * covered_bytes / sec.size, 4),
                "uncovered_defined_insn_bytes": _interval_bytes(insn_uncovered),
                "uncovered_defined_data_bytes": _interval_bytes(data_uncovered),
                "undefined_bytes": _interval_bytes(undefined_runs),
                "undefined_runs": len(undefined_runs),
                "undefined_pad_90_cc_00_bytes": single_pad_bytes,
                "undefined_pad_90_cc_00_runs": single_pad_runs,
                "undefined_pad_and_nop_bytes": pad_and_nop_bytes,
                "undefined_pad_and_nop_runs": pad_and_nop_runs,
                "undefined_non_pad_bytes": non_pad_bytes,
                "undefined_non_pad_runs": non_pad_runs,
                "largest_non_pad_samples": [
                    {"start": hex(lo), "end": hex(hi), "bytes": span}
                    for span, lo, hi in largest_non_pad[:10]
                ],
            }
            if symtab_union is not None:
                inside_runs = _intersect_intervals(undefined_runs, symtab_union)
                outside_runs = _subtract_intervals(undefined_runs, symtab_union)
                _, _, _, in_pad_b, _, in_non_pad_b, _ = _classify_undefined_runs(
                    inside_runs, sec.start, sec_bytes, bitness
                )
                _, _, _, out_pad_b, _, out_non_pad_b, out_samples = (
                    _classify_undefined_runs(
                        outside_runs, sec.start, sec_bytes, bitness
                    )
                )
                sec_payload["elf64_symtab_split"] = {
                    "outside_stt_func_pad_and_nop_bytes": out_pad_b,
                    "outside_stt_func_non_pad_bytes": out_non_pad_b,
                    "outside_stt_func_non_pad_samples": [
                        {"start": hex(lo), "end": hex(hi), "bytes": span}
                        for span, lo, hi in out_samples[:5]
                    ],
                    "inside_stt_func_pad_and_nop_bytes": in_pad_b,
                    "inside_stt_func_non_pad_bytes": in_non_pad_b,
                }
            per_section[sec.name] = sec_payload
    return per_section


def _collect_coverage_summary(
    actx: AnalyzeCheckContext,
    program: Any,
    entry_addrs: set[int],
    *,
    pe_info: Pe32Info | None = None,
) -> dict[str, object]:
    fm = program.getFunctionManager()
    addr_space = program.getAddressFactory().getDefaultAddressSpace()
    match actx.spec.arch:
        case BinaryArch.ELF64:
            sym_funcs = _parse_elf64_defined_func_addrs(actx.binary_path)
            missing = [
                va
                for va in sorted(sym_funcs)
                if va not in entry_addrs
                and fm.getFunctionContaining(addr_space.getAddress(va)) is None
            ]
            return {
                "channel": "elf64_symtab_stt_func",
                "expected_count": len(sym_funcs),
                "missing_count": len(missing),
                "missing_sample": [hex(x) for x in missing[:10]],
            }
        case BinaryArch.PE32:
            reloc_targets = _parse_pe32_reloc_code_targets(
                actx.binary_path, pe_info=pe_info
            )
            missing = [
                va
                for va in sorted(reloc_targets)
                if va not in entry_addrs
                and fm.getFunctionContaining(addr_space.getAddress(va)) is None
            ]
            return {
                "channel": "pe32_reloc_data_to_text",
                "expected_count": len(reloc_targets),
                "missing_count": len(missing),
                "missing_sample": [hex(x) for x in missing[:10]],
            }


def collect_analyze_report(
    actx: AnalyzeCheckContext, program: Any
) -> dict[str, object]:
    """Collect a deterministic empirical census of an analyzed Ghidra program."""
    props = program.getOptions("Program Information")
    meta = json.loads(actx.meta_path.read_text(encoding="utf-8"))
    actual_sha = compute_file_sha256(actx.binary_path)
    pe_info = (
        _get_pe32_info(actx.binary_path) if actx.spec.arch == BinaryArch.PE32 else None
    )
    binary_sections = _extract_binary_sections(
        actx.spec, actx.binary_path, pe_info=pe_info
    )
    phys_exec = [s for s in binary_sections if s.is_exec and s.is_initialized]

    fn_summary, merged_bodies, entry_addrs, body_set = _collect_function_census(
        program, phys_exec
    )
    ghidra_ver_obj = (
        props.getObject("Created With Ghidra Version", None)
        if hasattr(props, "getObject")
        else None
    )
    ghidra_version = (
        str(ghidra_ver_obj)
        if ghidra_ver_obj is not None
        else str(props.getString("Ghidra Version", ""))
    )
    times_obj = (
        props.getObject("Analysis Times.Times", None)
        if hasattr(props, "getObject")
        else None
    )
    analysis_times = (
        str(times_obj)
        if times_obj is not None
        else str(props.getString("Analysis Times.Times", ""))
    )
    return {
        "binary": actx.spec.name.value,
        "arch": actx.spec.arch.value,
        "generated_at": datetime.now(UTC).isoformat(),
        "binary_sha256": actual_sha,
        "meta_sha256": meta.get("binary_sha256"),
        "meta_sha256_match": meta.get("binary_sha256") == actual_sha,
        "program_info": {
            "analyzed": bool(props.getBoolean("Analyzed", False)),
            "ghidra_version": ghidra_version,
            "analysis_times": analysis_times,
        },
        "section_parity": _collect_section_parity(program, binary_sections),
        "functions": fn_summary,
        "bookmarks": _collect_bookmarks(program, phys_exec),
        "coverage": _collect_coverage_summary(
            actx, program, entry_addrs, pe_info=pe_info
        ),
        "exec_byte_accounting": _collect_exec_byte_accounting(
            actx, program, phys_exec, merged_bodies, body_set
        ),
    }


def _write_report_json(report_path: Path, payload: dict[str, object]) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = report_path.with_suffix(".report.json.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(report_path)


def _print_report_summary(report: dict[str, object], report_path: Path) -> None:
    fn = report["functions"]
    sp = report["section_parity"]
    bm = report["bookmarks"]
    cov = report["coverage"]
    exec_acc = report["exec_byte_accounting"]
    assert isinstance(fn, dict)
    assert isinstance(sp, dict)
    assert isinstance(bm, dict)
    assert isinstance(cov, dict)
    assert isinstance(exec_acc, dict)

    print(
        f"  functions: ram={fn['ram_functions']}, external={fn['external_functions']}, "
        f"thunks={fn['thunks']} (null={fn['null_target_thunks']}), "
        f"FUN_*={fn['default_fun_names']}, overlaps={fn['overlapping_body_pairs']}, "
        f"outside_phys_exec={fn['ram_outside_physical_exec']}"
    )
    print(
        f"  sections:  exact={sp['exact_matches']}/{sp['binary_alloc_sections']}, "
        f"exec_mismatches={len(sp['exec_mismatches'])}, ghidra_only={len(sp['ghidra_only'])}"
    )
    print(
        f"  bookmarks: in_phys_exec={bm['in_physical_exec']}, "
        f"outside_phys_exec={bm['outside_physical_exec']}"
    )
    print(
        f"  coverage:  {cov['channel']} expected={cov['expected_count']}, "
        f"missing={cov['missing_count']}"
    )
    for sec_name, stats in exec_acc.items():
        assert isinstance(stats, dict)
        pad_nop = stats.get(
            "undefined_pad_and_nop_bytes", stats["undefined_pad_90_cc_00_bytes"]
        )
        line = (
            f"  bytes[{sec_name}]: total={stats['total_bytes']}, "
            f"fn={stats['covered_by_functions_bytes']} ({stats['coverage_pct']}%), "
            f"insn_out={stats['uncovered_defined_insn_bytes']}, "
            f"data_out={stats['uncovered_defined_data_bytes']}, "
            f"undef_pad_nop={pad_nop}, "
            f"undef_other={stats['undefined_non_pad_bytes']}"
        )
        sym_split = stats.get("elf64_symtab_split")
        if isinstance(sym_split, dict):
            line += (
                f" (outside_stt_non_pad={sym_split['outside_stt_func_non_pad_bytes']}, "
                f"inside_stt_non_pad={sym_split['inside_stt_func_non_pad_bytes']})"
            )
        print(line)
    prog_info = report.get("program_info")
    if isinstance(prog_info, dict):
        raw_times = str(prog_info.get("analysis_times", "")).strip()
        if raw_times:
            print("  analysis_times:")
            for raw_line in raw_times.splitlines():
                stripped = raw_line.strip()
                if stripped:
                    print(f"    {stripped}")
    print(f"  saved:     {report_path}")


def _run_report(ctx: WorkspaceContext, specs: Sequence[BinarySpec]) -> int:
    ok = True
    started = time.monotonic()
    for spec in specs:
        actx = _build_check_context(ctx, spec)
        print(
            f"==> Reporting analyze project: {actx.gpr_path} ({spec.name.value}, {spec.arch.value})"
        )
        fast_failures = _rule_project_meta_and_hash(actx, None)
        if fast_failures:
            ok = False
            for item in fast_failures:
                print(f"  [ERROR] {item}", file=sys.stderr)
            continue

        start_ghidra(ctx, redirect_stdout=True)
        t0 = time.monotonic()
        with open_ghidra_program_readonly(
            actx.gpr_path, actx.rep_dir, actx.binary_path.name, ctx.host_os
        ) as program:
            report = collect_analyze_report(actx, program)
        _write_report_json(actx.report_path, report)
        _print_report_summary(report, actx.report_path)
        print(f"  done in {time.monotonic() - t0:.2f}s")

    print(f"Report completed in {time.monotonic() - started:.2f}s")
    return 0 if ok else 1


def check_single_analyze_target(ctx: WorkspaceContext, spec: BinarySpec) -> bool:
    actx = _build_check_context(ctx, spec)
    print(
        f"==> Checking analyze project: {actx.gpr_path} ({spec.name.value}, {spec.arch.value})"
    )
    started = time.monotonic()

    fast_failures = _rule_project_meta_and_hash(actx, None)
    if fast_failures:
        print("  [FAIL] project_meta_and_hash")
        for v in fast_failures:
            print(f"         - {v}")
        return False
    print("  [PASS] project_meta_and_hash")

    start_ghidra(ctx, redirect_stdout=True)
    all_passed = True
    with open_ghidra_program_readonly(
        actx.gpr_path, actx.rep_dir, actx.binary_path.name, ctx.host_os
    ) as program:
        for rule in _ANALYZE_RULES:
            if not rule.requires_program:
                continue
            if rule.arch is not None and rule.arch is not spec.arch:
                continue
            if rule.binaries is not None and spec.name not in rule.binaries:
                continue
            t0 = time.monotonic()
            violations = rule.fn(actx, program)
            dt = time.monotonic() - t0
            if violations:
                all_passed = False
                print(f"  [FAIL] {rule.name} ({dt:.2f}s)")
                for v in violations:
                    print(f"         - {v}")
            else:
                print(f"  [PASS] {rule.name} ({dt:.2f}s)")

    total_dt = time.monotonic() - started
    print(f"Result [{'PASS' if all_passed else 'FAIL'}]: completed in {total_dt:.2f}s")
    return all_passed


def _parse_args(
    ctx: WorkspaceContext, args: Sequence[str]
) -> tuple[bool, list[BinarySpec]]:
    report_mode = False
    names: list[str] = []
    for raw in args:
        if raw == "--report":
            report_mode = True
        elif raw.startswith("-"):
            raise ValueError(f"Unknown option: {raw}")
        else:
            names.append(raw)

    specs: list[BinarySpec] = []
    if not names:
        for bname in active_binaries(ctx.config):
            if ctx.paths.ghidra_gpr_path(bname).is_file():
                specs.append(BINARY_SPECS[bname])
    else:
        for raw in names:
            specs.append(BINARY_SPECS[BinaryName(raw)])
    return report_mode, specs


def run_check_analyze(repo_root: Path, args: Sequence[str]) -> int:
    ctx = WorkspaceContext.from_root(repo_root)
    try:
        report_mode, specs = _parse_args(ctx, args)
    except ValueError as exc:
        print(
            f"Usage: check analyze [--report] [binary...]\nError: {exc}",
            file=sys.stderr,
        )
        return 2

    if not specs:
        print(f"No analyzed projects found in {ctx.paths.analyze_dir}")
        return 1

    if report_mode:
        return _run_report(ctx, specs)

    ok = True
    for spec in specs:
        if not check_single_analyze_target(ctx, spec):
            ok = False
    return 0 if ok else 1
