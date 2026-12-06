"""Binary-physics, coverage, and empirical census checks for `.twdll/analyze/`."""

from __future__ import annotations

import json
import sys
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pefile
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from iced_x86 import Decoder, Mnemonic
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

_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_READ = 0x40000000
_IMAGE_SCN_MEM_WRITE = 0x80000000
_PAD_BYTES = frozenset({0x00, 0x90, 0xCC})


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


def _extract_binary_sections(spec: BinarySpec, binary_path: Path) -> list[_SectionInfo]:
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
            pe = pefile.PE(str(binary_path), fast_load=True)
            try:
                image_base = int(pe.OPTIONAL_HEADER.ImageBase)
                for sec in pe.sections:
                    name = (
                        bytes(sec.Name)
                        .split(b"\x00", 1)[0]
                        .decode("latin-1", errors="replace")
                    )
                    vrva = int(sec.VirtualAddress)
                    vsize = int(sec.Misc_VirtualSize)
                    raw_sz = int(sec.SizeOfRawData)
                    raw_ptr = int(sec.PointerToRawData)
                    chars = int(sec.Characteristics)
                    size = max(vsize, raw_sz)
                    start = image_base + vrva
                    sections.append(
                        _SectionInfo(
                            name=name,
                            start=start,
                            end_excl=start + size,
                            size=size,
                            is_read=bool(chars & _IMAGE_SCN_MEM_READ),
                            is_write=bool(chars & _IMAGE_SCN_MEM_WRITE),
                            is_exec=bool(chars & _IMAGE_SCN_MEM_EXECUTE),
                            is_initialized=raw_sz > 0 and raw_ptr > 0,
                            file_offset=raw_ptr if raw_sz > 0 and raw_ptr > 0 else None,
                            raw_size=raw_sz,
                        )
                    )
            finally:
                pe.close()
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


def _parse_pe32_reloc_code_targets(binary_path: Path) -> set[int]:
    """Return `.text` target VAs pointed to by `.reloc` (`HIGHLOW`) slots inside data sections."""
    pe = pefile.PE(str(binary_path), fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]]
        )
        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        sections: list[tuple[int, int, int, int, int]] = []
        for sec in pe.sections:
            vrva = int(sec.VirtualAddress)
            vsize = int(sec.Misc_VirtualSize)
            raw_sz = int(sec.SizeOfRawData)
            raw_ptr = int(sec.PointerToRawData)
            chars = int(sec.Characteristics)
            sections.append((vrva, max(vsize, raw_sz), raw_ptr, raw_sz, chars))

        def _rva_to_foff(rva: int) -> tuple[int, int] | None:
            for vrva, vlen, raw_ptr, raw_sz, chars in sections:
                if vrva <= rva < vrva + min(vlen, raw_sz):
                    return raw_ptr + (rva - vrva), chars
            return None

        exec_va_ranges = [
            (image_base + vrva, image_base + vrva + vlen)
            for vrva, vlen, _, _, chars in sections
            if chars & _IMAGE_SCN_MEM_EXECUTE
        ]
        reloc_highlow = pefile.RELOCATION_TYPE["IMAGE_REL_BASED_HIGHLOW"]
        code_targets: set[int] = set()
        with memoryview(pe.__data__) as raw:
            for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) or []:
                for entry in block.entries:
                    if int(entry.type) != reloc_highlow:
                        continue
                    slot_info = _rva_to_foff(int(entry.rva))
                    if slot_info is None:
                        continue
                    slot_foff, slot_chars = slot_info
                    # Only data-section pointer tables (`.rdata` / `.data`), not `.text` instructions
                    if (slot_chars & _IMAGE_SCN_MEM_EXECUTE) or slot_foff + 4 > len(
                        raw
                    ):
                        continue
                    target_va = int.from_bytes(raw[slot_foff : slot_foff + 4], "little")
                    if any(lo <= target_va < hi for lo, hi in exec_va_ranges):
                        code_targets.add(target_va)
        return code_targets
    finally:
        pe.close()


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

    bin_by_key = {(s.start, s.size, s.name): s for s in binary_sections}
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
    actx: AnalyzeCheckContext, program: Any, entry_addrs: set[int]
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
            reloc_targets = _parse_pe32_reloc_code_targets(actx.binary_path)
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
    binary_sections = _extract_binary_sections(actx.spec, actx.binary_path)
    phys_exec = [s for s in binary_sections if s.is_exec and s.is_initialized]

    fn_summary, merged_bodies, entry_addrs, body_set = _collect_function_census(
        program, phys_exec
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
            "ghidra_version": str(props.getString("Ghidra Version", "")),
            "analysis_times": str(props.getString("Analysis Times.Times", "")),
        },
        "section_parity": _collect_section_parity(program, binary_sections),
        "functions": fn_summary,
        "bookmarks": _collect_bookmarks(program, phys_exec),
        "coverage": _collect_coverage_summary(actx, program, entry_addrs),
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
