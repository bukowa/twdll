"""Binary-physics and function-discovery coverage checks for `.twdll/analyze/`."""

from __future__ import annotations

import json
import struct
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from twdll._ghidra import open_ghidra_program_copy, start_ghidra
from twdll.domain import (
    BINARY_SPECS,
    BinaryArch,
    BinaryName,
    BinarySpec,
    Decompiler,
    WorkspaceContext,
    active_binaries,
    compute_file_sha256,
)


@dataclass(frozen=True)
class AnalyzeCheckContext:
    ctx: WorkspaceContext
    spec: BinarySpec
    binary_path: Path
    gpr_path: Path
    rep_dir: Path
    meta_path: Path


@dataclass(frozen=True)
class AnalyzeRule:
    name: str
    fn: Callable[[AnalyzeCheckContext, Any | None], list[str]]
    arch: BinaryArch | None = None
    requires_program: bool = False


_ANALYZE_RULES: list[AnalyzeRule] = []


def analyze_rule(
    name: str,
    *,
    arch: BinaryArch | None = None,
    requires_program: bool = False,
) -> Callable[
    [Callable[[AnalyzeCheckContext, Any | None], list[str]]],
    Callable[[AnalyzeCheckContext, Any | None], list[str]],
]:
    def _register(
        fn: Callable[[AnalyzeCheckContext, Any | None], list[str]],
    ) -> Callable[[AnalyzeCheckContext, Any | None], list[str]]:
        _ANALYZE_RULES.append(
            AnalyzeRule(name=name, fn=fn, arch=arch, requires_program=requires_program)
        )
        return fn

    return _register


def _parse_elf64_defined_func_addrs(elf_bytes: memoryview) -> set[int]:
    """Return defined `.text` `STT_FUNC` (`st_size > 0`) virtual addresses from ELF64 `.symtab`."""
    e_shoff = struct.unpack_from("<Q", elf_bytes, 40)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", elf_bytes, 58)
    SHT_SYMTAB = 2
    SHF_EXECINSTR = 0x4
    STT_FUNC = 2

    exec_sh_indices: set[int] = set()
    symtab_sections: list[tuple[int, int, int]] = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        _, sh_type, sh_flags, _, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", elf_bytes, off
        )
        sh_entsize = struct.unpack_from("<Q", elf_bytes, off + 56)[0]
        if sh_flags & SHF_EXECINSTR:
            exec_sh_indices.add(idx)
        if sh_type == SHT_SYMTAB and sh_entsize >= 24:
            symtab_sections.append((sh_offset, sh_size, sh_entsize))

    func_addrs: set[int] = set()
    for sh_offset, sh_size, sh_entsize in symtab_sections:
        for pos in range(sh_offset, sh_offset + sh_size, sh_entsize):
            _, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", elf_bytes, pos
            )
            st_type = st_info & 0xF
            if (
                st_type == STT_FUNC
                and st_shndx in exec_sh_indices
                and st_size > 0
                and st_value > 0
            ):
                func_addrs.add(int(st_value))
    return func_addrs


def _parse_pe32_reloc_code_targets(pe_bytes: memoryview) -> set[int]:
    """Return `.text` target VAs pointed to by `.reloc` (`HIGHLOW`) slots inside data sections."""
    e_lfanew = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    num_sections = struct.unpack_from("<H", pe_bytes, e_lfanew + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", pe_bytes, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    image_base = struct.unpack_from("<I", pe_bytes, opt_off + 28)[0]
    reloc_rva, reloc_size = struct.unpack_from("<II", pe_bytes, opt_off + 96 + 5 * 8)

    IMAGE_SCN_MEM_EXECUTE = 0x20000000
    sec_off = opt_off + opt_hdr_size
    sections: list[tuple[str, int, int, int, int, int]] = []
    for idx in range(num_sections):
        pos = sec_off + idx * 40
        raw_name = (
            bytes(pe_bytes[pos : pos + 8])
            .rstrip(b"\x00")
            .decode("ascii", errors="replace")
        )
        vsize, vrva, raw_sz, raw_ptr = struct.unpack_from("<IIII", pe_bytes, pos + 8)
        chars = struct.unpack_from("<I", pe_bytes, pos + 36)[0]
        sections.append((raw_name, vrva, max(vsize, raw_sz), raw_ptr, raw_sz, chars))

    def _rva_to_foff(rva: int) -> tuple[int, int] | None:
        for _, vrva, vlen, raw_ptr, raw_sz, chars in sections:
            if vrva <= rva < vrva + min(vlen, raw_sz):
                return raw_ptr + (rva - vrva), chars
        return None

    exec_va_ranges = [
        (image_base + vrva, image_base + vrva + vlen)
        for _, vrva, vlen, _, _, chars in sections
        if chars & IMAGE_SCN_MEM_EXECUTE
    ]
    if reloc_rva == 0 or reloc_size == 0:
        return set()

    reloc_loc = _rva_to_foff(reloc_rva)
    if reloc_loc is None:
        return set()
    pos = reloc_loc[0]
    end = pos + reloc_size
    code_targets: set[int] = set()
    IMAGE_REL_BASED_HIGHLOW = 3

    while pos + 8 <= end and pos + 8 <= len(pe_bytes):
        page_rva, block_size = struct.unpack_from("<II", pe_bytes, pos)
        if block_size < 8:
            break
        entry_cnt = (block_size - 8) // 2
        for i in range(entry_cnt):
            entry = struct.unpack_from("<H", pe_bytes, pos + 8 + i * 2)[0]
            if (entry >> 12) != IMAGE_REL_BASED_HIGHLOW:
                continue
            slot_rva = page_rva + (entry & 0xFFF)
            slot_info = _rva_to_foff(slot_rva)
            if slot_info is None:
                continue
            slot_foff, slot_chars = slot_info
            # Only data-section pointer tables (`.rdata` / `.data`), not `.text` instructions
            if (slot_chars & IMAGE_SCN_MEM_EXECUTE) or slot_foff + 4 > len(pe_bytes):
                continue
            target_va = int(struct.unpack_from("<I", pe_bytes, slot_foff)[0])
            if any(lo <= target_va < hi for lo, hi in exec_va_ranges):
                code_targets.add(target_va)
        pos += block_size
    return code_targets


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

    mv = memoryview(actx.binary_path.read_bytes())
    match actx.spec.arch:
        case BinaryArch.ELF64:
            sym_funcs = _parse_elf64_defined_func_addrs(mv)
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
            reloc_targets = _parse_pe32_reloc_code_targets(mv)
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


def check_single_analyze_target(ctx: WorkspaceContext, spec: BinarySpec) -> bool:
    if ctx.decompiler is not Decompiler.GHIDRA:
        print(
            f"[FAIL] check analyze currently supports Ghidra only (got {ctx.decompiler.value})"
        )
        return False

    actx = AnalyzeCheckContext(
        ctx=ctx,
        spec=spec,
        binary_path=ctx.paths.staged_binary_path(spec.name),
        gpr_path=ctx.paths.ghidra_gpr_path(spec.name),
        rep_dir=ctx.paths.ghidra_rep_dir(spec.name),
        meta_path=ctx.paths.analyze_meta_path(Decompiler.GHIDRA, spec.name),
    )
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
    with open_ghidra_program_copy(
        actx.gpr_path, actx.rep_dir, actx.binary_path.name, ctx.host_os
    ) as program:
        for rule in _ANALYZE_RULES:
            if not rule.requires_program:
                continue
            if rule.arch is not None and rule.arch is not spec.arch:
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


def run_check_analyze(repo_root: Path, args: Sequence[str]) -> int:
    ctx = WorkspaceContext.from_root(repo_root)
    specs: list[BinarySpec] = []
    if not args:
        for bname in active_binaries(ctx.config):
            if ctx.paths.ghidra_gpr_path(bname).is_file():
                specs.append(BINARY_SPECS[bname])
        if not specs:
            print(f"No analyzed projects found in {ctx.paths.analyze_dir}")
            return 1
    else:
        for raw in args:
            bname = BinaryName(raw)
            specs.append(BINARY_SPECS[bname])

    ok = True
    for spec in specs:
        if not check_single_analyze_target(ctx, spec):
            ok = False
    return 0 if ok else 1
