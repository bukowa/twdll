"""Binary-physics and function-discovery coverage checks for `.twdll/analyze/`."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pefile
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from twdll._ghidra import open_ghidra_program_copy, start_ghidra
from twdll.domain import (
    BINARY_SPECS,
    BinaryArch,
    BinaryName,
    BinarySpec,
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
        image_scn_mem_execute = 0x20000000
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
            if chars & image_scn_mem_execute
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
                    if (slot_chars & image_scn_mem_execute) or slot_foff + 4 > len(raw):
                        continue
                    target_va = int.from_bytes(raw[slot_foff : slot_foff + 4], "little")
                    if any(lo <= target_va < hi for lo, hi in exec_va_ranges):
                        code_targets.add(target_va)
        return code_targets
    finally:
        pe.close()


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


def check_single_analyze_target(ctx: WorkspaceContext, spec: BinarySpec) -> bool:
    actx = AnalyzeCheckContext(
        ctx=ctx,
        spec=spec,
        binary_path=ctx.paths.staged_binary_path(spec.name),
        gpr_path=ctx.paths.ghidra_gpr_path(spec.name),
        rep_dir=ctx.paths.ghidra_rep_dir(spec.name),
        meta_path=ctx.paths.analyze_meta_path(spec.name),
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
