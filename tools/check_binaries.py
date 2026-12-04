"""Deterministic PE32/ELF64 header and SHA256 baseline verifier for `.twdll/init/binaries/`."""

from __future__ import annotations

import json
import sys
import time
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pefile
from elftools.common.exceptions import ELFError
from elftools.elf.constants import SH_FLAGS
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_E_MACHINE, ENUM_SH_TYPE_BASE
from elftools.elf.sections import SymbolTableSection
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
_IMAGE_DEBUG_TYPE_CODEVIEW = 2
_WIN32_COMMON_DLLS = frozenset(
    {"kernel32.dll", "user32.dll", "gdi32.dll", "advapi32.dll"}
)
_ELF_KEY_SECTIONS = frozenset(
    {
        ".text",
        ".plt",
        ".rodata",
        ".data.rel.ro",
        ".data",
        ".bss",
        ".eh_frame",
        ".gcc_except_table",
        ".symtab",
        ".strtab",
        ".debug_info",
        ".debug_line",
        ".debug_loc",
        ".debug_ranges",
        ".debug_str",
        ".comment",
    }
)


def _decode_latin1_z(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace")


def _extract_pe32_sections(
    pe: Any, image_base: int
) -> tuple[list[dict[str, object]], list[tuple[int, int, int, int, str, int]]]:
    sections: list[dict[str, object]] = []
    sec_ranges: list[tuple[int, int, int, int, str, int]] = []
    for sec in pe.sections:
        name = _decode_latin1_z(bytes(sec.Name))
        vrva = int(sec.VirtualAddress)
        vsize = int(sec.Misc_VirtualSize)
        raw_size = int(sec.SizeOfRawData)
        raw_ptr = int(sec.PointerToRawData)
        chars = int(sec.Characteristics)
        span = max(vsize, raw_size)
        sec_ranges.append((vrva, vrva + span, raw_ptr, raw_size, name, chars))
        sections.append(
            {
                "name": name,
                "rva": hex(vrva),
                "va": hex(image_base + vrva),
                "virtual_size": vsize,
                "raw_size": raw_size,
                "exec": bool(chars & _IMAGE_SCN_MEM_EXECUTE),
                "read": bool(chars & _IMAGE_SCN_MEM_READ),
                "write": bool(chars & _IMAGE_SCN_MEM_WRITE),
            }
        )
    return sections, sec_ranges


def _rva_to_off(
    sec_ranges: Sequence[tuple[int, int, int, int, str, int]], rva: int
) -> int | None:
    for start, end, raw_ptr, raw_size, _, _ in sec_ranges:
        if start <= rva < end:
            delta = rva - start
            return raw_ptr + delta if delta < raw_size else None
    return None


def _rva_to_sec(
    sec_ranges: Sequence[tuple[int, int, int, int, str, int]], rva: int
) -> str:
    for start, end, _, _, name, _ in sec_ranges:
        if start <= rva < end:
            return name
    return "<outside>"


def _extract_pe32_debug(pe: Any, raw: memoryview) -> list[dict[str, object]]:
    pdb_info: list[dict[str, object]] = []
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        st = dbg.struct
        dbg_type = int(st.Type)
        dbg_size = int(st.SizeOfData)
        dbg_ts = int(st.TimeDateStamp)
        dbg_ptr = int(st.PointerToRawData)
        entry: dict[str, object] = {
            "type": dbg_type,
            "size": dbg_size,
            "timestamp": dbg_ts,
        }
        cv = getattr(dbg, "entry", None)
        if dbg_type == _IMAGE_DEBUG_TYPE_CODEVIEW and cv is not None:
            sig = getattr(cv, "CvSignature", None)
            if sig == b"RSDS" and dbg_ptr and dbg_ptr + 24 <= len(raw):
                pdb_raw = getattr(cv, "PdbFileName", b"")
                entry["pdb_path"] = (
                    _decode_latin1_z(bytes(pdb_raw))
                    if isinstance(pdb_raw, bytes | bytearray)
                    else str(pdb_raw)
                )
                entry["age"] = int(cv.Age)
                entry["guid_hex"] = bytes(raw[dbg_ptr + 4 : dbg_ptr + 20]).hex()
        pdb_info.append(entry)
    return pdb_info


def _extract_pe32_tls_callbacks(
    pe: Any,
    raw: memoryview,
    image_base: int,
    sec_ranges: Sequence[tuple[int, int, int, int, str, int]],
) -> int:
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is None:
        return 0
    cb_va = int(tls.struct.AddressOfCallBacks)
    if cb_va < image_base:
        return 0
    cb_off = _rva_to_off(sec_ranges, cb_va - image_base)
    callbacks = 0
    while cb_off is not None and cb_off + 4 <= len(raw):
        fn_va = int.from_bytes(raw[cb_off : cb_off + 4], "little")
        if fn_va == 0:
            break
        callbacks += 1
        cb_off += 4
    return callbacks


def _extract_pe32_load_config(pe: Any) -> dict[str, object] | None:
    lc_dir = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
    if lc_dir is None:
        return None
    st = lc_dir.struct
    lc_size = int(st.Size)
    load_cfg: dict[str, object] = {"size": lc_size}
    if lc_size >= 72:
        load_cfg["security_cookie_va"] = hex(int(st.SecurityCookie))
        load_cfg["safe_seh_table_va"] = hex(int(st.SEHandlerTable))
        load_cfg["safe_seh_handler_count"] = int(st.SEHandlerCount)
    return load_cfg


def _extract_pe32_exports(pe: Any) -> dict[str, object]:
    exp_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp_dir is None:
        return {"total_functions": 0, "named": 0, "categories": {}}
    names = sorted(
        _decode_latin1_z(bytes(sym.name))
        for sym in exp_dir.symbols
        if sym.name is not None
    )
    cats: Counter[str] = Counter()
    other_names: list[str] = []
    for name in names:
        if "OC3Ent" in name:
            cats["OC3Ent_FaceFX"] += 1
        elif name.startswith("curl_"):
            cats["libcurl"] += 1
        else:
            cats["other"] += 1
            if len(other_names) < 30:
                other_names.append(name)
    return {
        "total_functions": int(exp_dir.struct.NumberOfFunctions),
        "named": int(exp_dir.struct.NumberOfNames),
        "categories": dict(cats),
        "other_names": other_names,
    }


def _extract_pe32_imports(pe: Any) -> tuple[dict[str, int], dict[str, list[str]]]:
    imports_summary: dict[str, int] = {}
    sample_imports: dict[str, list[str]] = {}
    for imp_desc in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll_name = (
            _decode_latin1_z(bytes(imp_desc.dll)) if imp_desc.dll else "<unknown>"
        )
        imports_summary[dll_name] = len(imp_desc.imports)
        if dll_name.lower() not in _WIN32_COMMON_DLLS:
            names_list: list[str] = []
            for entry in imp_desc.imports:
                if not entry.import_by_ordinal and entry.name:
                    names_list.append(_decode_latin1_z(bytes(entry.name)))
                    if len(names_list) >= 12:
                        break
            sample_imports[dll_name] = names_list
    return imports_summary, sample_imports


def _extract_pe32_relocs(
    pe: Any,
    raw: memoryview,
    image_base: int,
    sec_ranges: Sequence[tuple[int, int, int, int, str, int]],
) -> tuple[int, Counter[int], Counter[str], dict[int, int], set[int]]:
    reloc_abs = pefile.RELOCATION_TYPE["IMAGE_REL_BASED_ABSOLUTE"]
    reloc_highlow = pefile.RELOCATION_TYPE["IMAGE_REL_BASED_HIGHLOW"]
    reloc_total = 0
    reloc_types: Counter[int] = Counter()
    sec_matrix: Counter[str] = Counter()
    reloc_map: dict[int, int] = {}
    data_to_text_unique_targets: set[int] = set()

    for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) or []:
        for entry in block.entries:
            rtype = int(entry.type)
            if rtype == reloc_abs:
                continue
            reloc_types[rtype] += 1
            if rtype != reloc_highlow:
                continue
            reloc_total += 1
            src_rva = int(entry.rva)
            src_file_off = _rva_to_off(sec_ranges, src_rva)
            if src_file_off is None or src_file_off + 4 > len(raw):
                continue
            dst_va = int.from_bytes(raw[src_file_off : src_file_off + 4], "little")
            dst_rva = dst_va - image_base
            src_s = _rva_to_sec(sec_ranges, src_rva)
            dst_s = _rva_to_sec(sec_ranges, dst_rva)
            sec_matrix[f"{src_s} -> {dst_s}"] += 1
            reloc_map[image_base + src_rva] = dst_va
            if src_s in (".rdata", ".data") and dst_s == ".text":
                data_to_text_unique_targets.add(dst_va)
    return reloc_total, reloc_types, sec_matrix, reloc_map, data_to_text_unique_targets


def _extract_pe32_rtti(
    raw: memoryview,
    image_base: int,
    sec_ranges: Sequence[tuple[int, int, int, int, str, int]],
    reloc_map: dict[int, int],
) -> tuple[int, int, int]:
    raw_bytes = bytes(raw)
    td_vas: set[int] = set()
    for start, _, raw_ptr, raw_size, sname, _ in sec_ranges:
        if sname not in (".data", ".rdata") or raw_size <= 0:
            continue
        chunk = raw_bytes[raw_ptr : raw_ptr + raw_size]
        idx = 0
        while True:
            pos = chunk.find(b".?A", idx)
            if pos == -1:
                break
            if (
                pos >= 8
                and pos + 4 < len(chunk)
                and chunk[pos + 3] in (ord("V"), ord("U"), ord("W"))
            ):
                td_vas.add(image_base + start + (pos - 8))
            idx = pos + 3

    col_vas: set[int] = set()
    for start, _, raw_ptr, raw_size, sname, _ in sec_ranges:
        if sname != ".rdata" or raw_size < 20:
            continue
        for off_in_sec in range(0, raw_size - 20, 4):
            col_va = image_base + start + off_in_sec
            if reloc_map.get(col_va + 12) in td_vas and (col_va + 16) in reloc_map:
                sig = int.from_bytes(
                    raw[raw_ptr + off_in_sec : raw_ptr + off_in_sec + 4], "little"
                )
                if sig == 0:
                    col_vas.add(col_va)

    rtti_backed_vptrs = sum(1 for dst_va in reloc_map.values() if dst_va in col_vas)
    return len(td_vas), len(col_vas), rtti_backed_vptrs


def verify_pe32_header(path: Path) -> tuple[list[str], str]:
    """Validate PE32 header and section table using `pefile` (`fast_load=True`)."""
    failures: list[str] = []
    pe = pefile.PE(str(path), fast_load=True)
    try:
        machine = int(pe.FILE_HEADER.Machine)
        magic = int(pe.OPTIONAL_HEADER.Magic)
        if machine != pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_I386"]:
            failures.append(f"unexpected PE machine {machine:#x} (expected 0x14c)")
        if magic != pefile.OPTIONAL_HEADER_MAGIC_PE:
            failures.append(
                f"unexpected PE optional header magic {magic:#x} (expected 0x10b)"
            )
        exec_secs = [
            sec
            for sec in pe.sections
            if int(sec.Characteristics) & _IMAGE_SCN_MEM_EXECUTE
        ]
        if not exec_secs:
            failures.append("PE32 image has no executable section")
        reloc_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]
        if (
            len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) <= reloc_idx
            or int(pe.OPTIONAL_HEADER.DATA_DIRECTORY[reloc_idx].Size) == 0
        ):
            failures.append("PE32 image has empty IMAGE_DIRECTORY_ENTRY_BASERELOC")
        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        entry_va = image_base + int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        summary = (
            f"PE32 i386, {path.stat().st_size:,} B, "
            f"entry={hex(entry_va)}, sections={len(pe.sections)}"
        )
        return failures, summary
    finally:
        pe.close()


def inspect_pe32(path: Path) -> dict[str, object]:
    """Produce a full deterministic PE32 census report using `pefile`."""
    pe = pefile.PE(str(path), fast_load=True)
    try:
        machine = int(pe.FILE_HEADER.Machine)
        magic = int(pe.OPTIONAL_HEADER.Magic)
        if machine != pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_I386"]:
            raise ValueError(f"Expected PE32 i386 machine 0x14c, got {machine:#x}")
        if magic != pefile.OPTIONAL_HEADER_MAGIC_PE:
            raise ValueError(f"Expected PE32 magic 0x10b, got {magic:#x}")

        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
            ]
        )

        with memoryview(pe.__data__) as raw:
            image_base = int(pe.OPTIONAL_HEADER.ImageBase)
            entry_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
            timestamp = int(pe.FILE_HEADER.TimeDateStamp)
            build_dt = datetime.fromtimestamp(timestamp, UTC).strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )

            sections, sec_ranges = _extract_pe32_sections(pe, image_base)
            pdb_info = _extract_pe32_debug(pe, raw)
            tls_callbacks = _extract_pe32_tls_callbacks(pe, raw, image_base, sec_ranges)
            load_cfg = _extract_pe32_load_config(pe)
            exports_summary = _extract_pe32_exports(pe)
            imports_summary, sample_imports = _extract_pe32_imports(pe)
            reloc_total, reloc_types, sec_matrix, reloc_map, data_to_text = (
                _extract_pe32_relocs(pe, raw, image_base, sec_ranges)
            )
            td_cnt, col_cnt, rtti_vptr_cnt = _extract_pe32_rtti(
                raw, image_base, sec_ranges, reloc_map
            )
            size_bytes = len(raw)

        return {
            "file": path.name,
            "size_bytes": size_bytes,
            "sha256": compute_file_sha256(path),
            "machine": hex(machine),
            "build_timestamp": timestamp,
            "build_datetime_utc": build_dt,
            "linker_version": (
                f"{int(pe.OPTIONAL_HEADER.MajorLinkerVersion)}."
                f"{int(pe.OPTIONAL_HEADER.MinorLinkerVersion)}"
            ),
            "image_base": hex(image_base),
            "entry_point_va": hex(image_base + entry_rva),
            "characteristics": hex(int(pe.FILE_HEADER.Characteristics)),
            "dll_characteristics": hex(int(pe.OPTIONAL_HEADER.DllCharacteristics)),
            "subsystem": int(pe.OPTIONAL_HEADER.Subsystem),
            "tls_callbacks": tls_callbacks,
            "load_config": load_cfg,
            "debug_entries": pdb_info,
            "sections": sections,
            "exports": exports_summary,
            "imports_dll_thunk_counts": imports_summary,
            "imports_non_win32_samples": sample_imports,
            "reloc_highlow_total": reloc_total,
            "reloc_types": {str(k): v for k, v in reloc_types.items()},
            "reloc_section_matrix": dict(sec_matrix.most_common()),
            "reloc_data_rdata_to_text_unique_vas": len(data_to_text),
            "rtti_type_descriptors": td_cnt,
            "rtti_complete_object_locators": col_cnt,
            "rtti_backed_vtable_headers": rtti_vptr_cnt,
        }
    finally:
        pe.close()


def verify_elf64_header(path: Path) -> tuple[list[str], str]:
    """Validate ELF64 header, segments, and `.symtab` using `pyelftools`."""
    failures: list[str] = []
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 64:
            failures.append(f"unexpected ELF class {elf.elfclass} (expected 64)")
        if not elf.little_endian:
            failures.append("unexpected ELF endianness (expected little-endian)")
        if elf.header["e_machine"] != "EM_X86_64":
            failures.append(
                f"unexpected ELF machine {elf.header['e_machine']!r} (expected 'EM_X86_64')"
            )
        pt_loads = [seg for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD"]
        if not pt_loads:
            failures.append("ELF64 image has no PT_LOAD segments")
        if elf.get_section_by_name(".text") is None:
            failures.append("ELF64 image missing .text section")
        symtab = elf.get_section_by_name(".symtab")
        if not isinstance(symtab, SymbolTableSection) or symtab.num_symbols() == 0:
            failures.append("ELF64 image missing populated .symtab section")
        entry_va = int(elf.header["e_entry"])
        summary = (
            f"ELF64 x86_64, {path.stat().st_size:,} B, "
            f"entry={hex(entry_va)}, sections={elf.num_sections()}"
        )
        return failures, summary


def inspect_elf64(path: Path) -> dict[str, object]:
    """Produce a full deterministic ELF64 census report using `pyelftools`."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 64 or not elf.little_endian:
            raise ValueError("Expected 64-bit little-endian ELF binary")
        machine_name = str(elf.header["e_machine"])
        machine_val = int(ENUM_E_MACHINE.get(machine_name, 0))
        entry_va = int(elf.header["e_entry"])
        pt_loads = [
            int(seg["p_vaddr"])
            for seg in elf.iter_segments()
            if seg["p_type"] == "PT_LOAD"
        ]

        sections_info: list[dict[str, object]] = []
        exec_sec_indices: set[int] = set()
        nobits_sec_indices: set[int] = set()
        for idx, sec in enumerate(elf.iter_sections()):
            sh_flags = int(sec["sh_flags"])
            sh_type_name = str(sec["sh_type"])
            sh_type_val = int(ENUM_SH_TYPE_BASE.get(sh_type_name, 0))
            if sh_flags & SH_FLAGS.SHF_EXECINSTR:
                exec_sec_indices.add(idx)
            if sh_type_name == "SHT_NOBITS":
                nobits_sec_indices.add(idx)
            if sec.name in _ELF_KEY_SECTIONS:
                sections_info.append(
                    {
                        "name": sec.name,
                        "va": hex(int(sec["sh_addr"])),
                        "size": int(sec["sh_size"]),
                        "type": sh_type_val,
                    }
                )

        comments: list[str] = []
        comment_sec = elf.get_section_by_name(".comment")
        if comment_sec is not None:
            comments = sorted(
                {
                    s.decode("latin-1", errors="replace")
                    for s in comment_sec.data().split(b"\x00")
                    if s
                }
            )

        dt_needed: list[str] = []
        dyn_sec = elf.get_section_by_name(".dynamic")
        if isinstance(dyn_sec, DynamicSection):
            for tag in dyn_sec.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    dt_needed.append(str(tag.needed))

        sym_stats: dict[str, int] = {}
        symtab = elf.get_section_by_name(".symtab")
        if isinstance(symtab, SymbolTableSection):
            defined_funcs_exec = 0
            undef_syms = 0
            ztv_total = 0
            ztv_readable_ge24 = 0
            ztv_nobits = 0
            zthn_ztvn = 0
            for sym in symtab.iter_symbols():
                entry = sym.entry
                shndx = entry["st_shndx"]
                if shndx == "SHN_UNDEF" or shndx == 0:
                    undef_syms += 1
                    continue
                st_size = int(entry["st_size"])
                if (
                    entry["st_info"]["type"] == "STT_FUNC"
                    and st_size > 0
                    and isinstance(shndx, int)
                    and shndx in exec_sec_indices
                ):
                    defined_funcs_exec += 1
                name = sym.name
                if name.startswith("_ZTV"):
                    ztv_total += 1
                    if isinstance(shndx, int) and shndx in nobits_sec_indices:
                        ztv_nobits += 1
                    elif st_size >= 24:
                        ztv_readable_ge24 += 1
                elif name.startswith(("_ZTh", "_ZTv")):
                    zthn_ztvn += 1
            sym_stats = {
                "symtab_total": symtab.num_symbols(),
                "defined_exec_stt_func_gt0": defined_funcs_exec,
                "undef_symbols": undef_syms,
                "ztv_symbols_total": ztv_total,
                "ztv_readable_size_ge24": ztv_readable_ge24,
                "ztv_nobits_bss": ztv_nobits,
                "thunk_symbols_ZTh_ZTv": zthn_ztvn,
            }

        num_sections = elf.num_sections()

    return {
        "file": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": compute_file_sha256(path),
        "machine": hex(machine_val),
        "entry_point_va": hex(entry_va),
        "image_base": hex(min(pt_loads)) if pt_loads else None,
        "num_sections": num_sections,
        "key_sections": sections_info,
        "compilers_comment": comments,
        "dt_needed": dt_needed,
        "symtab_stats": sym_stats,
    }


def _check_single_binary(ctx: WorkspaceContext, spec: BinarySpec) -> bool:
    path = ctx.paths.staged_binary_path(spec.name)
    if not path.is_file():
        print(f"  [FAIL] {spec.name.value}: staged binary missing: {path}")
        return False

    t0 = time.monotonic()
    failures: list[str] = []
    summary = ""
    try:
        match spec.arch:
            case BinaryArch.PE32:
                hdr_failures, summary = verify_pe32_header(path)
            case BinaryArch.ELF64:
                hdr_failures, summary = verify_elf64_header(path)
        failures.extend(hdr_failures)
    except (pefile.PEFormatError, ELFError, OSError, ValueError) as exc:
        failures.append(f"header parse error ({spec.arch.value}): {exc}")

    actual_sha = compute_file_sha256(path)
    if spec.expected_sha256 is not None and actual_sha != spec.expected_sha256:
        failures.append(
            f"SHA256 mismatch: actual={actual_sha} != expected={spec.expected_sha256}. "
            "Run './tools/check binaries --report' to inspect the new baseline."
        )

    dt = time.monotonic() - t0
    if failures:
        print(f"  [FAIL] {spec.name.value} ({dt:.2f}s)")
        for item in failures:
            print(f"         - {item}")
        return False

    print(f"  [PASS] {spec.name.value} ({dt:.2f}s) — {summary}, sha256=ok")
    return True


def _run_report(ctx: WorkspaceContext, specs: Sequence[BinarySpec]) -> int:
    results: dict[str, object] = {}
    ok = True
    for spec in specs:
        path = ctx.paths.staged_binary_path(spec.name)
        if not path.is_file():
            print(f"ERROR: staged binary missing: {path}", file=sys.stderr)
            ok = False
            continue
        try:
            match spec.arch:
                case BinaryArch.PE32:
                    report = inspect_pe32(path)
                case BinaryArch.ELF64:
                    report = inspect_elf64(path)
        except (pefile.PEFormatError, ELFError, OSError, ValueError) as exc:
            print(f"ERROR: failed to inspect {path}: {exc}", file=sys.stderr)
            ok = False
            continue

        actual_sha = report.get("sha256")
        if spec.expected_sha256 is not None and actual_sha != spec.expected_sha256:
            print(
                f"NOTE: SHA256 drift for {spec.name.value}: "
                f"actual={actual_sha} != expected={spec.expected_sha256}",
                file=sys.stderr,
            )
        results[spec.staged_file_name] = report

    print(json.dumps(results, indent=2))
    return 0 if ok else 1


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

    if not names:
        specs = [BINARY_SPECS[bname] for bname in active_binaries(ctx.config)]
    else:
        specs = [BINARY_SPECS[BinaryName(raw)] for raw in names]
    return report_mode, specs


def run_check_binaries(repo_root: Path, args: Sequence[str]) -> int:
    ctx = WorkspaceContext.from_root(repo_root)
    try:
        report_mode, specs = _parse_args(ctx, args)
    except ValueError as exc:
        print(
            f"Usage: check binaries [--report] [binary...]\nError: {exc}",
            file=sys.stderr,
        )
        return 2

    if report_mode:
        return _run_report(ctx, specs)

    print(f"==> Checking {len(specs)} staged binaries in {ctx.paths.binaries_dir}")
    started = time.monotonic()
    ok = True
    for spec in specs:
        if not _check_single_binary(ctx, spec):
            ok = False
    total_dt = time.monotonic() - started
    print(
        f"Result [{'PASS' if ok else 'FAIL'}]: {len(specs)} binaries checked in {total_dt:.2f}s"
    )
    return 0 if ok else 1
