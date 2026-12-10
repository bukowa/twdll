"""Pure-`pefile` offline PE32 verification helper shared by `tools/check_*.py`."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pefile

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

_MAX_RTTI_BASE_CLASSES = 256
_MAX_RTTI_NAME_BYTES = 1024
_RTTI_TD_KINDS = frozenset({ord("V"), ord("U"), ord("W")})


@dataclass(frozen=True, slots=True)
class PeSectionInfo:
    name: str
    rva: int
    va: int
    virtual_size: int
    raw_size: int
    initialized_size: int
    bss_size: int
    is_read: bool
    is_write: bool
    is_exec: bool
    raw_offset: int = 0


@dataclass(frozen=True, slots=True)
class PeRelocEntry:
    slot_va: int
    target_va: int
    source_section: str
    target_section: str
    source_is_exec: bool
    target_is_exec: bool
    target_in_sections: bool


@dataclass(frozen=True, slots=True)
class PeRttiCol:
    col_va: int
    td_va: int
    chd_va: int
    bca_va: int
    type_name: str
    num_base_classes: int
    vtable_slot0_va: int | None


@dataclass(frozen=True, slots=True)
class PeImportEntry:
    iat_slot_va: int
    dll_name: str
    import_name: str | None
    ordinal: int | None


@dataclass(frozen=True, slots=True)
class Pe32Info:
    image_base: int
    entry_point_va: int
    sections: tuple[PeSectionInfo, ...]
    exec_root_vas: frozenset[int]
    non_exec_export_vas: frozenset[int]
    tls_callback_vas: tuple[int, ...]
    relocs: tuple[PeRelocEntry, ...]
    rtti_cols: tuple[PeRttiCol, ...]
    imports: tuple[PeImportEntry, ...]
    delay_import_count: int
    reloc_type_counts: tuple[tuple[int, int], ...] = ()
    type_descriptor_count: int = 0


def _decode_latin1_z(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace")


def _section_span(sec: PeSectionInfo) -> int:
    return max(sec.virtual_size, sec.raw_size)


def _find_section_by_rva(
    sections: Sequence[PeSectionInfo], rva: int
) -> PeSectionInfo | None:
    if rva < 0:
        return None
    for sec in sections:
        if sec.rva <= rva < sec.rva + _section_span(sec):
            return sec
    return None


def _rva_to_file_offset(
    sections: Sequence[PeSectionInfo], rva: int
) -> tuple[int, PeSectionInfo] | None:
    sec = _find_section_by_rva(sections, rva)
    if sec is None or sec.raw_offset <= 0:
        return None
    delta = rva - sec.rva
    if delta < sec.raw_size:
        return sec.raw_offset + delta, sec
    return None


def _is_in_initialized_exec(sections: Sequence[PeSectionInfo], va: int) -> bool:
    for sec in sections:
        if (
            sec.is_exec
            and sec.initialized_size > 0
            and sec.raw_offset > 0
            and sec.va <= va < sec.va + sec.initialized_size
        ):
            return True
    return False


def _readable_non_exec_offset(
    sections: Sequence[PeSectionInfo],
    va: int,
    byte_len: int,
    raw_len: int,
) -> tuple[int, PeSectionInfo] | None:
    if byte_len <= 0:
        return None
    for sec in sections:
        if (
            not sec.is_read
            or sec.is_exec
            or sec.initialized_size <= 0
            or sec.raw_offset <= 0
        ):
            continue
        delta = va - sec.va
        if 0 <= delta and delta + byte_len <= sec.initialized_size:
            foff = sec.raw_offset + delta
            if foff + byte_len <= raw_len:
                return foff, sec
    return None


def _u32(raw: memoryview, offset: int) -> int:
    return int.from_bytes(raw[offset : offset + 4], "little")


def _extract_sections(pe: Any, image_base: int) -> tuple[PeSectionInfo, ...]:
    out: list[PeSectionInfo] = []
    for sec in pe.sections:
        name = _decode_latin1_z(bytes(sec.Name))
        rva = int(sec.VirtualAddress)
        vsize = int(sec.Misc_VirtualSize)
        raw_size = int(sec.SizeOfRawData)
        raw_offset = int(sec.PointerToRawData)
        chars = int(sec.Characteristics)
        out.append(
            PeSectionInfo(
                name=name,
                rva=rva,
                va=image_base + rva,
                virtual_size=vsize,
                raw_size=raw_size,
                initialized_size=min(vsize, raw_size),
                bss_size=max(0, vsize - raw_size),
                is_read=bool(chars & IMAGE_SCN_MEM_READ),
                is_write=bool(chars & IMAGE_SCN_MEM_WRITE),
                is_exec=bool(chars & IMAGE_SCN_MEM_EXECUTE),
                raw_offset=raw_offset,
            )
        )
    return tuple(out)


def _extract_tls_callbacks(
    pe: Any,
    raw: memoryview,
    image_base: int,
    sections: Sequence[PeSectionInfo],
) -> tuple[int, ...]:
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is None:
        return ()
    cb_va = int(tls.struct.AddressOfCallBacks)
    if cb_va < image_base:
        return ()
    loc = _rva_to_file_offset(sections, cb_va - image_base)
    if loc is None:
        return ()
    cb_off, sec = loc
    sec_raw_end = min(len(raw), sec.raw_offset + sec.raw_size)
    callbacks: list[int] = []
    while cb_off + 4 <= sec_raw_end:
        fn_va = _u32(raw, cb_off)
        if fn_va == 0:
            break
        callbacks.append(fn_va)
        cb_off += 4
    return tuple(callbacks)


def _extract_roots(
    pe: Any,
    image_base: int,
    entry_rva: int,
    sections: Sequence[PeSectionInfo],
    tls_callbacks: Sequence[int],
) -> tuple[frozenset[int], frozenset[int]]:
    exec_roots: set[int] = set()
    non_exec_exports: set[int] = set()

    if entry_rva > 0:
        entry_va = image_base + entry_rva
        if _is_in_initialized_exec(sections, entry_va):
            exec_roots.add(entry_va)

    for cb_va in tls_callbacks:
        if _is_in_initialized_exec(sections, cb_va):
            exec_roots.add(cb_va)

    exp_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp_dir is not None:
        for sym in exp_dir.symbols:
            if getattr(sym, "forwarder", None):
                continue
            sym_rva = getattr(sym, "address", None)
            if sym_rva is None or int(sym_rva) <= 0:
                continue
            exp_va = image_base + int(sym_rva)
            if _is_in_initialized_exec(sections, exp_va):
                exec_roots.add(exp_va)
            else:
                non_exec_exports.add(exp_va)

    return frozenset(exec_roots), frozenset(non_exec_exports)


def _extract_relocs(
    pe: Any,
    raw: memoryview,
    image_base: int,
    sections: Sequence[PeSectionInfo],
) -> tuple[tuple[PeRelocEntry, ...], tuple[tuple[int, int], ...]]:
    reloc_abs = pefile.RELOCATION_TYPE["IMAGE_REL_BASED_ABSOLUTE"]
    reloc_highlow = pefile.RELOCATION_TYPE["IMAGE_REL_BASED_HIGHLOW"]
    reloc_types: Counter[int] = Counter()
    entries: list[PeRelocEntry] = []

    for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) or []:
        for entry in block.entries:
            rtype = int(entry.type)
            if rtype == reloc_abs:
                continue
            reloc_types[rtype] += 1
            if rtype != reloc_highlow:
                continue
            src_rva = int(entry.rva)
            loc = _rva_to_file_offset(sections, src_rva)
            if loc is None:
                continue
            src_off, src_sec = loc
            if src_off + 4 > len(raw):
                continue
            dst_va = _u32(raw, src_off)
            dst_sec = _find_section_by_rva(sections, dst_va - image_base)
            target_in_sections = dst_sec is not None
            target_is_exec = (
                dst_sec is not None
                and dst_sec.is_exec
                and dst_sec.initialized_size > 0
                and dst_va < dst_sec.va + dst_sec.initialized_size
            )
            entries.append(
                PeRelocEntry(
                    slot_va=image_base + src_rva,
                    target_va=dst_va,
                    source_section=src_sec.name,
                    target_section=dst_sec.name if dst_sec is not None else "<outside>",
                    source_is_exec=src_sec.is_exec,
                    target_is_exec=target_is_exec,
                    target_in_sections=target_in_sections,
                )
            )
    return tuple(entries), tuple(sorted(reloc_types.items()))


def _count_type_descriptors(raw_bytes: bytes, sections: Sequence[PeSectionInfo]) -> int:
    td_vas: set[int] = set()
    for sec in sections:
        if (
            not sec.is_read
            or sec.is_exec
            or sec.initialized_size <= 0
            or sec.raw_offset <= 0
        ):
            continue
        end = min(len(raw_bytes), sec.raw_offset + sec.initialized_size)
        if end <= sec.raw_offset:
            continue
        chunk = raw_bytes[sec.raw_offset : end]
        idx = 0
        while True:
            pos = chunk.find(b".?A", idx)
            if pos == -1:
                break
            if pos >= 8 and pos + 4 < len(chunk) and chunk[pos + 3] in _RTTI_TD_KINDS:
                td_vas.add(sec.va + (pos - 8))
            idx = pos + 3
    return len(td_vas)


def _read_rtti_type_name(
    raw_bytes: bytes,
    sections: Sequence[PeSectionInfo],
    td_va: int,
) -> str | None:
    loc = _readable_non_exec_offset(sections, td_va, 12, len(raw_bytes))
    if loc is None:
        return None
    td_off, td_sec = loc
    name_start = td_off + 8
    sec_limit = min(len(raw_bytes), td_sec.raw_offset + td_sec.initialized_size)
    scan_end = min(sec_limit, name_start + _MAX_RTTI_NAME_BYTES)
    nul_pos = raw_bytes.find(b"\x00", name_start, scan_end)
    if nul_pos == -1:
        return None
    name_bytes = raw_bytes[name_start:nul_pos]
    if len(name_bytes) < 4 or not name_bytes.startswith(b".?A"):
        return None
    return name_bytes.decode("latin-1", errors="replace")


def _extract_rtti(
    raw: memoryview,
    sections: Sequence[PeSectionInfo],
    relocs: Sequence[PeRelocEntry],
) -> tuple[tuple[PeRttiCol, ...], int]:
    raw_bytes = bytes(raw)
    raw_len = len(raw_bytes)
    td_count = _count_type_descriptors(raw_bytes, sections)

    reloc_by_slot: dict[int, PeRelocEntry] = {r.slot_va: r for r in relocs}
    col_ptr_slots: dict[int, list[int]] = {}
    for reloc in relocs:
        if not reloc.source_is_exec:
            col_ptr_slots.setdefault(reloc.target_va, []).append(reloc.slot_va)

    cols: list[PeRttiCol] = []
    seen_cols: set[int] = set()
    for r_td in relocs:
        if r_td.source_is_exec:
            continue
        col_va = r_td.slot_va - 12
        if col_va in seen_cols:
            continue
        col_loc = _readable_non_exec_offset(sections, col_va, 20, raw_len)
        if col_loc is None:
            continue
        col_off, _ = col_loc
        if _u32(raw, col_off) != 0:
            continue

        # Hop 1: COL -> TypeDescriptor
        td_va = r_td.target_va
        type_name = _read_rtti_type_name(raw_bytes, sections, td_va)
        if type_name is None:
            continue

        # Hop 2: COL -> ClassHierarchyDescriptor
        r_chd = reloc_by_slot.get(col_va + 16)
        if r_chd is None or r_chd.source_is_exec:
            continue
        chd_va = r_chd.target_va
        chd_loc = _readable_non_exec_offset(sections, chd_va, 16, raw_len)
        if chd_loc is None:
            continue
        chd_off, _ = chd_loc
        if _u32(raw, chd_off) != 0:
            continue
        num_base_classes = _u32(raw, chd_off + 8)
        if not (1 <= num_base_classes <= _MAX_RTTI_BASE_CLASSES):
            continue

        # Hop 3: ClassHierarchyDescriptor -> BaseClassArray
        r_bca = reloc_by_slot.get(chd_va + 12)
        if r_bca is None or r_bca.source_is_exec:
            continue
        bca_va = r_bca.target_va
        if (
            _readable_non_exec_offset(sections, bca_va, num_base_classes * 4, raw_len)
            is None
        ):
            continue

        seen_cols.add(col_va)
        vtable_slot0_va: int | None = None
        for col_ptr_va in sorted(col_ptr_slots.get(col_va, ())):
            slot0_reloc = reloc_by_slot.get(col_ptr_va + 4)
            if (
                slot0_reloc is not None
                and not slot0_reloc.source_is_exec
                and slot0_reloc.target_is_exec
            ):
                vtable_slot0_va = slot0_reloc.target_va
                break

        cols.append(
            PeRttiCol(
                col_va=col_va,
                td_va=td_va,
                chd_va=chd_va,
                bca_va=bca_va,
                type_name=type_name,
                num_base_classes=num_base_classes,
                vtable_slot0_va=vtable_slot0_va,
            )
        )

    cols.sort(key=lambda c: c.col_va)
    return tuple(cols), td_count


def _extract_imports(pe: Any) -> tuple[tuple[PeImportEntry, ...], int]:
    entries: list[PeImportEntry] = []
    for imp_desc in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll_name = (
            _decode_latin1_z(bytes(imp_desc.dll)) if imp_desc.dll else "<unknown>"
        )
        for imp in imp_desc.imports:
            by_ord = bool(getattr(imp, "import_by_ordinal", False))
            import_name = (
                None if by_ord or not imp.name else _decode_latin1_z(bytes(imp.name))
            )
            ordinal = (
                int(imp.ordinal)
                if by_ord and getattr(imp, "ordinal", None) is not None
                else None
            )
            entries.append(
                PeImportEntry(
                    iat_slot_va=int(imp.address),
                    dll_name=dll_name,
                    import_name=import_name,
                    ordinal=ordinal,
                )
            )

    delay_import_count = sum(
        len(desc.imports)
        for desc in (getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or [])
    )
    return tuple(entries), delay_import_count


def inspect_pe32_pe(pe: Any) -> Pe32Info:
    """Extract permission-driven PE32 ground truth from a parsed `pefile.PE` object."""
    machine = int(pe.FILE_HEADER.Machine)
    magic = int(pe.OPTIONAL_HEADER.Magic)
    if machine != pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_I386"]:
        raise ValueError(f"Expected PE32 i386 machine 0x14c, got {machine:#x}")
    if magic != pefile.OPTIONAL_HEADER_MAGIC_PE:
        raise ValueError(f"Expected PE32 magic 0x10b, got {magic:#x}")

    image_base = int(pe.OPTIONAL_HEADER.ImageBase)
    entry_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    entry_point_va = image_base + entry_rva

    with memoryview(pe.__data__) as raw:
        sections = _extract_sections(pe, image_base)
        tls_callbacks = _extract_tls_callbacks(pe, raw, image_base, sections)
        exec_roots, non_exec_exports = _extract_roots(
            pe, image_base, entry_rva, sections, tls_callbacks
        )
        relocs, reloc_type_counts = _extract_relocs(pe, raw, image_base, sections)
        rtti_cols, td_count = _extract_rtti(raw, sections, relocs)
        imports, delay_import_count = _extract_imports(pe)

    return Pe32Info(
        image_base=image_base,
        entry_point_va=entry_point_va,
        sections=sections,
        exec_root_vas=exec_roots,
        non_exec_export_vas=non_exec_exports,
        tls_callback_vas=tls_callbacks,
        relocs=relocs,
        rtti_cols=rtti_cols,
        imports=imports,
        delay_import_count=delay_import_count,
        reloc_type_counts=reloc_type_counts,
        type_descriptor_count=td_count,
    )


def inspect_pe32_file(path: Path) -> Pe32Info:
    """Parse a PE32 binary in a single `pefile` pass (`fast_load=False`)."""
    pe = pefile.PE(str(path), fast_load=False)
    try:
        return inspect_pe32_pe(pe)
    finally:
        pe.close()


def pe32_census_summary(info: Pe32Info) -> dict[str, object]:
    """Return additive zero-CFG PE32 census counts for `--report`."""
    reloc_matrix = Counter(
        f"{reloc.source_section} -> {reloc.target_section}" for reloc in info.relocs
    )
    return {
        "exec_roots": len(info.exec_root_vas),
        "non_exec_exports": len(info.non_exec_export_vas),
        "reloc_matrix": dict(reloc_matrix.most_common()),
        "out_of_section_relocs": sum(
            1 for reloc in info.relocs if not reloc.target_in_sections
        ),
        "rtti_valid_cols": len(info.rtti_cols),
        "rtti_slot0_count": sum(
            1 for col in info.rtti_cols if col.vtable_slot0_va is not None
        ),
        "iat_import_count": len(info.imports),
        "delay_import_count": info.delay_import_count,
    }
