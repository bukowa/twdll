"""Pre-decompile `ProgramDB` enrichment pass slots (`(program, db_path) -> PassStats`)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from twdll._ghidra.enrich_passes.dwarf_layouts import (
    DwarfLayoutInputs,
    pass2_vtables_and_structs,
    run_dwarf_layouts,
)
from twdll._ghidra.enrich_passes.dwarf_locals import (
    DwarfLocalInputs,
    pass4_locals_and_inlines,
    run_dwarf_locals,
)
from twdll._ghidra.enrich_passes.dwarf_signatures import (
    STATIC_NORETURN_NAMES,
    DwarfSignatureInputs,
    pass3_signatures,
    run_dwarf_signatures,
)
from twdll._ghidra.enrich_passes.dwarf_types import (
    is_sentinel_enumerator_name,
    pass1_type_shells,
    run_dwarf_types,
)
from twdll.domain import BinaryName, PassStats

EnrichPass = Callable[[Any, Path], PassStats]

ENRICH_PASSES: dict[BinaryName, tuple[EnrichPass, ...]] = {
    BinaryName.ATTILA_LINUX_64: (
        run_dwarf_types,
        run_dwarf_layouts,
        run_dwarf_signatures,
        run_dwarf_locals,
    ),
    BinaryName.ATTILA_WINDOWS_32: (),
    BinaryName.ROME2_WINDOWS_32: (),
    BinaryName.TOB_WINDOWS_32: (),
}

__all__ = [
    "ENRICH_PASSES",
    "STATIC_NORETURN_NAMES",
    "DwarfLayoutInputs",
    "DwarfLocalInputs",
    "DwarfSignatureInputs",
    "EnrichPass",
    "is_sentinel_enumerator_name",
    "pass1_type_shells",
    "pass2_vtables_and_structs",
    "pass3_signatures",
    "pass4_locals_and_inlines",
    "run_dwarf_layouts",
    "run_dwarf_locals",
    "run_dwarf_signatures",
    "run_dwarf_types",
]
