"""Internal PyGhidra lifecycle and DWARF injection passes."""

from __future__ import annotations

from twdll._ghidra.decompile import (
    DecompileOptions,
    iter_pseudocode,
)
from twdll._ghidra.dwarf_layouts import (
    DwarfLayoutInputs,
    pass2_vtables_and_structs,
)
from twdll._ghidra.dwarf_locals import (
    DwarfLocalInputs,
    pass4_locals_and_inlines,
)
from twdll._ghidra.dwarf_signatures import (
    DwarfSignatureInputs,
    pass3_signatures,
)
from twdll._ghidra.dwarf_types import (
    pass1_type_shells,
)
from twdll._ghidra.extract_facts import (
    iter_functions,
    iter_sections,
    iter_strings,
    iter_symbols,
    iter_xrefs,
)
from twdll._ghidra.lifecycle import (
    MAX_DECOMPILE_WORKERS,
    analyze_and_save_project,
    build_injection_report,
    detect_host_ram_bytes,
    ghidra_temp_dir,
    jarray,
    jclass,
    make_task_monitor,
    open_ghidra_program_copy,
    recommended_jvm_heap_gb,
    recommended_worker_count,
    redirect_java_stdout_to_stderr,
    remove_ghidra_project,
    require_ghidra_toolchain,
    start_ghidra,
)

__all__ = [
    "MAX_DECOMPILE_WORKERS",
    "DecompileOptions",
    "DwarfLayoutInputs",
    "DwarfLocalInputs",
    "DwarfSignatureInputs",
    "analyze_and_save_project",
    "build_injection_report",
    "detect_host_ram_bytes",
    "ghidra_temp_dir",
    "iter_functions",
    "iter_pseudocode",
    "iter_sections",
    "iter_strings",
    "iter_symbols",
    "iter_xrefs",
    "jarray",
    "jclass",
    "make_task_monitor",
    "open_ghidra_program_copy",
    "pass1_type_shells",
    "pass2_vtables_and_structs",
    "pass3_signatures",
    "pass4_locals_and_inlines",
    "recommended_jvm_heap_gb",
    "recommended_worker_count",
    "redirect_java_stdout_to_stderr",
    "remove_ghidra_project",
    "require_ghidra_toolchain",
    "start_ghidra",
]
