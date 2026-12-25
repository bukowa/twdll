"""Public PyGhidra facade: runtime helpers, analyzer profiles, and per-binary pass tuples."""

from __future__ import annotations

from twdll._ghidra.analyze_passes import ANALYZE_PASSES, AnalyzePass
from twdll._ghidra.enrich_passes import ENRICH_PASSES, EnrichPass
from twdll._ghidra.extract_passes import EXTRACT_PASSES, ExtractPass
from twdll._ghidra.profiles import (
    ANALYZER_PROFILES,
    AnalyzerProfile,
    apply_analyzer_profile,
)
from twdll._ghidra.runtime import (
    MAX_ERROR_SHARE,
    AnalyzeSessionOptions,
    analyze_and_save_project,
    build_injection_report_from_passes,
    collect_program_function_addresses,
    ghidra_temp_dir,
    launch_ghidra_gui,
    make_task_monitor,
    open_ghidra_program_copy,
    open_ghidra_program_readonly,
    remove_ghidra_project,
    replace_ghidra_project,
    require_ghidra_toolchain,
    start_ghidra,
)

__all__ = [
    "ANALYZER_PROFILES",
    "ANALYZE_PASSES",
    "ENRICH_PASSES",
    "EXTRACT_PASSES",
    "MAX_ERROR_SHARE",
    "AnalyzePass",
    "AnalyzeSessionOptions",
    "AnalyzerProfile",
    "EnrichPass",
    "ExtractPass",
    "analyze_and_save_project",
    "apply_analyzer_profile",
    "build_injection_report_from_passes",
    "collect_program_function_addresses",
    "ghidra_temp_dir",
    "launch_ghidra_gui",
    "make_task_monitor",
    "open_ghidra_program_copy",
    "open_ghidra_program_readonly",
    "remove_ghidra_project",
    "replace_ghidra_project",
    "require_ghidra_toolchain",
    "start_ghidra",
]
