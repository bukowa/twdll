"""Post-auto-analysis `ProgramDB` mutator pass slots for `twdll analyze`."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from twdll._ghidra.analyze_passes.pe32_reloc_recovery import run_pe32_reloc_recovery
from twdll._ghidra.analyze_passes.pe32_signatures import run_pe32_signatures
from twdll.domain import BinaryName, PassStats

AnalyzePass = Callable[[Any], PassStats]

ANALYZE_PASSES: dict[BinaryName, tuple[AnalyzePass, ...]] = {
    BinaryName.ATTILA_LINUX_64: (),
    BinaryName.ATTILA_WINDOWS_32: (run_pe32_reloc_recovery, run_pe32_signatures),
    BinaryName.ROME2_WINDOWS_32: (run_pe32_reloc_recovery, run_pe32_signatures),
    BinaryName.TOB_WINDOWS_32: (run_pe32_reloc_recovery, run_pe32_signatures),
}

__all__ = [
    "ANALYZE_PASSES",
    "AnalyzePass",
    "run_pe32_reloc_recovery",
    "run_pe32_signatures",
]
