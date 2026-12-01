"""Post-auto-analysis `ProgramDB` mutator pass slots for `twdll analyze`."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from twdll.domain import BinaryArch, PassStats

AnalyzePass = Callable[[Any], PassStats]

ANALYZE_PASSES: dict[BinaryArch, tuple[AnalyzePass, ...]] = {
    BinaryArch.ELF64: (),
    BinaryArch.PE32: (),
}

__all__ = [
    "ANALYZE_PASSES",
    "AnalyzePass",
]
