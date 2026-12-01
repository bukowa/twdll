"""Declarative Ghidra loader and analyzer profiles per `BinaryArch`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from twdll.domain import BinaryArch


@dataclass(frozen=True, slots=True)
class AnalyzerProfile:
    description: str
    loader_args: tuple[tuple[str, str], ...] = ()
    analyzer_options: tuple[tuple[str, bool], ...] = ()


ANALYZER_PROFILES: dict[BinaryArch, AnalyzerProfile] = {
    BinaryArch.ELF64: AnalyzerProfile(
        description="Configure ELF64 low-RAM DWARF-external analyzers",
        loader_args=(("-loader-includeOtherBlocks", "false"),),
        analyzer_options=(
            ("DWARF", False),
            ("GCC Exception Handlers", False),
            ("Embedded Media", False),
            ("Call Convention ID", False),
            ("Demangler GNU.Apply Function Signatures", False),
            ("Demangler GNU.Apply Function Calling Conventions", False),
            ("Create Address Tables", False),
            ("Stack", False),
            ("Variadic Function Signature Override", False),
            ("Non-Returning Functions - Discovered", False),
        ),
    ),
    BinaryArch.PE32: AnalyzerProfile(
        description="Default PE32 analyzers",
        loader_args=(),
        analyzer_options=(),
    ),
}


def apply_analyzer_profile(program: Any, profile: AnalyzerProfile) -> None:
    """Apply `profile.analyzer_options` atomically to `program` before auto-analysis."""
    if not profile.analyzer_options:
        return
    tx_id = int(program.startTransaction(profile.description))
    try:
        options = program.getOptions("Analyzers")
        for opt_name, enabled in profile.analyzer_options:
            options.setBoolean(opt_name, enabled)
    finally:
        program.endTransaction(tx_id, True)
