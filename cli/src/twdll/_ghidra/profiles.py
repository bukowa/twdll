"""Declarative Ghidra loader and analyzer profiles per `BinaryName`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from twdll._ghidra import runtime
from twdll.domain import BinaryName


@dataclass(frozen=True, slots=True)
class AnalyzerProfile:
    description: str
    loader_args: tuple[tuple[str, str], ...] = ()
    analyzer_options: tuple[tuple[str, bool | int], ...] = ()


# Without its switches a giant function loses code or falls apart into pieces.
_SWITCH_TIME_LIMIT = "Decompiler Switch Analysis.Analysis Decompiler Timeout (sec)"

_ATTILA_LINUX_64_PROFILE = AnalyzerProfile(
    description="Configure attila_linux_64 low-RAM external-DWARF analyzers",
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
        # Within Ghidra's 60 s `DEBUG_FRONT_END_UI::draw` does not get its `switch`, and on a busy
        # computer neither does `parse_objective` (38 s on an idle Ryzen 9 5900X).
        (_SWITCH_TIME_LIMIT, 600),
    ),
)

_WINDOWS_32_PROFILE = AnalyzerProfile(
    description="Configure 32-bit Windows analyzers",
    analyzer_options=(
        # It describes printf-style calls without a calling convention: the decompiler then
        # misreads the stack in the rest of the calling function.
        ("Variadic Function Signature Override", False),
        # `pe32_signatures` does this work. Ghidra only leaves it out by itself for large programs.
        ("Decompiler Parameter ID", False),
        (_SWITCH_TIME_LIMIT, runtime.ANALYSIS_DECOMPILE_TIMEOUT_SECONDS),
        (
            "Call Convention ID.Analysis Decompiler Timeout (sec)",
            runtime.ANALYSIS_DECOMPILE_TIMEOUT_SECONDS,
        ),
    ),
)

ANALYZER_PROFILES: dict[BinaryName, AnalyzerProfile] = {
    BinaryName.ATTILA_LINUX_64: _ATTILA_LINUX_64_PROFILE,
    BinaryName.ATTILA_WINDOWS_32: _WINDOWS_32_PROFILE,
    BinaryName.ROME2_WINDOWS_32: _WINDOWS_32_PROFILE,
    BinaryName.TOB_WINDOWS_32: _WINDOWS_32_PROFILE,
}


def apply_analyzer_profile(program: Any, profile: AnalyzerProfile) -> None:
    """Apply `profile.analyzer_options` atomically to `program` before auto-analysis."""
    if not profile.analyzer_options:
        return
    tx_id = int(program.startTransaction(profile.description))
    committed = False
    try:
        options = program.getOptions("Analyzers")
        missing = [
            opt_name
            for opt_name, _ in profile.analyzer_options
            if not bool(options.contains(opt_name))
        ]
        if missing:
            manager_cls = runtime.jclass("ghidra.app.plugin.core.analysis.AutoAnalysisManager")
            manager = manager_cls.getAnalysisManager(program)
            if manager is not None:
                manager.initializeOptions()
            options = program.getOptions("Analyzers")
            missing = [
                opt_name
                for opt_name, _ in profile.analyzer_options
                if not bool(options.contains(opt_name))
            ]
        if missing:
            joined = ", ".join(missing)
            msg = f"Unknown Ghidra analyzer option(s) for {profile.description!r}: {joined}"
            raise ValueError(msg)
        for opt_name, value in profile.analyzer_options:
            if isinstance(value, bool):
                options.setBoolean(opt_name, value)
            else:
                options.setInt(opt_name, value)
        committed = True
    finally:
        program.endTransaction(tx_id, committed)
