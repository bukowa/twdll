"""ProgramDB-to-SQLite extraction pass slots (`(program, writer, ctx) -> PassStats`)."""

from __future__ import annotations

from typing import Any, Protocol

from twdll._ghidra.extract_passes.core_tables import (
    iter_functions,
    iter_sections,
    iter_strings,
    iter_symbols,
    iter_xrefs,
    run_core_tables,
)
from twdll._ghidra.extract_passes.pseudocode import (
    DecompileOptions,
    iter_pseudocode,
    run_pseudocode,
)
from twdll.database import ExtractStagingWriter
from twdll.domain import BinaryName, PassStats, ProgressCallback, WorkspaceContext, noop_progress


class ExtractPass(Protocol):
    def __call__(
        self,
        program: Any,
        writer: ExtractStagingWriter,
        ctx: WorkspaceContext,
        *,
        prefix: str = "",
        on_progress: ProgressCallback = noop_progress,
        max_payload_mb: int = 512,
        decompile_timeout: int = 30,
    ) -> PassStats: ...


_DEFAULT_EXTRACT_PASSES: tuple[ExtractPass, ...] = (run_core_tables, run_pseudocode)

EXTRACT_PASSES: dict[BinaryName, tuple[ExtractPass, ...]] = {
    BinaryName.ATTILA_LINUX_64: _DEFAULT_EXTRACT_PASSES,
    BinaryName.ATTILA_WINDOWS_32: _DEFAULT_EXTRACT_PASSES,
    BinaryName.ROME2_WINDOWS_32: _DEFAULT_EXTRACT_PASSES,
    BinaryName.TOB_WINDOWS_32: _DEFAULT_EXTRACT_PASSES,
}

__all__ = [
    "EXTRACT_PASSES",
    "DecompileOptions",
    "ExtractPass",
    "iter_functions",
    "iter_pseudocode",
    "iter_sections",
    "iter_strings",
    "iter_symbols",
    "iter_xrefs",
    "run_core_tables",
    "run_pseudocode",
]
