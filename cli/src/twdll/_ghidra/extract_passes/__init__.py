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
from twdll.domain import BinaryArch, PassStats, ProgressCallback, WorkspaceContext, noop_progress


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


EXTRACT_PASSES: dict[BinaryArch, tuple[ExtractPass, ...]] = {
    BinaryArch.ELF64: (run_core_tables, run_pseudocode),
    BinaryArch.PE32: (run_core_tables, run_pseudocode),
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
