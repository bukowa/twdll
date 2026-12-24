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
from twdll._ghidra.extract_passes.pe32_metadata import (
    iter_pe_function_exits,
    iter_pe_imports,
    iter_pe_reloc_code_ptrs,
    run_pe32_metadata,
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


_LINUX_64_MIN_RETRY_TIMEOUT = 600


def _run_pseudocode_linux_64(
    program: Any,
    writer: ExtractStagingWriter,
    ctx: WorkspaceContext,
    *,
    prefix: str = "",
    on_progress: ProgressCallback = noop_progress,
    max_payload_mb: int = 512,
    decompile_timeout: int = 30,
) -> PassStats:
    return run_pseudocode(
        program,
        writer,
        ctx,
        prefix=prefix,
        on_progress=on_progress,
        max_payload_mb=max_payload_mb,
        decompile_timeout=decompile_timeout,
        min_retry_timeout=_LINUX_64_MIN_RETRY_TIMEOUT,
        # 95% of the functions use class types, and one class leads to up to thousands of others.
        # Loading them again for each function takes 1 s, the function itself 10 ms.
        keep_native_cache=True,
    )


_PE32_EXTRACT_PASSES: tuple[ExtractPass, ...] = (
    run_core_tables,
    run_pe32_metadata,
    run_pseudocode,
)
_LINUX_64_EXTRACT_PASSES: tuple[ExtractPass, ...] = (run_core_tables, _run_pseudocode_linux_64)

EXTRACT_PASSES: dict[BinaryName, tuple[ExtractPass, ...]] = {
    BinaryName.ATTILA_LINUX_64: _LINUX_64_EXTRACT_PASSES,
    BinaryName.ATTILA_WINDOWS_32: _PE32_EXTRACT_PASSES,
    BinaryName.ROME2_WINDOWS_32: _PE32_EXTRACT_PASSES,
    BinaryName.TOB_WINDOWS_32: _PE32_EXTRACT_PASSES,
}

__all__ = [
    "EXTRACT_PASSES",
    "DecompileOptions",
    "ExtractPass",
    "iter_functions",
    "iter_pe_function_exits",
    "iter_pe_imports",
    "iter_pe_reloc_code_ptrs",
    "iter_pseudocode",
    "iter_sections",
    "iter_strings",
    "iter_symbols",
    "iter_xrefs",
    "run_core_tables",
    "run_pe32_metadata",
    "run_pseudocode",
]
