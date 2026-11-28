"""Streaming Ghidra structural fact extractors (sections, functions, symbols, strings, xrefs)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from twdll.domain import (
    Address,
    FunctionRow,
    SectionRow,
    StringEncoding,
    StringRow,
    SymbolKind,
    SymbolRow,
    XrefKind,
    XrefRow,
)

_SYMBOL_KIND_MAP: dict[str, SymbolKind] = {
    "FUNCTION": SymbolKind.FUNCTION,
    "LABEL": SymbolKind.LABEL,
}


def _format_namespace(ns: Any) -> str:
    if ns is None or (hasattr(ns, "isGlobal") and bool(ns.isGlobal())):
        return ""
    return str(ns.getName(True))


def _external_library_name(sym: Any) -> str | None:
    ns = sym.getParentNamespace()
    while ns is not None and not (hasattr(ns, "isGlobal") and bool(ns.isGlobal())):
        parent = ns.getParentNamespace()
        if parent is None or (hasattr(parent, "isGlobal") and bool(parent.isGlobal())):
            return str(ns.getName())
        ns = parent
    return None


def iter_sections(program: Any) -> Iterator[SectionRow]:
    """Stream loaded, non-overlay memory blocks from `program`."""
    for block in program.getMemory().getBlocks():
        if not (bool(block.isLoaded()) and not bool(block.isOverlay())):
            continue
        start = block.getStart()
        if not bool(start.isMemoryAddress()):
            continue
        end = block.getEnd()
        yield SectionRow(
            name=str(block.getName()),
            start_address=Address(int(start.getOffset())),
            end_address=Address(int(end.getOffset())),
            byte_size=int(block.getSize()),
            is_read=bool(block.isRead()),
            is_write=bool(block.isWrite()),
            is_exec=bool(block.isExecute()),
            is_initialized=bool(block.isInitialized()),
        )


def _thunk_target_address(fn: Any) -> Address | None:
    if not bool(fn.isThunk()):
        return None
    target = fn.getThunkedFunction(False)
    if target is None or bool(target.isExternal()):
        return None
    target_addr = target.getEntryPoint()
    if target_addr is None or not bool(target_addr.isMemoryAddress()):
        return None
    return Address(int(target_addr.getOffset()))


def iter_functions(program: Any) -> Iterator[FunctionRow]:
    """Stream non-external RAM functions from `program`."""
    for fn in program.getFunctionManager().getFunctions(True):
        entry = fn.getEntryPoint()
        if not bool(entry.isMemoryAddress()):
            continue
        addr = Address(int(entry.getOffset()))
        body = fn.getBody()
        max_addr = body.getMaxAddress() if body is not None else None
        end_addr = Address(int(max_addr.getOffset())) if max_addr is not None else addr
        byte_size = int(body.getNumAddresses()) if body is not None else 0
        sym = fn.getSymbol()
        is_default = sym is not None and str(sym.getSource()) == "DEFAULT"
        yield FunctionRow(
            address=addr,
            end_address=end_addr,
            byte_size=byte_size,
            name=str(fn.getName()),
            namespace=_format_namespace(fn.getParentNamespace()),
            signature=str(fn.getPrototypeString(False, False)),
            calling_convention=str(fn.getCallingConventionName()),
            is_thunk=bool(fn.isThunk()),
            thunk_target_address=_thunk_target_address(fn),
            is_noreturn=bool(fn.hasNoReturn()),
            is_variadic=bool(fn.hasVarArgs()),
            is_default_name=is_default,
        )


def iter_symbols(program: Any) -> Iterator[SymbolRow]:
    """Stream RAM symbols and `EXTERNAL:` imports (`address=None`) from `program`."""
    listing = program.getListing()
    for sym in program.getSymbolTable().getAllSymbols(True):
        if bool(sym.isExternal()):
            yield SymbolRow(
                address=None,
                name=str(sym.getName()),
                namespace=_format_namespace(sym.getParentNamespace()),
                kind=SymbolKind.EXTERNAL,
                is_primary=bool(sym.isPrimary()),
                is_external=True,
                external_library=_external_library_name(sym),
            )
            continue
        addr = sym.getAddress()
        if addr is None or not bool(addr.isMemoryAddress()):
            continue
        sym_type = str(sym.getSymbolType()).upper()
        kind = _SYMBOL_KIND_MAP.get(sym_type)
        if kind is None:
            continue
        if kind == SymbolKind.LABEL and listing.getDefinedDataAt(addr) is not None:
            kind = SymbolKind.DATA
        yield SymbolRow(
            address=Address(int(addr.getOffset())),
            name=str(sym.getName()),
            namespace=_format_namespace(sym.getParentNamespace()),
            kind=kind,
            is_primary=bool(sym.isPrimary()),
            is_external=False,
            external_library=None,
        )


def _classify_string_encoding(data_type_name: str) -> StringEncoding:
    lower = data_type_name.lower()
    if "unicode32" in lower or "utf32" in lower:
        return StringEncoding.UTF32LE
    if "unicode" in lower or "utf16" in lower:
        return StringEncoding.UTF16LE
    if "utf8" in lower:
        return StringEncoding.UTF8
    if "string" in lower or "ascii" in lower:
        return StringEncoding.ASCII
    return StringEncoding.UNKNOWN


def iter_strings(program: Any) -> Iterator[StringRow]:
    """Stream defined string literals in RAM from `program`."""
    memory = program.getMemory()
    for data in program.getListing().getDefinedData(True):
        addr = data.getAddress()
        if addr is None or not bool(addr.isMemoryAddress()):
            continue
        if not bool(data.hasStringValue()):
            continue
        val = data.getValue()
        if val is None:
            continue
        block = memory.getBlock(addr)
        dt = data.getDataType()
        dt_name = str(dt.getName()) if dt is not None else ""
        yield StringRow(
            address=Address(int(addr.getOffset())),
            value=str(val),
            encoding=_classify_string_encoding(dt_name),
            byte_length=int(data.getLength()),
            section_name=str(block.getName()) if block is not None else None,
        )


def _classify_ref_type(ref_type: Any) -> XrefKind:
    if bool(ref_type.isCall()):
        return XrefKind.CALL
    if bool(ref_type.isJump()):
        return XrefKind.JUMP
    if bool(ref_type.isWrite()):
        return XrefKind.DATA_WRITE
    if bool(ref_type.isRead()):
        return XrefKind.DATA_READ
    if bool(ref_type.isData()):
        return XrefKind.DATA_OFFSET
    return XrefKind.OTHER


def iter_xrefs(program: Any) -> Iterator[XrefRow]:
    """Stream RAM-to-RAM cross-references (excluding `FALL_THROUGH`) from `program`."""
    ref_mgr = program.getReferenceManager()
    fm = program.getFunctionManager()
    memory = program.getMemory()
    for src_addr in ref_mgr.getReferenceSourceIterator(memory, True):
        if not bool(src_addr.isMemoryAddress()):
            continue
        containing_fn = fm.getFunctionContaining(src_addr)
        from_fn_addr = (
            Address(int(containing_fn.getEntryPoint().getOffset()))
            if containing_fn is not None
            else None
        )
        from_int = Address(int(src_addr.getOffset()))
        for ref in ref_mgr.getReferencesFrom(src_addr):
            if not bool(ref.isMemoryReference()):
                continue
            ref_type = ref.getReferenceType()
            if bool(ref_type.isFallthrough()):
                continue
            to_addr = ref.getToAddress()
            if to_addr is None or not bool(to_addr.isMemoryAddress()):
                continue
            yield XrefRow(
                from_address=from_int,
                to_address=Address(int(to_addr.getOffset())),
                ref_type=_classify_ref_type(ref_type),
                from_function_address=from_fn_addr,
            )
