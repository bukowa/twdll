"""Unit tests for `_ghidra.runtime` host RAM, heap, and worker scaling."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from twdll._ghidra.enrich_passes.dwarf_layouts import (
    DwarfLayoutInputs,
    _collect_effective_members,
    _LayoutCtx,
    _populate_vtable_slot_fn,
    _unwrap_global_element,
)
from twdll._ghidra.enrich_passes.dwarf_types import map_primitive
from twdll._ghidra.extract_passes import EXTRACT_PASSES, iter_symbols
from twdll._ghidra.extract_passes import pseudocode as pseudocode_mod
from twdll._ghidra.runtime import (
    MAX_DECOMPILE_WORKERS,
    StatsCollector,
    detect_available_ram_bytes,
    detect_host_ram_bytes,
    is_phantom_param,
    make_category_path,
    recommended_jvm_heap_gb,
    recommended_worker_count,
    split_cpp_namespace,
)
from twdll.domain import (
    Address,
    BinaryName,
    DecompileStatus,
    DwarfFunctionRow,
    DwarfInheritanceRow,
    DwarfMemberRow,
    DwarfParameterRow,
    DwarfPassName,
    DwarfTypeRow,
    DwarfVtableEntryRow,
    HostOS,
    WorkspaceContext,
)

_GIB = 1024 * 1024 * 1024


def test_ram_heap_and_worker_recommendations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(
        "MemTotal:        16777216 kB\n"
        "MemFree:          1048576 kB\n"
        "MemAvailable:     8388608 kB\n"
        "Buffers:           524288 kB\n"
        "Cached:           2097152 kB\n",
        encoding="utf-8",
    )
    assert detect_host_ram_bytes(HostOS.LINUX, meminfo_path=meminfo) == 16 * _GIB
    assert detect_available_ram_bytes(HostOS.LINUX, meminfo_path=meminfo) == 8 * _GIB
    assert detect_available_ram_bytes(HostOS.LINUX, meminfo_path=tmp_path / "missing") is None

    # Fallback when MemAvailable is missing: MemFree + Buffers + Cached
    meminfo_no_avail = tmp_path / "meminfo_no_avail"
    meminfo_no_avail.write_text(
        "MemTotal:        16777216 kB\n"
        "MemFree:          1048576 kB\n"
        "Buffers:           524288 kB\n"
        "Cached:           2097152 kB\n",
        encoding="utf-8",
    )
    expected_fallback_kb = 1048576 + 524288 + 2097152
    assert (
        detect_available_ram_bytes(HostOS.LINUX, meminfo_path=meminfo_no_avail)
        == expected_fallback_kb * 1024
    )

    assert recommended_jvm_heap_gb(None) == 8
    assert recommended_jvm_heap_gb(4 * _GIB) == 4
    assert recommended_jvm_heap_gb(8 * _GIB) == 5
    assert recommended_jvm_heap_gb(16 * _GIB) == 13
    assert recommended_jvm_heap_gb(32 * _GIB) == 16

    # Test JVM heap environment override
    monkeypatch.setenv("TWDLL_JVM_HEAP_GB", "16")
    assert recommended_jvm_heap_gb(8 * _GIB) == 16
    monkeypatch.setenv("TWDLL_JVM_HEAP_GB", "invalid")
    assert recommended_jvm_heap_gb(8 * _GIB) == 5
    monkeypatch.delenv("TWDLL_JVM_HEAP_GB")

    for host_os in (HostOS.LINUX, HostOS.WINDOWS):
        assert recommended_worker_count(host_os, 16, None) == 8
        assert recommended_worker_count(host_os, 16, 4 * _GIB) == 1
        assert recommended_worker_count(host_os, 16, 8 * _GIB) == 6
        assert recommended_worker_count(host_os, 24, 64 * _GIB) == MAX_DECOMPILE_WORKERS
        assert recommended_worker_count(host_os, 8, 64 * _GIB) == 4
        assert recommended_worker_count(host_os, 24, 24 * _GIB) == 8

    # Test decompiler workers environment override
    monkeypatch.setenv("TWDLL_DECOMPILE_WORKERS", "16")
    assert recommended_worker_count(HostOS.LINUX, 8, 8 * _GIB) == 16
    monkeypatch.setenv("TWDLL_DECOMPILE_WORKERS", "invalid")
    assert recommended_worker_count(HostOS.LINUX, 8, 8 * _GIB) == 4
    monkeypatch.delenv("TWDLL_DECOMPILE_WORKERS")


def test_make_category_path_hashes_overlong_segments() -> None:
    prefix = "EVENT_DEFINITION<void (" + "EMPIRECAMPAIGN::CAMPAIGN_LOCALISATION, " * 4
    ns_a, leaf_a = split_cpp_namespace(f"NS::{prefix}unsigned int)>::DATA_LOOKUPS")
    ns_b, leaf_b = split_cpp_namespace(
        f"NS::{prefix}EMPIRECAMPAIGN::POS, unsigned int)>::DATA_LOOKUPS"
    )
    assert leaf_a == leaf_b == "DATA_LOOKUPS"
    assert ns_a[1][:120] == ns_b[1][:120]

    cat_a = make_category_path(str, ns_a)
    cat_b = make_category_path(str, ns_b)
    assert cat_a != cat_b
    for cat in (cat_a, cat_b):
        for seg in cat.split("/"):
            assert len(seg) <= 120
    # Short segments stay verbatim without hash suffix.
    assert make_category_path(str, ("EMPIRE", "SHORT")) == "/dwarf/EMPIRE/SHORT"
    assert make_category_path(str, ()) == "/dwarf"


def test_map_primitive_decltype_nullptr(monkeypatch: pytest.MonkeyPatch) -> None:
    void_sentinel = object()

    class _FakeVoidClass:
        dataType = void_sentinel

    class _FakeDtm:
        def __init__(self) -> None:
            self.calls: list[tuple[object, int]] = []

        def getPointer(self, dt: object, size: int = 8) -> tuple[object, int]:
            self.calls.append((dt, size))
            return (dt, size)

    monkeypatch.setattr("twdll._ghidra.runtime.jclass", lambda _name: _FakeVoidClass)
    dtm = _FakeDtm()
    assert map_primitive("decltype(nullptr)", None, dtm) == (void_sentinel, 8)
    assert map_primitive("nullptr_t", 8, dtm) == (void_sentinel, 8)
    assert dtm.calls == [(void_sentinel, 8), (void_sentinel, 8)]


def test_unwrap_global_element_follows_wrappers_and_stops_at_pointer() -> None:
    def _row(
        tid: int,
        kind: str,
        target: int | None = None,
        *,
        is_decl: bool = False,
    ) -> DwarfTypeRow:
        return DwarfTypeRow(
            type_id=tid,
            kind=kind,
            qualified_name=f"t{tid}",
            byte_size=None if is_decl else 8,
            target_type_id=target,
            array_count=None,
            containing_type_id=None,
            vtable_symbol=None,
            vtable_address=None,
            is_declaration=is_decl,
            is_non_trivial_for_calls=False,
            is_stl_stub=False,
            is_referenced=True,
            abi_class=None,
        )

    rows = {
        1: _row(1, "struct", is_decl=True),
        2: _row(2, "typedef", target=1),
        3: _row(3, "array", target=2),
        4: _row(4, "const", target=3),
        5: _row(5, "pointer", target=1),
    }
    elem = _unwrap_global_element(4, rows)
    assert elem is not None
    assert elem.type_id == 1
    assert elem.is_declaration
    ptr_elem = _unwrap_global_element(5, rows)
    assert ptr_elem is not None
    assert ptr_elem.type_id == 5
    assert not ptr_elem.is_declaration


def test_run_pseudocode_decompiles_every_function(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeBlock:
        def isInitialized(self) -> bool:
            return True

    class _FakeMemory:
        def getBlock(self, _addr: object) -> _FakeBlock:
            return _FakeBlock()

    class _FakeAddrSpace:
        def getAddress(self, val: int) -> int:
            return val

    class _FakeAddrFactory:
        def getDefaultAddressSpace(self) -> _FakeAddrSpace:
            return _FakeAddrSpace()

    class _FakeFnMgr:
        def getFunctionAt(self, addr: int) -> int:
            return addr

    class _FakeProgram:
        def getAddressFactory(self) -> _FakeAddrFactory:
            return _FakeAddrFactory()

        def getMemory(self) -> _FakeMemory:
            return _FakeMemory()

        def getFunctionManager(self) -> _FakeFnMgr:
            return _FakeFnMgr()

    class _FakeDecompFn:
        def getC(self) -> str:
            return "void f(void) {}"

    class _FakeRes:
        def isTimedOut(self) -> bool:
            return False

        def decompileCompleted(self) -> bool:
            return True

        def getDecompiledFunction(self) -> _FakeDecompFn:
            return _FakeDecompFn()

    class _FakeDecompOpts:
        def grabFromProgram(self, _prog: object) -> None:
            return None

        def setMaxPayloadMBytes(self, _mb: int) -> None:
            return None

    class _FakeMonitor:
        def __init__(self, _cancellable: bool) -> None:
            return None

        def cancel(self) -> None:
            return None

    class _FakeDecomp:
        def setOptions(self, _opts: object) -> None:
            return None

        def openProgram(self, _prog: object) -> None:
            return None

        def decompileFunction(self, _fn: object, _timeout: int, _mon: object) -> _FakeRes:
            return _FakeRes()

        def dispose(self) -> None:
            return None

    class _FakeWriter:
        def load_function_addresses(self, *, order_by_size_desc: bool = True) -> list[Address]:
            _ = order_by_size_desc
            return [Address(0x1000), Address(0x1010), Address(0x1020)]

        def insert_pseudocode_batch(self, _batch: object) -> None:
            return None

    def _make_jclass(decomp_cls: type[Any]) -> Any:
        def _jclass(name: str) -> Any:
            if name.endswith("DecompInterface"):
                return decomp_cls
            if name.endswith("TaskMonitorAdapter"):
                return _FakeMonitor
            if name.endswith("DecompileOptions"):
                return _FakeDecompOpts
            raise AssertionError(f"Unexpected jclass: {name}")

        return _jclass

    monkeypatch.setattr(pseudocode_mod.runtime, "jclass", _make_jclass(_FakeDecomp))
    monkeypatch.setattr(pseudocode_mod.runtime, "recommended_worker_count", lambda *_a: 2)
    orig_opts_cls = pseudocode_mod.DecompileOptions

    def _recycle_every_one(**kwargs: Any) -> Any:
        kwargs["recycle_every"] = 1
        return orig_opts_cls(**kwargs)

    monkeypatch.setattr(pseudocode_mod, "DecompileOptions", _recycle_every_one)
    stats = pseudocode_mod.run_pseudocode(
        _FakeProgram(),
        _FakeWriter(),  # type: ignore[arg-type]
        WorkspaceContext.from_root(tmp_path),
    )
    assert dict(stats.counts)["ok"] == 3


def test_worker_decompiles_with_the_call_that_empties_the_native_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    java = MagicMock()
    monkeypatch.setattr(pseudocode_mod.runtime, "jclass", lambda _name: java)
    worker = pseudocode_mod._DecompileWorker(MagicMock())
    function = MagicMock()

    result = worker.decompile_function(function, 30)

    worker.decomp.decompileFunction.assert_called_once_with(function, 30, worker.monitor)
    assert result is worker.decomp.decompileFunction.return_value


@pytest.mark.parametrize("error", [None, "process: timeout"])
def test_worker_that_keeps_the_native_cache_never_calls_what_empties_it(
    monkeypatch: pytest.MonkeyPatch, error: str | None
) -> None:
    java: defaultdict[str, MagicMock] = defaultdict(MagicMock)
    monkeypatch.setattr(
        pseudocode_mod.runtime, "jclass", lambda name: java[name.rpartition(".")[2]]
    )
    private = java["DecompInterface"].class_
    encoding = private.getDeclaredMethod.return_value.invoke.return_value
    process = private.getDeclaredField.return_value.get.return_value
    process.sendCommandTimeout.side_effect = RuntimeError(error) if error else None
    worker = pseudocode_mod._DecompileWorker(
        MagicMock(), cache_keeper=pseudocode_mod._CacheKeepingDecompiler()
    )

    result = worker.decompile_function(MagicMock(), 30)

    process.sendCommandTimeout.assert_called_once_with("decompileAt", 30, encoding)
    worker.decomp.decompileFunction.assert_not_called()
    worker.decomp.flushCache.assert_not_called()
    assert result is java["DecompileResults"].return_value
    message, response, state = java["DecompileResults"].call_args.args[4:]
    assert response is encoding.mainResponse
    assert response.clear.called is (error is not None)
    assert error is None or error in message
    assert state is process.getDisposeState.return_value


def test_a_ghidra_without_the_private_steps_stops_the_extraction_at_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    java = MagicMock()
    java.class_.getDeclaredMethod.side_effect = RuntimeError("NoSuchMethodException")
    monkeypatch.setattr(pseudocode_mod.runtime, "jclass", lambda _name: java)
    options = pseudocode_mod.DecompileOptions(keep_native_cache=True)

    with pytest.raises(RuntimeError, match="NoSuchMethodException"):
        next(pseudocode_mod.iter_pseudocode(MagicMock(), [Address(0x1000)], options))


@pytest.mark.parametrize("binary", BinaryName)
def test_only_linux_keeps_the_native_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, binary: BinaryName
) -> None:
    seen_options: list[pseudocode_mod.DecompileOptions] = []

    def _fake_iter(
        _program: object, _addrs: object, options: pseudocode_mod.DecompileOptions
    ) -> list[object]:
        seen_options.append(options)
        return []

    monkeypatch.setattr(pseudocode_mod, "iter_pseudocode", _fake_iter)
    writer = MagicMock()
    writer.load_function_addresses.return_value = []

    EXTRACT_PASSES[binary][-1](MagicMock(), writer, WorkspaceContext.from_root(tmp_path))

    assert seen_options[0].keep_native_cache is (binary is BinaryName.ATTILA_LINUX_64)


def test_pseudocode_lines_end_the_same_on_every_host() -> None:
    result = MagicMock()
    result.isTimedOut.return_value = False
    result.decompileCompleted.return_value = True
    result.getDecompiledFunction.return_value.getC.return_value = "void f(void)\r\n{\r\n}\r\n"

    row, failed = pseudocode_mod._result_to_row(Address(0x1000), result, 1)

    assert not failed
    assert row.c_code == "void f(void)\n{\n}\n"
    assert row.line_count == 4


def test_run_pe32_metadata_extracts_imports_relocs_and_exits(tmp_path: Path) -> None:
    from twdll._ghidra.extract_passes.pe32_metadata import run_pe32_metadata
    from twdll.domain import (
        ExtractPassName,
        PeFunctionExitRow,
        PeImportRow,
        PeRelocCodePtrRow,
    )

    text_base = 0x10001000
    rdata_base = 0x10002000
    # fn1 @ +0x00: ret 8 (c2 08 00)
    # fn2 @ +0x10: jmp +0x00 (eb ee); int3 (cc) -> tail jump + int3, ret_count=0, callee_pop=None
    text_bytes = bytearray(b"\x90" * 0x30)
    text_bytes[0x00:0x03] = b"\xc2\x08\x00"
    text_bytes[0x10:0x13] = b"\xeb\xee\xcc"

    class _Addr:
        def __init__(self, va: int) -> None:
            self._va = va

        def getOffset(self) -> int:
            return self._va

        def isMemoryAddress(self) -> bool:
            return True

    class _Range:
        def __init__(self, lo: int, hi_incl: int) -> None:
            self._lo = _Addr(lo)
            self._hi = _Addr(hi_incl)

        def getMinAddress(self) -> _Addr:
            return self._lo

        def getMaxAddress(self) -> _Addr:
            return self._hi

    class _Body:
        def __init__(self, ranges: list[tuple[int, int]]) -> None:
            self._ranges = [_Range(lo, hi - 1) for lo, hi in ranges]

        def getAddressRanges(self) -> list[_Range]:
            return self._ranges

    class _Func:
        def __init__(self, va: int, end_excl: int) -> None:
            self._va = va
            self._end = end_excl

        def isExternal(self) -> bool:
            return False

        def getEntryPoint(self) -> _Addr:
            return _Addr(self._va)

        def getBody(self) -> _Body:
            return _Body([(self._va, self._end)])

    class _Block:
        def __init__(self, name: str, start: int, data: bytes, *, is_exec: bool) -> None:
            self._name = name
            self._start = start
            self._data = data
            self._exec = is_exec

        def getName(self) -> str:
            return self._name

        def isLoaded(self) -> bool:
            return True

        def isOverlay(self) -> bool:
            return False

        def isInitialized(self) -> bool:
            return True

        def isExecute(self) -> bool:
            return self._exec

        def getStart(self) -> _Addr:
            return _Addr(self._start)

        def getSize(self) -> int:
            return len(self._data)

        def getBytes(self, _addr: _Addr, buf: bytearray) -> bytes:
            buf[: len(self._data)] = self._data
            return self._data

    class _ExtRef:
        def __init__(self, from_va: int, lib: str, label: str) -> None:
            self._from = _Addr(from_va)
            self._lib = lib
            self._label = label

        def isExternalReference(self) -> bool:
            return True

        def getFromAddress(self) -> _Addr:
            return self._from

        def getLibraryName(self) -> str:
            return self._lib

        def getLabel(self) -> str:
            return self._label

    class _Reloc:
        def __init__(self, slot_va: int, rtype: int = 3) -> None:
            self._slot = _Addr(slot_va)
            self._rtype = rtype

        def getType(self) -> int:
            return self._rtype

        def getAddress(self) -> _Addr:
            return self._slot

    text_blk = _Block(".text", text_base, bytes(text_bytes), is_exec=True)
    rdata_blk = _Block(".rdata", rdata_base, b"\x00" * 0x20, is_exec=False)
    fn1 = _Func(text_base + 0x00, text_base + 0x03)
    fn2 = _Func(text_base + 0x10, text_base + 0x13)
    reloc_map = {
        rdata_base + 0x00: text_base + 0x00,
        rdata_base + 0x04: text_base + 0x20,  # target is itself a reloc slot -> excluded
        text_base + 0x20: rdata_base + 0x10,
    }
    ext_refs = [
        _ExtRef(rdata_base + 0x08, "KERNEL32.DLL", "Sleep"),
        _ExtRef(rdata_base + 0x0C, "LIBEAY32.DLL", "Ordinal_656"),
        _ExtRef(text_base + 0x00, "KERNEL32.DLL", "Sleep"),  # in .text -> excluded from IAT
    ]

    class _Prog:
        def getMemory(self) -> object:
            mem = MagicMock()
            mem.getBlocks.return_value = [text_blk, rdata_blk]
            mem.getBlock.side_effect = lambda a: (
                text_blk
                if text_base <= a.getOffset() < text_base + 0x30
                else rdata_blk
                if rdata_base <= a.getOffset() < rdata_base + 0x20
                else None
            )
            mem.getInt.side_effect = lambda a: reloc_map[a.getOffset()]
            return mem

        def getListing(self) -> object:
            listing = MagicMock()
            listing.getInstructionAt.return_value = None
            return listing

        def getReferenceManager(self) -> object:
            rm = MagicMock()
            rm.getExternalReferences.return_value = ext_refs
            return rm

        def getRelocationTable(self) -> object:
            return MagicMock(getRelocations=MagicMock(return_value=[_Reloc(s) for s in reloc_map]))

        def getAddressFactory(self) -> object:
            space = MagicMock()
            space.getAddress.side_effect = _Addr
            return MagicMock(getDefaultAddressSpace=MagicMock(return_value=space))

        def getFunctionManager(self) -> object:
            fm = MagicMock()
            fm.getFunctions.return_value = [fn1, fn2]
            fm.getFunctionContaining.side_effect = lambda a: (
                fn1
                if text_base <= a.getOffset() < text_base + 0x03
                else fn2
                if text_base + 0x10 <= a.getOffset() < text_base + 0x13
                else None
            )
            return fm

    captured_imports: list[PeImportRow] = []
    captured_relocs: list[PeRelocCodePtrRow] = []
    captured_exits: list[PeFunctionExitRow] = []

    class _Writer:
        def insert_pe_imports_batch(self, rows: list[PeImportRow]) -> None:
            captured_imports.extend(rows)

        def insert_pe_reloc_code_ptrs_batch(self, rows: list[PeRelocCodePtrRow]) -> None:
            captured_relocs.extend(rows)

        def insert_pe_function_exits_batch(self, rows: list[PeFunctionExitRow]) -> None:
            captured_exits.extend(rows)

    stats = run_pe32_metadata(_Prog(), _Writer(), WorkspaceContext.from_root(tmp_path))  # type: ignore[arg-type]
    assert stats.pass_name == ExtractPassName.PE32_METADATA
    assert dict(stats.counts) == {
        "pe_imports": 2,
        "pe_reloc_code_ptrs": 1,
        "pe_function_exits": 2,
    }
    assert captured_imports == [
        PeImportRow(Address(rdata_base + 0x08), "KERNEL32.DLL", "Sleep", None),
        PeImportRow(Address(rdata_base + 0x0C), "LIBEAY32.DLL", None, 656),
    ]
    assert captured_relocs == [
        PeRelocCodePtrRow(
            Address(rdata_base + 0x00),
            Address(text_base + 0x00),
            ".rdata",
            Address(text_base + 0x00),
        )
    ]
    assert captured_exits[0] == PeFunctionExitRow(
        Address(text_base + 0x00), 1, 8, False, True, False, False
    )
    assert captured_exits[1] == PeFunctionExitRow(
        Address(text_base + 0x10), 0, None, False, False, True, True
    )


def test_run_pseudocode_defaults_retry_timeout_to_600s(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_options: list[pseudocode_mod.DecompileOptions] = []

    def _fake_iter(
        _program: object,
        _addrs: object,
        options: pseudocode_mod.DecompileOptions,
        **_kwargs: object,
    ) -> list[object]:
        seen_options.append(options)
        return []

    monkeypatch.setattr(pseudocode_mod, "iter_pseudocode", _fake_iter)
    writer = MagicMock()
    writer.load_function_addresses.return_value = [Address(0x10001000)]

    pseudocode_mod.run_pseudocode(MagicMock(), writer, WorkspaceContext.from_root(tmp_path))

    assert len(seen_options) == 1
    assert seen_options[0].timeout_seconds == 30
    assert seen_options[0].retry_timeout_seconds == 600


def test_is_phantom_param_and_vtable_slot_skips_no_class() -> None:
    def _t(
        tid: int,
        kind: str,
        qname: str,
        *,
        size: int | None = 1,
        target: int | None = None,
        abi: str | None = "int",
        nontriv: bool = False,
    ) -> DwarfTypeRow:
        return DwarfTypeRow(
            type_id=tid,
            kind=kind,
            qualified_name=qname,
            byte_size=size,
            target_type_id=target,
            array_count=None,
            containing_type_id=None,
            vtable_symbol=None,
            vtable_address=None,
            is_declaration=False,
            is_non_trivial_for_calls=nontriv,
            is_stl_stub=False,
            is_referenced=True,
            abi_class=abi,
        )

    type_rows = {
        1: _t(1, "class", "EMPIRESOUND::SOUND_ENGINE", size=8, abi="memory"),
        2: _t(2, "pointer", "EMPIRESOUND::SOUND_ENGINE *", size=8, target=1, abi="int"),
        3: _t(3, "class", "EMPIRESOUND::SOUND_OBJECT_NAME", size=1, abi="no_class"),
        4: _t(4, "const", "const SOUND_OBJECT_NAME", size=None, target=3, abi="no_class"),
        5: _t(5, "primitive", "unsigned int", size=4, abi="int"),
        6: _t(6, "class", "EMPIRESOUND::SOUND_OBJECT_HANDLE", size=8, abi="memory", nontriv=True),
        7: _t(7, "primitive", "void", size=0, abi=None),
    }

    p_this = DwarfParameterRow(10, 0, "this", 2, True, True, "none", None, None, None)
    p_empty = DwarfParameterRow(10, 1, "name", 4, False, False, "none", None, None, None)
    p_flags = DwarfParameterRow(10, 2, "flags", 5, False, False, "none", None, None, None)
    p_in_chrg = DwarfParameterRow(10, 3, "__in_chrg", 5, True, False, "register", 4, "RSI", None)
    p_void = DwarfParameterRow(10, 4, None, 7, False, False, "none", None, None, None)
    p_reg_empty = DwarfParameterRow(10, 5, "x", 3, False, False, "register", 1, "RDX", None)

    assert is_phantom_param(p_this, type_rows) is False
    assert is_phantom_param(p_empty, type_rows) is True
    assert is_phantom_param(p_flags, type_rows) is False
    assert is_phantom_param(p_in_chrg, type_rows) is True
    assert is_phantom_param(p_void, type_rows) is True
    assert is_phantom_param(p_reg_empty, type_rows) is False

    # Pass 2 `_populate_vtable_slot_fn` must drop `no_class` params just like Pass 3.
    void_dt = object()
    dtm = MagicMock()
    dtm.getPointer.side_effect = lambda dt, sz=8: ("ptr", dt, sz)
    fn_row = DwarfFunctionRow(
        function_id=10,
        unit_id=1,
        address=None,
        byte_size=None,
        linkage_name="_ZN11EMPIRESOUND12SOUND_ENGINE13create_objectENS_17SOUND_OBJECT_NAMEEj",
        qualified_name="EMPIRESOUND::SOUND_ENGINE::create_object",
        containing_type_id=1,
        return_type_id=6,
        vtable_slot_index=12,
        virtuality=2,
        is_inline=False,
        is_declaration=True,
        is_variadic=False,
        has_object_pointer=True,
        is_sret=True,
        decl_file=None,
        decl_line=None,
    )
    inputs = DwarfLayoutInputs(
        type_map={1: "ENGINE", 2: "ENGINE*", 3: "NAME", 4: "CONST_NAME", 5: "u32", 6: "HANDLE"},
        type_rows=type_rows,
        members=(),
        inheritances=(),
        vtables=(),
        secondary_vtables=(),
        vtable_funcs={10: fn_row},
        vtable_params={10: (p_this, p_empty, p_flags)},
        globals_=(),
    )
    lctx = _LayoutCtx(
        program=MagicMock(),
        dtm=dtm,
        listing=MagicMock(),
        addr_space=MagicMock(),
        mem=MagicMock(),
        inputs=inputs,
        vt_by_class={},
        direct_members={},
        direct_inhs={},
        stats=StatsCollector(DwarfPassName.PASS2_LAYOUTS),
        void_dt=void_dt,
        default_ptr_dt="void*",
        category_path_cls=MagicMock(),
        struct_cls=MagicMock(),
        func_def_cls=MagicMock(),
        param_def_cls=lambda name, dt, _comment: (name, dt),
        bitfield_cls=MagicMock(),
        conflict_replace=MagicMock(),
        undef1_dt=MagicMock(),
        array_cls=MagicMock(),
        vtbl_ptr_map={},
    )
    fdef = MagicMock()
    entry = DwarfVtableEntryRow(1, 12, "create_object", fn_row.linkage_name, 10, None, True)
    _populate_vtable_slot_fn(lctx, fdef, 1, entry)
    fdef.setArguments.assert_called_once_with(
        [
            ("__return_storage_ptr__", ("ptr", "HANDLE", 8)),
            ("this", "ENGINE*"),
            ("flags", "u32"),
        ]
    )


def test_collect_effective_members_resolves_tail_padding_secondary_vptr_without_duplicating() -> (
    None
):
    void_dt = object()
    raw_vptr_dt = "raw_int_fn_ptr_ptr"
    toggle_vtbl_ptr = "TOGGLE_OBJECT_vtbl*"
    ship_vtbl_ptr = "SHIP_vtbl*"

    # SHIP (1) inherits TOGGLE_OBJECT (2) at offset 584 with has_tail_padding_overlap=True.
    # twdll-dwarf already flattened _vptr$TOGGLE_OBJECT and m_enabled into SHIP's direct_members.
    m_flat_vptr = DwarfMemberRow(
        1, 1, 0, "_vptr$TOGGLE_OBJECT", 99, 584, 8, None, None, True, True, False
    )
    m_flat_en = DwarfMemberRow(2, 1, 1, "m_enabled", 98, 592, 1, None, None, False, True, False)
    m_base_en = DwarfMemberRow(3, 2, 0, "m_enabled", 98, 8, 1, None, None, False, False, False)
    inh_tp = DwarfInheritanceRow(10, 1, 2, 584, None, False, False, True)

    inputs = DwarfLayoutInputs(
        type_map={99: raw_vptr_dt, 98: "bool"},
        type_rows={},
        members=(m_flat_vptr, m_flat_en, m_base_en),
        inheritances=(inh_tp,),
        vtables=(),
        secondary_vtables=(),
        vtable_funcs={},
        vtable_params={},
        globals_=(),
    )
    lctx = _LayoutCtx(
        program=MagicMock(),
        dtm=MagicMock(),
        listing=MagicMock(),
        addr_space=MagicMock(),
        mem=MagicMock(),
        inputs=inputs,
        vt_by_class={},
        direct_members={1: [m_flat_vptr, m_flat_en], 2: [m_base_en]},
        direct_inhs={1: [inh_tp]},
        stats=StatsCollector(DwarfPassName.PASS2_LAYOUTS),
        void_dt=void_dt,
        default_ptr_dt="void*",
        category_path_cls=MagicMock(),
        struct_cls=MagicMock(),
        func_def_cls=MagicMock(),
        param_def_cls=MagicMock(),
        bitfield_cls=MagicMock(),
        conflict_replace=MagicMock(),
        undef1_dt=MagicMock(),
        array_cls=MagicMock(),
        vtbl_ptr_map={1: ship_vtbl_ptr, 2: toggle_vtbl_ptr},
    )

    cands = _collect_effective_members(lctx, 1, lctx.vtbl_ptr_map)
    by_off = {c.off: (c.name, c.mdt) for c in cands}
    assert by_off[0] == ("_vptr", ship_vtbl_ptr)
    assert by_off[584] == ("_vptr_TOGGLE_OBJECT", toggle_vtbl_ptr)
    assert by_off[592] == ("m_enabled", "bool")
    # Tail-padding base must not be walked again (would duplicate m_enabled at 592).
    assert sum(1 for c in cands if c.off == 592) == 1


@pytest.mark.parametrize(
    ("error", "fails_again", "expected_status"),
    [
        ("java.io.IOException: Decompiler process died", False, DecompileStatus.OK),
        (
            "Exception while decompiling 101af790: java.lang.IllegalArgumentException: "
            "Start address must be less than or equal to end address",
            False,
            DecompileStatus.OK,
        ),
        ("Low-level Error: Overlapping input varnodes", True, DecompileStatus.ERROR),
    ],
)
def test_decompile_one_tries_a_failed_function_once_more(
    monkeypatch: pytest.MonkeyPatch,
    error: str,
    fails_again: bool,
    expected_status: DecompileStatus,
) -> None:
    failed = MagicMock()
    failed.isTimedOut.return_value = False
    failed.decompileCompleted.return_value = False
    failed.getErrorMessage.return_value = error
    completed = MagicMock()
    completed.isTimedOut.return_value = False
    completed.decompileCompleted.return_value = True
    completed.getDecompiledFunction.return_value.getC.return_value = "goto override_prt_10a0_2cef;"
    results = [failed, failed if fails_again else completed]
    calls: list[int] = []

    def _decompile(_self: object, _func: object, timeout_seconds: int) -> object:
        calls.append(timeout_seconds)
        return results[len(calls) - 1]

    monkeypatch.setattr(pseudocode_mod.runtime, "jclass", lambda _name: MagicMock())
    monkeypatch.setattr(pseudocode_mod._DecompileWorker, "decompile_function", _decompile)
    state = pseudocode_mod._WorkerPoolState(MagicMock(), pseudocode_mod.DecompileOptions())

    row = state.decompile_one(Address(0x10001000))

    assert row.status is expected_status
    assert row.c_code == ("goto LAB_10a0;" if expected_status is DecompileStatus.OK else None)
    assert len(calls) == 2


def test_iter_symbols_shows_default_labels_instead_of_call_overrides() -> None:
    def label(name: str, namespace: str, *, has_references: bool = False) -> MagicMock:
        symbol = MagicMock()
        symbol.isExternal.return_value = False
        symbol.getName.return_value = name
        symbol.getSymbolType.return_value = "Label"
        symbol.getAddress.return_value.getOffset.return_value = 0x1000
        symbol.getAddress.return_value.__str__.return_value = "00001000"
        symbol.hasReferences.return_value = has_references
        symbol.getParentNamespace.return_value.getName.return_value = namespace
        symbol.getParentNamespace.return_value.isGlobal.return_value = False
        return symbol

    program = MagicMock()
    program.getSymbolTable.return_value.getAllSymbols.return_value = [
        label("prt_1000_1a2b3c", "override"),
        label("prt_1000_4d5e6f", "override", has_references=True),
        label("prt_table", "Printer"),
    ]
    rows = [(row.name, row.namespace) for row in iter_symbols(program)]
    assert rows[0] == ("LAB_00001000", "")
    assert [name for name, _ in rows[1:]] == ["prt_table"]
