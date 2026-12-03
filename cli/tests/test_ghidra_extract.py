"""Offline unit tests for `_ghidra.runtime` and `_ghidra.extract_passes`."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

import pytest

from twdll._ghidra import runtime
from twdll._ghidra.extract_passes import (
    DecompileOptions,
    iter_functions,
    iter_pseudocode,
    iter_sections,
    iter_strings,
    iter_symbols,
    iter_xrefs,
)
from twdll._ghidra.runtime import (
    MAX_DECOMPILE_WORKERS,
    detect_available_ram_bytes,
    detect_host_ram_bytes,
    recommended_jvm_heap_gb,
    recommended_worker_count,
)
from twdll.domain import (
    Address,
    DecompileStatus,
    HostOS,
    StringEncoding,
    SymbolKind,
    XrefKind,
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


@dataclass
class _FakeAddr:
    offset: int
    memory: bool = True

    def getOffset(self) -> int:
        return self.offset

    def isMemoryAddress(self) -> bool:
        return self.memory


class _FakeNamespace:
    def __init__(self, name: str, parent: _FakeNamespace | None = None) -> None:
        self._name = name
        self._parent = parent

    def isGlobal(self) -> bool:
        return self._parent is None

    def getName(self, include_ns: bool = False) -> str:
        if not include_ns or self._parent is None or self._parent.isGlobal():
            return self._name
        return f"{self._parent.getName(True)}::{self._name}"

    def getParentNamespace(self) -> _FakeNamespace | None:
        return self._parent


@dataclass
class _FakeBlock:
    name: str
    start_off: int
    size: int
    loaded: bool = True
    overlay: bool = False
    memory: bool = True
    exec_: bool = False
    initialized: bool = True

    def getName(self) -> str:
        return self.name

    def getStart(self) -> _FakeAddr:
        return _FakeAddr(self.start_off, memory=self.memory)

    def getEnd(self) -> _FakeAddr:
        return _FakeAddr(self.start_off + self.size - 1, memory=self.memory)

    def getSize(self) -> int:
        return self.size

    def isLoaded(self) -> bool:
        return self.loaded

    def isOverlay(self) -> bool:
        return self.overlay

    def isRead(self) -> bool:
        return True

    def isWrite(self) -> bool:
        return not self.exec_

    def isExecute(self) -> bool:
        return self.exec_

    def isInitialized(self) -> bool:
        return self.initialized


class _FakeBody:
    def __init__(self, max_addr: int, size: int) -> None:
        self._max = _FakeAddr(max_addr)
        self._size = size

    def getMaxAddress(self) -> _FakeAddr:
        return self._max

    def getNumAddresses(self) -> int:
        return self._size


@dataclass
class _FakeSymbol:
    name: str
    addr: _FakeAddr | None
    ns: _FakeNamespace
    sym_type: str = "LABEL"
    source: str = "USER_DEFINED"
    primary: bool = True
    external: bool = False

    def getName(self) -> str:
        return self.name

    def getAddress(self) -> _FakeAddr | None:
        return self.addr

    def getParentNamespace(self) -> _FakeNamespace:
        return self.ns

    def getSymbolType(self) -> str:
        return self.sym_type

    def getSource(self) -> str:
        return self.source

    def isPrimary(self) -> bool:
        return self.primary

    def isExternal(self) -> bool:
        return self.external


@dataclass
class _FakeFunction:
    entry: _FakeAddr
    name: str
    ns: _FakeNamespace
    size: int = 16
    thunk_target: _FakeFunction | None = None
    external: bool = False
    source: str = "IMPORTED"

    def getEntryPoint(self) -> _FakeAddr:
        return self.entry

    def getBody(self) -> _FakeBody:
        return _FakeBody(self.entry.offset + max(self.size - 1, 0), self.size)

    def getName(self) -> str:
        return self.name

    def getParentNamespace(self) -> _FakeNamespace:
        return self.ns

    def getPrototypeString(self, _formal: bool, _include_cc: bool) -> str:
        return f"void {self.name}(void)"

    def getCallingConventionName(self) -> str:
        return "default"

    def isThunk(self) -> bool:
        return self.thunk_target is not None

    def getThunkedFunction(self, _resolve: bool) -> _FakeFunction | None:
        return self.thunk_target

    def isExternal(self) -> bool:
        return self.external

    def hasNoReturn(self) -> bool:
        return False

    def hasVarArgs(self) -> bool:
        return False

    def getSymbol(self) -> _FakeSymbol:
        return _FakeSymbol(self.name, self.entry, self.ns, sym_type="FUNCTION", source=self.source)


class _FakeDataType:
    def __init__(self, name: str) -> None:
        self._name = name

    def getName(self) -> str:
        return self._name


class _FakeData:
    def __init__(
        self,
        addr: _FakeAddr,
        value: str | None,
        dt_name: str,
        length: int,
        *,
        is_str: bool = True,
    ) -> None:
        self._addr = addr
        self._value = value
        self._dt = _FakeDataType(dt_name)
        self._len = length
        self._is_str = is_str

    def getAddress(self) -> _FakeAddr:
        return self._addr

    def hasStringValue(self) -> bool:
        return self._is_str

    def getValue(self) -> str | None:
        return self._value

    def getDataType(self) -> _FakeDataType:
        return self._dt

    def getLength(self) -> int:
        return self._len


class _FakeRefType:
    def __init__(self, kind: str) -> None:
        self._kind = kind

    def isFallthrough(self) -> bool:
        return self._kind == "fallthrough"

    def isCall(self) -> bool:
        return self._kind == "call"

    def isJump(self) -> bool:
        return self._kind == "jump"

    def isWrite(self) -> bool:
        return self._kind == "write"

    def isRead(self) -> bool:
        return self._kind == "read"

    def isData(self) -> bool:
        return self._kind == "data"


class _FakeRef:
    def __init__(
        self,
        to_addr: _FakeAddr,
        kind: str,
        *,
        mem_ref: bool = True,
    ) -> None:
        self._to = to_addr
        self._rt = _FakeRefType(kind)
        self._mem_ref = mem_ref

    def isMemoryReference(self) -> bool:
        return self._mem_ref

    def getReferenceType(self) -> _FakeRefType:
        return self._rt

    def getToAddress(self) -> _FakeAddr:
        return self._to


class _FakeProgram:
    def __init__(self) -> None:
        g_ns = _FakeNamespace("global", None)
        unit_ns = _FakeNamespace("UNIT", g_ns)
        lib_ns = _FakeNamespace("KERNEL32.DLL", g_ns)

        self._blocks = [
            _FakeBlock(".text", 0x401000, 0x1000, exec_=True),
            _FakeBlock(".rodata", 0x405000, 0x1000, exec_=False),
            _FakeBlock("EXTERNAL", 0x800000, 0x100, exec_=True, initialized=False),
            _FakeBlock(".debug_info", 0x900000, 0x100, loaded=False),
            _FakeBlock("overlay", 0x910000, 0x100, overlay=True),
        ]
        ext_target = _FakeFunction(_FakeAddr(0x1, memory=False), "abort", lib_ns, external=True)
        real_fn = _FakeFunction(_FakeAddr(0x401000), "update", unit_ns, size=32)
        plt_thunk = _FakeFunction(
            _FakeAddr(0x401040), "abort_plt", g_ns, size=8, thunk_target=ext_target
        )
        ram_thunk = _FakeFunction(
            _FakeAddr(0x401050), "update_thunk", g_ns, size=8, thunk_target=real_fn
        )
        ext_block_fn = _FakeFunction(_FakeAddr(0x800010), "malloc", g_ns, size=1)
        self._funcs = [real_fn, plt_thunk, ram_thunk, ext_block_fn, ext_target]
        self._funcs_by_addr = {
            f.getEntryPoint().offset: f for f in self._funcs if f.getEntryPoint().memory
        }
        self._symbols = [
            _FakeSymbol("update", _FakeAddr(0x401000), unit_ns, sym_type="FUNCTION"),
            _FakeSymbol("s_str", _FakeAddr(0x405000), g_ns, sym_type="LABEL"),
            _FakeSymbol("CreateFileW", None, lib_ns, sym_type="FUNCTION", external=True),
            _FakeSymbol("UNIT", _FakeAddr(0x401000), g_ns, sym_type="CLASS"),
        ]
        self._defined_data = {
            0x405000: _FakeData(_FakeAddr(0x405000), "hello", "TerminatedCString", 6),
            0x405020: _FakeData(_FakeAddr(0x405020), "wide", "TerminatedUnicode", 10),
        }
        self._refs: dict[int, list[_FakeRef]] = {
            0x401004: [
                _FakeRef(_FakeAddr(0x401040), "call"),
                _FakeRef(_FakeAddr(0x405000), "data"),
                _FakeRef(_FakeAddr(0x401008), "fallthrough"),
                _FakeRef(_FakeAddr(0x1, memory=False), "call"),
                _FakeRef(_FakeAddr(0x401050), "call", mem_ref=False),
            ]
        }

    def getMemory(self) -> Any:
        prog = self

        class _Mem:
            def getBlocks(self) -> list[_FakeBlock]:
                return prog._blocks

            def getBlock(self, addr: _FakeAddr) -> _FakeBlock | None:
                for b in prog._blocks:
                    if b.getStart().offset <= addr.offset <= b.getEnd().offset:
                        return b
                return None

        return _Mem()

    def getFunctionManager(self) -> Any:
        prog = self

        class _FM:
            def getFunctions(self, _forward: bool) -> list[_FakeFunction]:
                return prog._funcs

            def getFunctionAt(self, addr: _FakeAddr) -> _FakeFunction | None:
                return prog._funcs_by_addr.get(addr.offset)

            def getFunctionContaining(self, addr: _FakeAddr) -> _FakeFunction | None:
                for fn in prog._funcs_by_addr.values():
                    if (
                        fn.getEntryPoint().offset
                        <= addr.offset
                        <= fn.getBody().getMaxAddress().offset
                    ):
                        return fn
                return None

        return _FM()

    def getSymbolTable(self) -> Any:
        prog = self

        class _SymTab:
            def getAllSymbols(self, _include_dynamic: bool) -> list[_FakeSymbol]:
                return prog._symbols

        return _SymTab()

    def getListing(self) -> Any:
        prog = self

        class _Listing:
            def getDefinedDataAt(self, addr: _FakeAddr) -> _FakeData | None:
                return prog._defined_data.get(addr.offset)

            def getDefinedData(self, _forward: bool) -> list[_FakeData]:
                return list(prog._defined_data.values())

        return _Listing()

    def getReferenceManager(self) -> Any:
        prog = self

        class _RefMgr:
            def getReferenceSourceIterator(self, _mem: Any, _forward: bool) -> list[_FakeAddr]:
                return [_FakeAddr(a) for a in prog._refs]

            def getReferencesFrom(self, addr: _FakeAddr) -> list[_FakeRef]:
                return prog._refs.get(addr.offset, [])

        return _RefMgr()

    def getAddressFactory(self) -> Any:
        class _Space:
            def getAddress(self, offset: int) -> _FakeAddr:
                return _FakeAddr(offset)

        class _Factory:
            def getDefaultAddressSpace(self) -> _Space:
                return _Space()

        return _Factory()


def test_streaming_structural_fact_extractors() -> None:
    prog = _FakeProgram()

    sections = list(iter_sections(prog))
    assert [s.name for s in sections] == [".text", ".rodata", "EXTERNAL"]
    assert sections[0].is_exec is True
    assert sections[2].is_initialized is False

    funcs = list(iter_functions(prog))
    assert [f.name for f in funcs] == ["update", "abort_plt", "update_thunk", "malloc"]
    assert funcs[0].namespace == "UNIT"
    assert funcs[1].is_thunk is True
    assert funcs[1].thunk_target_address is None
    assert funcs[2].thunk_target_address == Address(0x401000)

    syms = list(iter_symbols(prog))
    assert [(s.name, s.kind, s.address, s.external_library) for s in syms] == [
        ("update", SymbolKind.FUNCTION, Address(0x401000), None),
        ("s_str", SymbolKind.DATA, Address(0x405000), None),
        ("CreateFileW", SymbolKind.EXTERNAL, None, "KERNEL32.DLL"),
    ]

    strings = list(iter_strings(prog))
    assert [(s.value, s.encoding, s.section_name) for s in strings] == [
        ("hello", StringEncoding.ASCII, ".rodata"),
        ("wide", StringEncoding.UTF16LE, ".rodata"),
    ]

    xrefs = list(iter_xrefs(prog))
    assert [(x.from_address, x.to_address, x.ref_type, x.from_function_address) for x in xrefs] == [
        (Address(0x401004), Address(0x401040), XrefKind.CALL, Address(0x401000)),
        (Address(0x401004), Address(0x405000), XrefKind.DATA_OFFSET, Address(0x401000)),
    ]


class _FakeDecompFn:
    def __init__(self, code: str) -> None:
        self._code = code

    def getC(self) -> str:
        return self._code


@dataclass
class _FakeDecompRes:
    ok: bool = True
    timed_out: bool = False
    code: str = ""

    def isTimedOut(self) -> bool:
        return self.timed_out

    def decompileCompleted(self) -> bool:
        return self.ok

    def getErrorMessage(self) -> str:
        return "bad pcode"

    def getDecompiledFunction(self) -> _FakeDecompFn:
        return _FakeDecompFn(self.code)


class _FakeTaskMonitorAdapter:
    def __init__(self, _cancelable: bool) -> None:
        self.cancelled = False

    def cancel(self) -> None:
        self.cancelled = True


class _FakeGhidraDecompileOptions:
    def __init__(self) -> None:
        self.grabbed_program: Any = None
        self.max_payload_mb: int = 50

    def grabFromProgram(self, program: Any) -> None:
        self.grabbed_program = program

    def getMaxPayloadMBytes(self) -> int:
        return self.max_payload_mb

    def setMaxPayloadMBytes(self, val: int) -> None:
        self.max_payload_mb = val


class _FakeDecompInterface:
    disposed: ClassVar[list[int]] = []
    payload_mbs: ClassVar[list[int]] = []
    next_id: ClassVar[int] = 0

    def __init__(self) -> None:
        _FakeDecompInterface.next_id += 1
        self.id = _FakeDecompInterface.next_id

    def setOptions(self, opts: _FakeGhidraDecompileOptions) -> bool:
        _FakeDecompInterface.payload_mbs.append(opts.max_payload_mb)
        return True

    def openProgram(self, _program: Any) -> bool:
        return True

    def decompileFunction(self, fn: _FakeFunction, _timeout: int, _mon: Any) -> _FakeDecompRes:
        off = fn.getEntryPoint().offset
        if off == 0x401000:
            return _FakeDecompRes(ok=True, code="void update(void) {\n  return;\n}")
        if off == 0x401040:
            return _FakeDecompRes(ok=False, timed_out=True)
        return _FakeDecompRes(ok=False, timed_out=False)

    def dispose(self) -> None:
        _FakeDecompInterface.disposed.append(self.id)


def test_iter_pseudocode_handles_ok_timeout_error_skipped_and_recycle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prog = _FakeProgram()
    _FakeDecompInterface.disposed = []
    _FakeDecompInterface.payload_mbs = []
    _FakeDecompInterface.next_id = 0

    def _fake_jclass(name: str) -> Any:
        if name == "ghidra.app.decompiler.DecompInterface":
            return _FakeDecompInterface
        if name == "ghidra.app.decompiler.DecompileOptions":
            return _FakeGhidraDecompileOptions
        if name == "ghidra.util.task.TaskMonitorAdapter":
            return _FakeTaskMonitorAdapter
        raise AssertionError(f"Unexpected jclass: {name}")

    monkeypatch.setattr(runtime, "jclass", _fake_jclass)

    rows = {
        r.function_address: r
        for r in iter_pseudocode(
            prog,
            [
                Address(0x401000),
                Address(0x401040),
                Address(0x401050),
                Address(0x800010),
                Address(0x999999),
            ],
            DecompileOptions(timeout_seconds=30, recycle_every=2, max_workers=1),
        )
    }
    assert rows[Address(0x401000)].status == DecompileStatus.OK
    assert rows[Address(0x401000)].line_count == 3
    assert rows[Address(0x401040)].status == DecompileStatus.TIMEOUT
    assert rows[Address(0x401040)].c_code is None
    assert rows[Address(0x401050)].status == DecompileStatus.ERROR
    assert rows[Address(0x401050)].error_message == "bad pcode"
    assert rows[Address(0x800010)].status == DecompileStatus.SKIPPED
    assert rows[Address(0x999999)].status == DecompileStatus.SKIPPED
    assert _FakeDecompInterface.payload_mbs
    assert all(mb == 512 for mb in _FakeDecompInterface.payload_mbs)
    assert len(_FakeDecompInterface.disposed) >= 2


class _FakeRetryDecompInterface:
    calls: ClassVar[list[tuple[int, int]]] = []
    disposed: ClassVar[list[int]] = []
    next_id: ClassVar[int] = 0

    def __init__(self) -> None:
        _FakeRetryDecompInterface.next_id += 1
        self.id = _FakeRetryDecompInterface.next_id

    def setOptions(self, _opts: _FakeGhidraDecompileOptions) -> bool:
        return True

    def openProgram(self, _program: Any) -> bool:
        return True

    def decompileFunction(self, fn: _FakeFunction, timeout: int, _mon: Any) -> _FakeDecompRes:
        off = fn.getEntryPoint().offset
        _FakeRetryDecompInterface.calls.append((off, timeout))
        if off == 0x401040:
            if timeout <= 30:
                return _FakeDecompRes(ok=False, timed_out=True)
            return _FakeDecompRes(ok=True, code="void retried_ok(void) {\n  return;\n}")
        if off == 0x401050:
            if timeout <= 30:
                raise RuntimeError("decompiler timeout exceeded")
            return _FakeDecompRes(ok=True, code="void retried_exc(void) {\n  return;\n}")
        return _FakeDecompRes(ok=True, code="void fast(void) {}")

    def dispose(self) -> None:
        _FakeRetryDecompInterface.disposed.append(self.id)


def test_iter_pseudocode_retry_paths_and_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    prog = _FakeProgram()
    _FakeRetryDecompInterface.calls = []
    _FakeRetryDecompInterface.disposed = []
    _FakeRetryDecompInterface.next_id = 0

    def _fake_jclass(name: str) -> Any:
        if name == "ghidra.app.decompiler.DecompInterface":
            return _FakeRetryDecompInterface
        if name == "ghidra.app.decompiler.DecompileOptions":
            return _FakeGhidraDecompileOptions
        if name == "ghidra.util.task.TaskMonitorAdapter":
            return _FakeTaskMonitorAdapter
        raise AssertionError(f"Unexpected jclass: {name}")

    monkeypatch.setattr(runtime, "jclass", _fake_jclass)

    # 1. Retry enabled (90s > 30s): both TIMEOUT result and timeout exception succeed on 2nd try
    rows = {
        r.function_address: r
        for r in iter_pseudocode(
            prog,
            [Address(0x401040), Address(0x401050)],
            DecompileOptions(timeout_seconds=30, retry_timeout_seconds=90, max_workers=1),
        )
    }
    assert rows[Address(0x401040)].status == DecompileStatus.OK
    assert rows[Address(0x401050)].status == DecompileStatus.OK
    assert _FakeRetryDecompInterface.calls == [
        (0x401040, 30),
        (0x401040, 90),
        (0x401050, 30),
        (0x401050, 90),
    ]

    # 2. Retry disabled (retry_timeout_seconds <= timeout_seconds): no second attempt
    _FakeRetryDecompInterface.calls = []
    rows_no_retry = {
        r.function_address: r
        for r in iter_pseudocode(
            prog,
            [Address(0x401040)],
            DecompileOptions(timeout_seconds=30, retry_timeout_seconds=30, max_workers=1),
        )
    }
    assert rows_no_retry[Address(0x401040)].status == DecompileStatus.TIMEOUT
    assert _FakeRetryDecompInterface.calls == [(0x401040, 30)]


def test_configure_decompiler_payload_respects_low_value(monkeypatch: pytest.MonkeyPatch) -> None:
    from twdll._ghidra.extract_passes.pseudocode import _configure_decompiler_payload

    def _fake_jclass(name: str) -> Any:
        if name == "ghidra.app.decompiler.DecompileOptions":
            return _FakeGhidraDecompileOptions
        raise AssertionError(f"Unexpected jclass: {name}")

    monkeypatch.setattr(runtime, "jclass", _fake_jclass)

    class _CaptureDecomp:
        def __init__(self) -> None:
            self.configured_payload: int | None = None

        def setOptions(self, opts: _FakeGhidraDecompileOptions) -> None:
            self.configured_payload = opts.max_payload_mb

    decomp = _CaptureDecomp()
    _configure_decompiler_payload(decomp, _FakeProgram(), max_payload_mb=1)
    assert decomp.configured_payload == 1


def test_run_pseudocode_wires_timeout_and_payload(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from twdll._ghidra.extract_passes import pseudocode
    from twdll.database import ExtractStagingWriter, init_extract_staging_db
    from twdll.domain import WorkspaceContext

    captured_options: list[pseudocode.DecompileOptions] = []

    def _spy_iter(program: Any, addresses: Any, options: pseudocode.DecompileOptions) -> Any:
        _ = (program, addresses)
        captured_options.append(options)
        return iter(())

    monkeypatch.setattr(pseudocode, "iter_pseudocode", _spy_iter)

    db_path = tmp_path / "staging.sqlite"
    init_extract_staging_db(db_path, include_dwarf=False)
    ctx = WorkspaceContext.from_root(tmp_path)
    with ExtractStagingWriter(db_path) as writer:
        pseudocode.run_pseudocode(
            _FakeProgram(),
            writer,
            ctx,
            max_payload_mb=1,
            decompile_timeout=1,
        )

    assert len(captured_options) == 1
    assert captured_options[0].max_payload_mb == 1
    assert captured_options[0].timeout_seconds == 1
    assert captured_options[0].retry_timeout_seconds == 3
