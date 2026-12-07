"""Unit tests for `_ghidra.runtime` host RAM, heap, and worker scaling."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from twdll._ghidra.enrich_passes.dwarf_layouts import _unwrap_global_element
from twdll._ghidra.enrich_passes.dwarf_types import map_primitive
from twdll._ghidra.extract_passes import pseudocode as pseudocode_mod
from twdll._ghidra.runtime import (
    MAX_DECOMPILE_WORKERS,
    detect_available_ram_bytes,
    detect_host_ram_bytes,
    make_category_path,
    recommended_jvm_heap_gb,
    recommended_worker_count,
    split_cpp_namespace,
)
from twdll.domain import Address, DwarfTypeRow, HostOS, ProgressEvent, WorkspaceContext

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


def test_pseudocode_cached_bridge_fallback_warns_once(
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

    class _FakeDecompWithBrokenBridge:
        def setOptions(self, _opts: object) -> None:
            return None

        def openProgram(self, _prog: object) -> None:
            return None

        def getClass(self) -> object:
            raise RuntimeError("reflection blocked")

        def decompileFunction(self, _fn: object, _timeout: int, _mon: object) -> _FakeRes:
            return _FakeRes()

        def dispose(self) -> None:
            return None

    class _FakeDecompNoGetClass:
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

    # Non-Java fake lacking getClass does not trigger fallback callback.
    no_class_calls: list[Exception] = []
    assert (
        pseudocode_mod._try_build_cached_bridge(_FakeDecompNoGetClass(), no_class_calls.append)
        is None
    )
    assert no_class_calls == []

    # Real reflection exception across multiple worker creations emits exactly one progress warning.
    monkeypatch.setattr(pseudocode_mod.runtime, "jclass", _make_jclass(_FakeDecompWithBrokenBridge))
    monkeypatch.setattr(pseudocode_mod.runtime, "recommended_worker_count", lambda *_a: 2)
    orig_opts_cls = pseudocode_mod.DecompileOptions

    def _recycle_every_one(**kwargs: Any) -> Any:
        kwargs["recycle_every"] = 1
        return orig_opts_cls(**kwargs)

    monkeypatch.setattr(pseudocode_mod, "DecompileOptions", _recycle_every_one)
    events: list[ProgressEvent] = []
    ctx = WorkspaceContext.from_root(tmp_path)
    stats = pseudocode_mod.run_pseudocode(
        _FakeProgram(),
        _FakeWriter(),  # type: ignore[arg-type]
        ctx,
        prefix="[1/1] attila_windows_32",
        on_progress=events.append,
    )
    assert dict(stats.counts)["ok"] == 3
    fallback_msgs = [e.label for e in events if "cached decompiler bridge unavailable" in e.label]
    assert len(fallback_msgs) == 1
    assert "reflection blocked" in fallback_msgs[0]
