"""Offline unit tests for `twdll._ghidra.enrich_passes.dwarf_signatures` (Pass 3)."""

from __future__ import annotations

from typing import Any

import pytest

from fixtures.ghidra_fakes import (
    FakeDataType,
    FakeFunction,
    FakeNamespace,
    FakeProgram,
    FakeStructDataType,
    install_fake_ghidra_classes,
    make_type_row,
)
from twdll._ghidra.enrich_passes import (
    STATIC_NORETURN_NAMES,
    DwarfSignatureInputs,
    pass3_signatures,
)
from twdll.domain import DwarfFunctionRow, DwarfParameterRow


def test_pass3_abi_returns_varnodes_and_atomic_spill(monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_ghidra_classes(monkeypatch)
    g_ns = FakeNamespace("global", None)
    lib_ns = FakeNamespace("libstdc++.so.6", g_ns, is_lib=True)
    std_ns = FakeNamespace("std", lib_ns)
    funcs = (
        FakeFunction(0, "__throw_bad_alloc", std_ns, external=True),
        FakeFunction(0x401000, "__throw_bad_alloc_thunk", g_ns, thunk_target=None),
        FakeFunction(0x402000, "panic", g_ns, noreturn=True, max_addr=0x402010),
        FakeFunction(0x403000, "ret_13B_mixed", g_ns),
        FakeFunction(0x404000, "atomic_spill_fn", g_ns),
    )
    funcs[1].thunk_target = funcs[0]
    prog = FakeProgram(funcs=funcs)
    prog.listing.terminal_addrs.add(0x402010)

    type_rows = {
        1: make_type_row(1, "primitive", "void", byte_size=0),
        2: make_type_row(2, "primitive", "double", byte_size=8, abi_class="sse"),
        3: make_type_row(3, "struct", "Mixed13", byte_size=13, abi_class="sse,int"),
        4: make_type_row(4, "primitive", "int", byte_size=4, abi_class="int"),
    }
    type_map: dict[int, Any] = {
        1: FakeDataType("void", 0),
        2: FakeDataType("double", 8),
        3: FakeDataType("Mixed13", 13),
        4: FakeDataType("int", 4),
    }
    fn_rows = (
        DwarfFunctionRow(
            1,
            1,
            0x403000,
            16,
            None,
            "ret_13B_mixed",
            None,
            3,
            None,
            0,
            False,
            False,
            False,
            False,
            False,
            None,
            None,
        ),
        DwarfFunctionRow(
            2,
            1,
            0x404000,
            16,
            None,
            "atomic_spill_fn",
            None,
            1,
            None,
            0,
            False,
            False,
            False,
            False,
            False,
            None,
            None,
        ),
    )
    param_rows = (
        *(
            DwarfParameterRow(2, i, f"i{i}", 4, False, False, "none", None, None, None)
            for i in range(6)
        ),
        DwarfParameterRow(2, 6, "m13", 3, False, False, "none", None, None, None),
        DwarfParameterRow(2, 7, "d_after", 2, False, False, "none", None, None, None),
    )
    stats = pass3_signatures(
        prog,
        DwarfSignatureInputs(
            type_map=type_map, type_rows=type_rows, functions=fn_rows, parameters=param_rows
        ),
    )
    assert not stats.error_counts, stats.sample_errors
    assert funcs[0].hasNoReturn() is True
    assert funcs[1].hasNoReturn() is True
    assert funcs[2].hasNoReturn() is False

    ret_storage = funcs[3].updates[0][0].storage
    vnodes = ret_storage.args[0]
    assert [(v.addr, v.size) for v in vnodes] == [
        (prog.regs["RAX"].getAddress(), 5),
        (prog.regs["XMM0"].getAddress(), 8),
    ]

    spill_params = funcs[4].updates[0][1]
    assert spill_params[6].storage.args == (8, 13)
    assert spill_params[7].storage.args[0][0].addr == prog.regs["XMM0"].getAddress()
    assert dict(stats.counts)["param_2reg_atomic_spill"] == 1


def test_pass3_adjusting_thunk_and_lua_noreturn(monkeypatch: pytest.MonkeyPatch) -> None:
    for lua_name in ("luaG_runerror", "luaL_error", "luaD_throw", "lua_error"):
        assert lua_name in STATIC_NORETURN_NAMES

    install_fake_ghidra_classes(monkeypatch)
    g_ns = FakeNamespace("global", None)
    thunk_fn = FakeFunction(0x406000, "TWIN::WINDOW::on_mouse_up", g_ns)
    prog = FakeProgram(funcs=(thunk_fn,))
    t_rows = {
        1: make_type_row(1, "class", "TWIN::WINDOW", byte_size=64, abi_class="memory"),
        2: make_type_row(
            2, "pointer", "TWIN::WINDOW *", byte_size=8, target_type_id=1, abi_class="int"
        ),
    }
    t_map: dict[int, Any] = {
        1: FakeStructDataType("TWIN", "WINDOW", 64),
        2: FakeDataType("TWIN::WINDOW *", 8),
    }
    fn_row = DwarfFunctionRow(
        1,
        1,
        0x406000,
        32,
        "_ZThn24_N4TWIN6WINDOW11on_mouse_upEv",
        "subprog::unit1::0x1",
        None,
        None,
        None,
        0,
        False,
        False,
        False,
        True,
        False,
        None,
        None,
    )
    p_row = DwarfParameterRow(1, 0, "this", 2, True, True, "register", 5, "RDI", None)
    stats = pass3_signatures(
        prog,
        DwarfSignatureInputs(
            type_map=t_map, type_rows=t_rows, functions=(fn_row,), parameters=(p_row,)
        ),
    )
    assert not stats.error_counts
    thunk_params = thunk_fn.updates[0][1]
    assert thunk_params[0].dt.name == "void*"


def test_pass3_skip_void_phantom_and_libpng_noreturn(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("png_error", "png_chunk_error"):
        assert name in STATIC_NORETURN_NAMES

    install_fake_ghidra_classes(monkeypatch)
    g_ns = FakeNamespace("global", None)
    adaptive_fn = FakeFunction(0x407000, "std::__stable_partition_adaptive", g_ns)
    prog = FakeProgram(funcs=(adaptive_fn,))
    t_rows = {
        1: make_type_row(1, "primitive", "void", byte_size=0),
        2: make_type_row(2, "class", "AkCtx", byte_size=16, abi_class="memory"),
        3: make_type_row(3, "pointer", "AkCtx *", byte_size=8, target_type_id=2, abi_class="int"),
        4: make_type_row(4, "primitive", "long", byte_size=8, abi_class="int"),
    }
    t_map: dict[int, Any] = {
        1: FakeDataType("void", 0),
        2: FakeStructDataType("global", "AkCtx", 16),
        3: FakeDataType("AkCtx *", 8),
        4: FakeDataType("long", 8),
    }
    fn_row = DwarfFunctionRow(
        20,
        1,
        0x407000,
        64,
        None,
        "std::__stable_partition_adaptive",
        None,
        None,
        None,
        0,
        False,
        False,
        False,
        False,
        False,
        None,
        None,
    )
    fn_params = (
        DwarfParameterRow(20, 0, "__first", 3, False, False, "register", 5, "RDI", None),
        DwarfParameterRow(20, 1, "__last", 3, False, False, "register", 4, "RSI", None),
        DwarfParameterRow(20, 2, None, 1, False, False, "none", None, None, None),
        DwarfParameterRow(20, 3, "__len", 4, False, False, "register", 1, "RDX", None),
        DwarfParameterRow(20, 4, "__buffer", 3, False, False, "register", 2, "RCX", None),
        DwarfParameterRow(20, 5, "__pred", 1, False, False, "none", None, None, None),
        DwarfParameterRow(20, 6, "__buffer_size", 4, False, False, "register", 8, "R8", None),
    )
    stats = pass3_signatures(
        prog,
        DwarfSignatureInputs(
            type_map=t_map, type_rows=t_rows, functions=(fn_row,), parameters=fn_params
        ),
    )
    assert not stats.error_counts
    out_params = adaptive_fn.updates[0][1]
    assert [p.name for p in out_params] == [
        "__first",
        "__last",
        "__len",
        "__buffer",
        "__buffer_size",
    ]
    assert out_params[2].storage.args[0][0].addr == prog.regs["RDX"].getAddress()
    assert out_params[3].storage.args[0][0].addr == prog.regs["RCX"].getAddress()
    assert out_params[4].storage.args[0][0].addr == prog.regs["R8"].getAddress()


def test_pass3_skips_empty_1byte_struct_and_binds_sret_adjusting_thunk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_fake_ghidra_classes(monkeypatch)
    g_ns = FakeNamespace("global", None)
    tag_fn = FakeFunction(0x408000, "algo_with_empty_tag", g_ns)
    sret_thunk_fn = FakeFunction(0x408100, "_ZThn32_NK4UNIT3posEv", g_ns)
    prog = FakeProgram(funcs=(tag_fn, sret_thunk_fn))

    t_rows = {
        1: make_type_row(1, "primitive", "void", byte_size=0),
        2: make_type_row(2, "struct", "EmptyTag", byte_size=1, abi_class="int"),
        3: make_type_row(3, "primitive", "long", byte_size=8, abi_class="int"),
        4: make_type_row(4, "struct", "BigVec", byte_size=24, abi_class="memory"),
        5: make_type_row(5, "pointer", "void *", byte_size=8, target_type_id=1, abi_class="int"),
    }
    t_map: dict[int, Any] = {
        1: FakeDataType("void", 0),
        2: FakeStructDataType("global", "EmptyTag", 1),
        3: FakeDataType("long", 8),
        4: FakeStructDataType("global", "BigVec", 24),
        5: FakeDataType("void*", 8),
    }
    fn_tag_row = DwarfFunctionRow(
        30,
        1,
        0x408000,
        32,
        None,
        "algo_with_empty_tag",
        None,
        None,
        None,
        0,
        False,
        False,
        False,
        False,
        False,
        None,
        None,
    )
    fn_thunk_row = DwarfFunctionRow(
        31,
        1,
        0x408100,
        16,
        "_ZThn32_NK4UNIT3posEv",
        "_ZThn32_NK4UNIT3posEv",
        None,
        4,
        None,
        0,
        False,
        False,
        False,
        True,
        True,
        None,
        None,
    )
    params = (
        DwarfParameterRow(30, 0, "first", 3, False, False, "register", 5, "RDI", None),
        DwarfParameterRow(30, 1, "tag", 2, False, False, "none", None, None, None),
        DwarfParameterRow(30, 2, "second", 3, False, False, "none", None, None, None),
        DwarfParameterRow(31, 0, "this", 5, True, True, "register", 4, "RSI", None),
    )
    stats = pass3_signatures(
        prog,
        DwarfSignatureInputs(
            type_map=t_map,
            type_rows=t_rows,
            functions=(fn_tag_row, fn_thunk_row),
            parameters=params,
            empty_struct_type_ids=frozenset({2}),
        ),
    )
    assert not stats.error_counts

    tag_params = tag_fn.updates[0][1]
    assert [p.name for p in tag_params] == ["first", "second"]
    assert tag_params[0].storage.args[0][0].addr == prog.regs["RDI"].getAddress()
    assert tag_params[1].storage.args[0][0].addr == prog.regs["RSI"].getAddress()

    thunk_ret, thunk_params, _ = sret_thunk_fn.updates[0]
    assert thunk_ret.dt.name == "global/BigVec*"
    assert [p.name for p in thunk_params] == ["__return_storage_ptr__", "this"]
    assert thunk_params[0].storage.args[0].getName() == "RDI"
    assert thunk_params[1].dt.name == "void*"
    assert thunk_params[1].storage.args[0][0].addr == prog.regs["RSI"].getAddress()
