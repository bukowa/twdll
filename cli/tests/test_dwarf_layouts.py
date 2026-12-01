"""Offline unit tests for `twdll._ghidra.enrich_passes.dwarf_layouts` (Pass 2)."""

from __future__ import annotations

from typing import Any

import pytest

from fixtures.ghidra_fakes import (
    FakeDataType,
    FakeMemoryBlock,
    FakePrimarySymbol,
    FakeProgram,
    FakeStructDataType,
    FakeUnionDataType,
    install_fake_ghidra_classes,
    make_type_row,
)
from twdll._ghidra.enrich_passes import DwarfLayoutInputs, pass2_vtables_and_structs
from twdll.domain import (
    DwarfFunctionRow,
    DwarfGlobalRow,
    DwarfInheritanceRow,
    DwarfMemberRow,
    DwarfParameterRow,
    DwarfSecondaryVtableRow,
    DwarfTypeRow,
    DwarfVtableEntryRow,
)


def test_pass2_secondary_vtables_stamping_and_overlap(monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_ghidra_classes(monkeypatch)
    prog = FakeProgram(
        blocks=(FakeMemoryBlock(0x600000, 0x601000, initialized=True, executable=False),)
    )
    type_map: dict[int, Any] = {
        1: FakeDataType("int", 4),
        2: FakeStructDataType("/dwarf/EMPIRE", "MULTI", 64),
    }
    type_rows = {
        1: make_type_row(1, "primitive", "int", byte_size=4, abi_class="int"),
        2: make_type_row(2, "class", "EMPIRE::MULTI", byte_size=64),
    }
    secondary_vtables = (
        DwarfSecondaryVtableRow(2, 0x600100, -48, 0, 0x401000),
        DwarfSecondaryVtableRow(2, 0x600100, -48, 1, 0x401010),
        DwarfSecondaryVtableRow(2, 0x600108, -64, 0, 0x401020),
    )
    globals_ = (DwarfGlobalRow(1, 1, 0x600100, None, "EMPIRE::g_collide", 1, 4, False),)
    inputs = DwarfLayoutInputs(
        type_map=type_map,
        type_rows=type_rows,
        members=(),
        inheritances=(),
        vtables=(),
        secondary_vtables=secondary_vtables,
        vtable_funcs={},
        vtable_params={},
        globals_=globals_,
    )
    stats = pass2_vtables_and_structs(prog, inputs)
    counts = dict(stats.counts)
    assert counts["sec_vtbl_stamped"] == 1
    assert counts["sec_vtbl_skipped_overlap"] == 1
    assert counts["globals_skipped_overlap"] == 1
    stamped = [dt for addr, dt in prog.listing.created_data if addr == 0x600100]
    assert len(stamped) == 1
    assert stamped[0].name.endswith("/MULTI_vtbl_sec_30")
    assert stamped[0].getLength() == 16


def test_pass2_unions_and_bss_safe_globals(monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_ghidra_classes(monkeypatch)
    prog = FakeProgram(
        blocks=(
            FakeMemoryBlock(0x500000, 0x501000, initialized=False, executable=False),
            FakeMemoryBlock(0x400000, 0x401000, initialized=True, executable=True),
        ),
        insn_addrs={0x500100},
    )
    prog.sym_table.primary_symbols[0x500040] = FakePrimarySymbol("IMPORTED")
    union_dt = FakeUnionDataType("/dwarf", "U")
    union_dt.fail_raw = True
    type_map: dict[int, Any] = {
        1: FakeDataType("int", 4),
        2: union_dt,
    }
    type_rows = {
        1: make_type_row(1, "primitive", "int", byte_size=4, abi_class="int"),
        2: make_type_row(2, "union", "U", byte_size=8),
    }
    globals_ = (
        DwarfGlobalRow(1, 1, 0x500010, None, "EMPIRE::s_bss", 1, 4, True),
        DwarfGlobalRow(2, 1, 0x500012, None, "EMPIRE::s_overlap", 1, 4, False),
        DwarfGlobalRow(3, 1, 0x500040, None, "EMPIRE::s_existing_label", 1, 4, False),
        DwarfGlobalRow(4, 1, 0x5000FE, None, "EMPIRE::s_insn_overlap", 1, 4, False),
        DwarfGlobalRow(5, 1, 0x400010, None, "EMPIRE::s_exec_skip", 1, 4, False),
    )
    inputs = DwarfLayoutInputs(
        type_map=type_map,
        type_rows=type_rows,
        members=(),
        inheritances=(),
        vtables=(),
        secondary_vtables=(),
        vtable_funcs={},
        vtable_params={},
        globals_=globals_,
    )
    stats = pass2_vtables_and_structs(prog, inputs)
    counts = dict(stats.counts)
    assert counts["globals_stamped"] == 2
    assert counts["globals_labeled"] == 1
    assert counts["globals_skipped_overlap"] == 1
    assert counts["globals_skipped_code"] == 1
    assert counts["globals_skipped_block"] == 1
    assert prog.sym_table.created_labels == [(0x500010, "s_bss", "EMPIRE", "IMPORTED")]


def test_pass2_secondary_vtable_bfs_ownership(monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_ghidra_classes(monkeypatch)
    prog = FakeProgram()
    t_rows = {
        1: DwarfTypeRow(
            1,
            "class",
            "EMPIREBATTLE::SHIP",
            7144,
            None,
            None,
            None,
            None,
            None,
            False,
            False,
            False,
            True,
            "memory",
        ),
        2: DwarfTypeRow(
            2,
            "class",
            "EMPIREBATTLE::BUOYANT_OBJECT",
            312,
            None,
            None,
            None,
            "_ZTV14BUOYANT_OBJECT",
            None,
            False,
            False,
            False,
            True,
            "memory",
        ),
        3: DwarfTypeRow(
            3,
            "class",
            "EMPIREBATTLE::TOGGLE_OBJECT",
            16,
            None,
            None,
            None,
            "_ZTV13TOGGLE_OBJECT",
            None,
            False,
            False,
            False,
            True,
            "memory",
        ),
        4: DwarfTypeRow(
            4,
            "class",
            "EMPIREBATTLE::PROJECTILE",
            64,
            None,
            None,
            None,
            None,
            None,
            False,
            False,
            False,
            True,
            "memory",
        ),
        5: DwarfTypeRow(
            5,
            "class",
            "EMPIREUTILITY::SAFER_REPORTER<X>",
            32,
            None,
            None,
            None,
            "_ZTV14SAFER_REPORTER",
            None,
            False,
            False,
            False,
            True,
            "memory",
        ),
        6: DwarfTypeRow(
            6,
            "class",
            "EMPIREUTILITY::SAFER_REPORTER_BASE",
            8,
            None,
            None,
            None,
            "_ZTV19SAFER_REPORTER_BASE",
            None,
            False,
            False,
            False,
            True,
            "memory",
        ),
        7: DwarfTypeRow(
            7,
            "pointer",
            "void *",
            8,
            None,
            None,
            None,
            None,
            None,
            False,
            False,
            False,
            True,
            "int",
        ),
    }
    ship_dt = FakeStructDataType("EMPIREBATTLE", "SHIP", 7144)
    proj_dt = FakeStructDataType("EMPIREBATTLE", "PROJECTILE", 64)
    t_map: dict[int, Any] = {1: ship_dt, 4: proj_dt, 7: FakeDataType("void *", 8)}
    inhs = (
        DwarfInheritanceRow(1, 1, 2, 0, None, False, False, False),
        DwarfInheritanceRow(2, 1, 3, 584, None, False, False, False),
        DwarfInheritanceRow(3, 4, 5, 16, None, False, False, False),
        DwarfInheritanceRow(4, 5, 6, 0, None, False, False, False),
    )
    mems = (
        DwarfMemberRow(1, 1, 0, "_vptr$TOGGLE_OBJECT", 7, 584, 8, None, None, True, False, False),
        DwarfMemberRow(
            2, 6, 0, "_vptr$SAFER_REPORTER_BASE", 7, 0, 8, None, None, True, False, False
        ),
    )
    vts = (
        DwarfVtableEntryRow(2, 0, "buoy", None, None, None, False),
        DwarfVtableEntryRow(3, 0, "enabled", None, None, None, False),
        DwarfVtableEntryRow(5, 0, "notify_listeners", None, None, None, False),
        DwarfVtableEntryRow(6, 0, "issue_postponed_messages", None, None, None, False),
    )
    stats = pass2_vtables_and_structs(
        prog,
        DwarfLayoutInputs(
            type_map=t_map,
            type_rows=t_rows,
            members=mems,
            inheritances=inhs,
            vtables=vts,
            secondary_vtables=(),
            vtable_funcs={},
            vtable_params={},
            globals_=(),
        ),
    )
    assert not stats.error_counts
    assert ship_dt.fields[584][0].name == "/dwarf/EMPIREBATTLE/TOGGLE_OBJECT_vtbl*"
    assert proj_dt.fields[16][0].name == "/dwarf/EMPIREUTILITY/SAFER_REPORTER<X>_vtbl*"


def test_pass2_vtable_slot_skips_in_chrg_phantom(monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_ghidra_classes(monkeypatch)
    prog = FakeProgram()
    t_rows = {
        1: make_type_row(1, "primitive", "void", byte_size=0),
        2: make_type_row(2, "class", "AkCtx", byte_size=16, abi_class="memory"),
        3: make_type_row(3, "pointer", "AkCtx *", byte_size=8, target_type_id=2, abi_class="int"),
        4: make_type_row(4, "primitive", "long", byte_size=8, abi_class="int"),
    }
    ak_dt = FakeStructDataType("global", "AkCtx", 16)
    t_map: dict[int, Any] = {
        1: FakeDataType("void", 0),
        2: ak_dt,
        3: FakeDataType("AkCtx *", 8),
        4: FakeDataType("long", 8),
    }
    dtor_fn = DwarfFunctionRow(
        10,
        1,
        None,
        None,
        None,
        "AkCtx::~AkCtx",
        2,
        1,
        0,
        1,
        False,
        True,
        False,
        True,
        False,
        None,
        None,
    )
    dtor_params = (
        DwarfParameterRow(10, 0, "this", 3, True, True, "register", 5, "RDI", None),
        DwarfParameterRow(10, 1, "__in_chrg", 4, True, False, "none", None, None, None),
    )
    stats = pass2_vtables_and_structs(
        prog,
        DwarfLayoutInputs(
            type_map=t_map,
            type_rows=t_rows,
            members=(),
            inheritances=(),
            vtables=(DwarfVtableEntryRow(2, 0, "~AkCtx", None, 10, None, False),),
            secondary_vtables=(),
            vtable_funcs={10: dtor_fn},
            vtable_params={10: dtor_params},
            globals_=(),
        ),
    )
    assert not stats.error_counts
    assert 0 in ak_dt.fields
    vt_struct = prog.dtm.added["/dwarf/AkCtx_vtbl"]
    assert 0 in vt_struct.fields
