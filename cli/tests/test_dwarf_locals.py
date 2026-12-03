"""Offline unit tests for `twdll._ghidra.enrich_passes.dwarf_locals` (Pass 4) and pass pipeline."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from fixtures.ghidra_fakes import (
    FakeDataType,
    FakeFunction,
    FakeNamespace,
    FakeProgram,
    install_fake_ghidra_classes,
)
from twdll._ghidra import ENRICH_PASSES, build_injection_report_from_passes
from twdll._ghidra.enrich_passes import DwarfLocalInputs, pass4_locals_and_inlines
from twdll._ghidra.runtime import build_injection_report
from twdll.database import init_extract_staging_db
from twdll.domain import (
    BinaryName,
    DwarfFunctionRow,
    DwarfInlineRow,
    DwarfPassName,
    DwarfVariableRow,
    PassStats,
)


def test_pass4_and_build_injection_report(monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_ghidra_classes(monkeypatch)
    g_ns = FakeNamespace("global", None)
    fn = FakeFunction(0x405000, "local_fn", g_ns)
    prog = FakeProgram(funcs=(fn,))
    type_map = {1: FakeDataType("int", 4)}
    fn_rows = (
        DwarfFunctionRow(
            1,
            1,
            0x405000,
            16,
            None,
            "local_fn",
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
        ),
    )
    vars_ = (
        DwarfVariableRow(1, 1, "ok_stack", 1, 0, 0x405000, 0x405010, 0, "stack", None, -16, None),
        DwarfVariableRow(2, 1, "bad_stack", 1, 0, 0x405000, 0x405010, 0, "stack", None, 8, None),
        DwarfVariableRow(
            3, 1, "entry_reg", 1, 0, 0x405000, 0x405010, 0, "register", "RAX", None, None
        ),
        DwarfVariableRow(
            4, 1, "ok_reg", 1, 0, 0x405004, 0x405010, 4, "register", "RAX", None, None
        ),
    )
    inlines = (DwarfInlineRow(1, 1, None, "helper", 0x405004, 0x405008, "a.cpp", 12),)
    p4_stats = pass4_locals_and_inlines(
        prog,
        DwarfLocalInputs(type_map=type_map, functions=fn_rows, variables=vars_, inlines=inlines),
    )
    assert dict(p4_stats.counts) == {
        "inline_comments_set": 1,
        "local_stack_oob": 1,
        "locals_stack_added": 1,
    }
    assert [lv.name for lv, _ in fn.locals_added] == ["ok_stack"]
    assert prog.listing.comments[0x405004] == "inline helper @ a.cpp:12"

    p1 = PassStats(DwarfPassName.PASS1_TYPES, error_counts=(("e1", 2),))
    p2 = PassStats(DwarfPassName.PASS2_LAYOUTS, error_counts=(("e2", 1),))
    p3 = PassStats(DwarfPassName.PASS3_SIGNATURES)
    report = build_injection_report(p1, p2, p3, p4_stats)
    assert report.total_errors == 3


def test_elf64_enrich_passes_slot_runner_roundtrip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_fake_ghidra_classes(monkeypatch)
    staging = tmp_path / "attila_linux_64.sqlite.staging"
    init_extract_staging_db(staging, include_dwarf=True)
    with closing(sqlite3.connect(staging)) as conn:
        conn.execute(
            "INSERT INTO dwarf_units (unit_id, name, comp_dir, producer, language) "
            "VALUES (1, 'u.cpp', '/b', 'gcc', 4)"
        )
        conn.execute(
            "INSERT INTO dwarf_types "
            "(type_id, kind, qualified_name, byte_size, is_referenced, abi_class) "
            "VALUES (1, 'primitive', 'int', 4, 1, 'int')"
        )
        conn.execute(
            "INSERT INTO dwarf_functions "
            "(function_id, unit_id, address, byte_size, qualified_name, return_type_id) "
            "VALUES (10, 1, 0x405000, 16, 'fn_int', 1)"
        )
        conn.execute(
            "INSERT INTO dwarf_variables "
            "(variable_id, function_id, name, type_id, range_index, start_address, end_address, "
            "first_use_offset, storage_kind, stack_offset) "
            "VALUES (20, 10, 'loc_x', 1, 0, 0x405000, 0x405010, 0, 'stack', -8)"
        )
        conn.commit()

    g_ns = FakeNamespace("global", None)
    fn = FakeFunction(0x405000, "fn_int", g_ns)
    prog = FakeProgram(funcs=(fn,))
    stats = [pass_fn(prog, staging) for pass_fn in ENRICH_PASSES[BinaryName.ATTILA_LINUX_64]]
    assert [s.pass_name for s in stats] == [
        DwarfPassName.PASS1_TYPES.value,
        DwarfPassName.PASS2_LAYOUTS.value,
        DwarfPassName.PASS3_SIGNATURES.value,
        DwarfPassName.PASS4_LOCALS.value,
    ]
    report = build_injection_report_from_passes(stats)
    assert report.total_errors == 0
    assert [lv.name for lv, _ in fn.locals_added] == ["loc_x"]
