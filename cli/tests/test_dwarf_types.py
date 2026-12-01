"""Offline unit tests for `twdll._ghidra.enrich_passes.dwarf_types` (Pass 1)."""

from __future__ import annotations

import pytest

from fixtures.ghidra_fakes import (
    FakeDataType,
    FakeProgram,
    install_fake_ghidra_classes,
    make_type_row,
)
from twdll._ghidra.enrich_passes import is_sentinel_enumerator_name, pass1_type_shells
from twdll._ghidra.runtime import unwrap_type_row, unwrap_type_size
from twdll.domain import DwarfEnumeratorRow


def test_pass1_ptr_to_member_and_telemetry(monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_ghidra_classes(monkeypatch)
    prog = FakeProgram()
    types = (
        make_type_row(1, "primitive", "void", byte_size=0),
        make_type_row(2, "primitive", "int", byte_size=4, abi_class="int"),
        make_type_row(3, "subroutine", "void()", byte_size=None, target_type_id=999),
        make_type_row(4, "typedef", "fn_t", target_type_id=3),
        make_type_row(5, "ptr_to_member", "pm_data", target_type_id=2),
        make_type_row(6, "ptr_to_member", "pm_func", target_type_id=4),
        make_type_row(7, "enum", "E", byte_size=4),
    )
    enums = (
        DwarfEnumeratorRow(7, 0, "OK", 1),
        DwarfEnumeratorRow(7, 1, "OK_ALIAS", 1),
        DwarfEnumeratorRow(7, 2, "BAD_ENUM", 2),
    )
    type_map, type_rows, stats = pass1_type_shells(prog, types, enums)
    prog.dtm.added["BAD_RET"] = FakeDataType("BAD_RET", 4)
    assert type_map[5].name == "long long"
    assert type_map[6].name == "/dwarf/_abi/__ptr_to_member_func"
    assert type_map[6].getLength() == 16
    assert unwrap_type_size(5, type_rows) == 8
    assert unwrap_type_size(6, type_rows) == 16
    assert unwrap_type_row(4, type_rows) == types[2]
    assert type_map[7].entries == [("OK", 1)]
    assert dict(stats.error_counts) == {"enum_add_err": 1}


def test_enum_sentinel_and_deduplication(monkeypatch: pytest.MonkeyPatch) -> None:
    install_fake_ghidra_classes(monkeypatch)
    assert is_sentinel_enumerator_name("EVENT_FEED_MAX")
    assert is_sentinel_enumerator_name("NUM_TYPES")
    assert is_sentinel_enumerator_name("TOTAL_COUNT")
    assert not is_sentinel_enumerator_name("NORMAL_VALUE")

    prog = FakeProgram()
    types = (make_type_row(10, "enum", "Status", byte_size=4),)
    enums = (
        DwarfEnumeratorRow(10, 0, "LAST", 2),
        DwarfEnumeratorRow(10, 1, "DONE", 2),
        DwarfEnumeratorRow(10, 2, "", 0),
        DwarfEnumeratorRow(10, 3, "START", 0),
    )
    type_map, _, stats = pass1_type_shells(prog, types, enums)
    entries = sorted(type_map[10].entries, key=lambda x: x[1])
    assert entries == [("START", 0), ("DONE", 2)]
    assert not stats.error_counts
