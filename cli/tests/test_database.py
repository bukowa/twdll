"""Unit tests for `twdll.database` DWARF DDL, staging lifecycle, and pass-scoped loaders."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import pytest

from twdll.database import (
    ExtractStagingWriter,
    count_function_dwarf_overlap,
    finalize_extract_staging_db,
    init_extract_staging_db,
    is_extract_db_complete,
    list_sqlite_tables,
    load_dwarf_function_signatures,
    load_dwarf_globals,
    load_dwarf_locals_and_inlines,
    load_dwarf_secondary_vtables,
    load_dwarf_struct_layouts,
    load_dwarf_type_shells,
    load_dwarf_vtable_function_signatures,
)
from twdll.domain import (
    BINARY_SPECS,
    Address,
    BinaryArch,
    BinaryName,
    DecompileStatus,
    ExtractMeta,
    FunctionRow,
    HostOS,
    PeFunctionExitRow,
    PeImportRow,
    PeRelocCodePtrRow,
    PseudocodeRow,
    SectionRow,
    StringEncoding,
    StringRow,
    SymbolKind,
    SymbolRow,
    WorkspaceContext,
    XrefKind,
    XrefRow,
)


def _seed_sample_dwarf_rows(staging: Path) -> None:
    with closing(sqlite3.connect(staging)) as conn:
        conn.execute(
            "INSERT INTO dwarf_units (unit_id, name, comp_dir, producer, language) "
            "VALUES (1, 'unit.cpp', '/build', 'clang 3.4.2', 4)"
        )
        conn.executemany(
            "INSERT INTO dwarf_types "
            "(type_id, kind, qualified_name, byte_size, target_type_id, array_count, "
            "containing_type_id, vtable_symbol, vtable_address, is_declaration, "
            "is_non_trivial_for_calls, is_stl_stub, is_referenced, abi_class) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (
                    1,
                    "class",
                    "EMPIREBATTLE::UNIT",
                    64,
                    None,
                    None,
                    1,
                    "_ZTV4UNIT",
                    0x37A2FB0,
                    0,
                    1,
                    0,
                    1,
                    "memory",
                ),
                (
                    2,
                    "struct",
                    "std::_Rb_tree_node_base",
                    32,
                    None,
                    None,
                    None,
                    None,
                    None,
                    0,
                    0,
                    1,
                    1,
                    "memory",
                ),
                (3, "enum", "CA::STATE", 4, None, None, None, None, None, 0, 0, 0, 1, "int"),
            ),
        )
        conn.execute(
            "INSERT INTO dwarf_enumerators (enum_type_id, ordinal, name, value) "
            "VALUES (3, 0, 'ACTIVE', 1)"
        )
        conn.executemany(
            "INSERT INTO dwarf_members "
            "(member_id, parent_type_id, ordinal, name, member_type_id, byte_offset, byte_size, "
            "bit_offset, bit_size, is_artificial, is_flattened_base_member, is_layout_conflict) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (10, 1, 0, "_vptr$UNIT", 1, 0, 8, None, None, 1, 0, 0),
                (11, 1, 1, "m_conflict_arm", 3, 0, 4, None, None, 0, 0, 1),
                (12, 2, 0, "_M_color", 3, 0, 4, None, None, 0, 0, 0),
            ),
        )
        conn.executemany(
            "INSERT INTO dwarf_inheritance "
            "(inheritance_id, derived_type_id, base_type_id, byte_offset, vbase_vtable_offset, "
            "is_virtual, is_empty_base, has_tail_padding_overlap) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (20, 1, 3, 8, None, 0, 0, 0),
                (21, 1, 3, 0, None, 0, 1, 0),
                (22, 1, 3, None, 24, 1, 0, 0),
                (23, 1, 3, 16, None, 0, 0, 1),
            ),
        )
        conn.executemany(
            "INSERT INTO dwarf_vtable_entries "
            "(class_type_id, slot_index, method_name, linkage_name, function_id, "
            "target_address, is_pure_virtual) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                (1, 0, "~UNIT", "_ZN4UNITD2Ev", 100, 4200000, 0),
                (1, 1, "inlined_decl", None, 101, None, 1),
            ),
        )
        conn.executemany(
            "INSERT INTO dwarf_functions "
            "(function_id, unit_id, address, byte_size, linkage_name, qualified_name, "
            "containing_type_id, return_type_id, vtable_slot_index, virtuality, is_inline, "
            "is_declaration, is_variadic, has_object_pointer, is_sret, decl_file, decl_line) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (
                    100,
                    1,
                    0x401000,
                    32,
                    "_ZN4UNIT3fooEv",
                    "EMPIREBATTLE::UNIT::foo",
                    1,
                    1,
                    0,
                    1,
                    0,
                    0,
                    0,
                    1,
                    1,
                    "unit.cpp",
                    10,
                ),
                (
                    101,
                    1,
                    None,
                    None,
                    None,
                    "EMPIREBATTLE::UNIT::inlined_decl",
                    1,
                    None,
                    None,
                    0,
                    1,
                    1,
                    0,
                    1,
                    0,
                    "unit.h",
                    20,
                ),
            ),
        )
        conn.executemany(
            "INSERT INTO dwarf_parameters "
            "(function_id, ordinal, name, type_id, is_artificial, is_object_pointer, "
            "storage_kind, dwarf_reg, reg_name, stack_offset) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (100, 0, "this", 1, 1, 1, "register", 4, "RSI", None),
                (101, 0, "this", 1, 1, 1, "none", None, None, None),
            ),
        )
        conn.executemany(
            "INSERT INTO dwarf_variables "
            "(variable_id, function_id, name, type_id, range_index, start_address, "
            "end_address, first_use_offset, storage_kind, reg_name, stack_offset, const_value) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (300, 100, "local_reg", 3, 0, 0x401004, 0x401010, 4, "register", "RBX", None, None),
                (301, 100, "const_only", 3, 0, 0x401000, 0x401020, 0, "constant", None, None, 42),
            ),
        )
        conn.execute(
            "INSERT INTO dwarf_inlines "
            "(inline_id, caller_function_id, callee_function_id, callee_name, "
            "start_address, end_address, call_file, call_line) "
            "VALUES (400, 100, 101, 'EMPIREBATTLE::UNIT::inlined_decl', "
            "4198408, 4198420, 'unit.h', 20)"
        )
        conn.execute(
            "INSERT INTO dwarf_globals "
            "(global_id, unit_id, address, linkage_name, qualified_name, type_id, "
            "byte_size, is_static_member) "
            "VALUES (500, 1, 5755040, '_ZN17EMPIRE_APP_MODULE10s_instanceE', "
            "'EMPIRE_APP_MODULE::s_instance', 1, 64, 1)"
        )
        conn.commit()


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_staging_db_lifecycle_and_wal_cleanup(tmp_path: Path, host_os: HostOS) -> None:
    _ = host_os
    # Include space and '#' in root directory to verify as_uri() read-only URI encoding.
    ws_root = tmp_path / "ws #1"
    paths = WorkspaceContext.from_root(ws_root).paths
    staging = paths.extract_staging_db_path(BinaryName.ATTILA_LINUX_64)
    final = paths.extract_db_path(BinaryName.ATTILA_LINUX_64)

    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_LINUX_64])
    assert staging.is_file()
    assert not is_extract_db_complete(final, "abc123")

    with closing(sqlite3.connect(staging)) as conn:
        assert int(conn.execute("PRAGMA page_size").fetchone()[0]) == 8192

    tables = list_sqlite_tables(staging)
    expected_tables = (
        "dwarf_enumerators",
        "dwarf_functions",
        "dwarf_globals",
        "dwarf_inheritance",
        "dwarf_inlines",
        "dwarf_members",
        "dwarf_parameters",
        "dwarf_secondary_vtables",
        "dwarf_types",
        "dwarf_units",
        "dwarf_variables",
        "dwarf_vtable_entries",
        "functions",
        "meta",
        "pseudocode",
        "sections",
        "strings",
        "symbols",
        "xrefs",
    )
    assert tables == expected_tables

    finalize_extract_staging_db(
        staging,
        final,
        meta=ExtractMeta(
            binary=BinaryName.ATTILA_LINUX_64,
            arch=BinaryArch.ELF64,
            pointer_size=8,
            binary_sha256="abc123",
            image_base=Address(0x400000),
            extracted_at="2026-11-28T00:00:00+00:00",
            dwarf_injection_report='{"total_errors": 0}',
        ),
    )
    assert not staging.exists()
    assert not Path(f"{staging}-wal").exists()
    assert not Path(f"{staging}-shm").exists()
    assert final.is_file()
    assert is_extract_db_complete(final, "abc123")
    assert not is_extract_db_complete(final, "wrong-sha")

    with closing(sqlite3.connect(final)) as conn:
        indexes = {
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%'"
            ).fetchall()
        }
        assert {
            "idx_functions_name",
            "idx_pseudocode_status",
            "idx_symbols_address",
            "idx_symbols_name",
            "idx_xrefs_to_address",
            "idx_xrefs_from_function",
        }.issubset(indexes)
        meta_map = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        assert "decompiler" not in meta_map
        assert meta_map["binary"] == "attila_linux_64"
        assert meta_map["pointer_size"] == "8"
        assert meta_map["dwarf_injection_report"] == '{"total_errors": 0}'


def test_core_only_ddl_and_staging_writer_roundtrip(tmp_path: Path) -> None:
    paths = WorkspaceContext.from_root(tmp_path).paths
    staging = paths.extract_staging_db_path(BinaryName.ATTILA_WINDOWS_32)
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32])
    assert list_sqlite_tables(staging) == (
        "functions",
        "meta",
        "pe_function_exits",
        "pe_imports",
        "pe_reloc_code_ptrs",
        "pseudocode",
        "sections",
        "strings",
        "symbols",
        "xrefs",
    )

    with ExtractStagingWriter(staging) as writer:
        writer.insert_sections_batch(
            [
                SectionRow(
                    name=".text",
                    start_address=Address(0x401000),
                    end_address=Address(0x402000),
                    byte_size=0x1000,
                    is_read=True,
                    is_write=False,
                    is_exec=True,
                    is_initialized=True,
                )
            ]
        )
        writer.insert_functions_batch(
            [
                FunctionRow(
                    address=Address(0x401000),
                    end_address=Address(0x401040),
                    byte_size=0x40,
                    name="update",
                    namespace="UNIT",
                    signature="void update(UNIT *this)",
                    calling_convention="__thiscall",
                    is_thunk=False,
                    thunk_target_address=None,
                    is_noreturn=False,
                    is_variadic=False,
                    is_default_name=False,
                )
            ]
        )
        writer.insert_pseudocode_batch(
            [
                PseudocodeRow(
                    function_address=Address(0x401000),
                    status=DecompileStatus.OK,
                    c_code="void update(UNIT *this) {}",
                    error_message=None,
                    line_count=1,
                    decompile_ms=12,
                )
            ]
        )
        writer.insert_symbols_batch(
            [
                SymbolRow(
                    address=None,
                    name="CreateFileW",
                    namespace="KERNEL32.DLL",
                    kind=SymbolKind.EXTERNAL,
                    is_primary=True,
                    is_external=True,
                    external_library="KERNEL32.DLL",
                )
            ]
        )
        writer.insert_strings_batch(
            [
                StringRow(
                    address=Address(0x405000),
                    value="empire",
                    encoding=StringEncoding.ASCII,
                    byte_length=6,
                    section_name=".rdata",
                )
            ]
        )
        dup_xref = XrefRow(
            from_address=Address(0x401010),
            to_address=Address(0x405000),
            ref_type=XrefKind.DATA_OFFSET,
            from_function_address=Address(0x401000),
        )
        writer.insert_xrefs_batch([dup_xref, dup_xref])
        assert writer.load_function_addresses() == (Address(0x401000),)

    with closing(sqlite3.connect(staging)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM sections").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM functions").fetchone()[0] == 1
        assert conn.execute("SELECT status FROM pseudocode").fetchone()[0] == "ok"
        assert conn.execute("SELECT address, external_library FROM symbols").fetchone() == (
            None,
            "KERNEL32.DLL",
        )
        assert conn.execute("SELECT value FROM strings").fetchone()[0] == "empire"
        assert conn.execute("SELECT COUNT(*) FROM xrefs").fetchone()[0] == 1


def test_load_function_addresses_orders_by_size_desc(tmp_path: Path) -> None:
    staging = WorkspaceContext.from_root(tmp_path).paths.extract_staging_db_path(
        BinaryName.ATTILA_WINDOWS_32
    )
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32])
    with ExtractStagingWriter(staging) as writer:
        writer.insert_functions_batch(
            [
                FunctionRow(
                    address=Address(0x401000),
                    end_address=Address(0x401010),
                    byte_size=0x10,
                    name="small",
                    namespace="Global",
                    signature="void small()",
                    calling_convention="__cdecl",
                    is_thunk=False,
                    thunk_target_address=None,
                    is_noreturn=False,
                    is_variadic=False,
                    is_default_name=False,
                ),
                FunctionRow(
                    address=Address(0x402000),
                    end_address=Address(0x402100),
                    byte_size=0x100,
                    name="big_a",
                    namespace="Global",
                    signature="void big_a()",
                    calling_convention="__cdecl",
                    is_thunk=False,
                    thunk_target_address=None,
                    is_noreturn=False,
                    is_variadic=False,
                    is_default_name=False,
                ),
                FunctionRow(
                    address=Address(0x403000),
                    end_address=Address(0x403100),
                    byte_size=0x100,
                    name="big_b",
                    namespace="Global",
                    signature="void big_b()",
                    calling_convention="__cdecl",
                    is_thunk=False,
                    thunk_target_address=None,
                    is_noreturn=False,
                    is_variadic=False,
                    is_default_name=False,
                ),
            ]
        )
        assert writer.load_function_addresses() == (
            Address(0x401000),
            Address(0x402000),
            Address(0x403000),
        )
        assert writer.load_function_addresses(order_by_size_desc=True) == (
            Address(0x402000),
            Address(0x403000),
            Address(0x401000),
        )


def test_pass_scoped_dwarf_loaders_filter_and_roundtrip(tmp_path: Path) -> None:
    paths = WorkspaceContext.from_root(tmp_path).paths
    staging = paths.extract_staging_db_path(BinaryName.ATTILA_LINUX_64)
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_LINUX_64])
    _seed_sample_dwarf_rows(staging)

    assert count_function_dwarf_overlap(staging, (Address(0x401000), Address(0x999999))) == 1

    types, enumerators = load_dwarf_type_shells(staging)
    assert len(types) == 3
    assert types[0].is_non_trivial_for_calls is True
    assert types[0].abi_class == "memory"
    assert types[1].is_stl_stub is True
    assert types[2].abi_class == "int"
    assert len(enumerators) == 1
    assert enumerators[0].name == "ACTIVE"

    vtables, members, inheritances = load_dwarf_struct_layouts(staging)
    assert len(vtables) == 2
    assert vtables[0].method_name == "~UNIT"
    assert [m.member_id for m in members] == [10]
    assert [i.inheritance_id for i in inheritances] == [20, 23]
    assert [i.has_tail_padding_overlap for i in inheritances] == [False, True]

    functions, params = load_dwarf_function_signatures(staging)
    assert [f.function_id for f in functions] == [100]
    assert functions[0].is_sret is True
    assert len(params) == 1
    assert params[0].reg_name == "RSI"

    variables, inlines = load_dwarf_locals_and_inlines(staging)
    assert [v.variable_id for v in variables] == [300]
    assert len(inlines) == 1
    assert inlines[0].callee_name == "EMPIREBATTLE::UNIT::inlined_decl"


def test_dwarf_globals_and_vtable_function_signatures_roundtrip(tmp_path: Path) -> None:
    paths = WorkspaceContext.from_root(tmp_path).paths
    staging = paths.extract_staging_db_path(BinaryName.ATTILA_LINUX_64)
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_LINUX_64])
    _seed_sample_dwarf_rows(staging)

    globals_ = load_dwarf_globals(staging)
    assert len(globals_) == 1
    assert globals_[0].address == 5755040
    assert globals_[0].is_static_member is True

    vtable_funcs, vtable_params = load_dwarf_vtable_function_signatures(staging)
    assert set(vtable_funcs) == {100, 101}
    assert vtable_funcs[101].is_declaration is True
    assert vtable_params[100][0].reg_name == "RSI"
    assert vtable_params[101][0].storage_kind == "none"


def test_dwarf_globals_unique_address_constraint(tmp_path: Path) -> None:
    paths = WorkspaceContext.from_root(tmp_path).paths
    staging = paths.extract_staging_db_path(BinaryName.ATTILA_LINUX_64)
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_LINUX_64])
    _seed_sample_dwarf_rows(staging)

    with closing(sqlite3.connect(staging)) as conn, pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO dwarf_globals "
            "(global_id, unit_id, address, linkage_name, qualified_name, type_id, "
            "byte_size, is_static_member) "
            "VALUES (501, 1, 5755040, NULL, 'dup_global', 1, 64, 0)"
        )


def test_dwarf_secondary_vtables_loader_roundtrip(tmp_path: Path) -> None:
    paths = WorkspaceContext.from_root(tmp_path).paths
    staging = paths.extract_staging_db_path(BinaryName.ATTILA_LINUX_64)
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_LINUX_64])
    _seed_sample_dwarf_rows(staging)

    with closing(sqlite3.connect(staging)) as conn:
        conn.executemany(
            "INSERT INTO dwarf_secondary_vtables "
            "(class_type_id, vtable_address, offset_to_top, slot_index, target_address) "
            "VALUES (?, ?, ?, ?, ?)",
            [
                (1, 0x37D1138, -48, 1, 0x7BD910),
                (1, 0x37D1138, -48, 0, 0x7BD900),
                (1, 0x37D1100, -16, 0, 0x7BD800),
            ],
        )
        conn.commit()

    rows = load_dwarf_secondary_vtables(staging)
    assert [(r.class_type_id, r.vtable_address, r.offset_to_top, r.slot_index) for r in rows] == [
        (1, 0x37D1100, -16, 0),
        (1, 0x37D1138, -48, 0),
        (1, 0x37D1138, -48, 1),
    ]


def _make_function_row(
    address: int,
    *,
    name: str = "fn",
    is_thunk: bool = False,
    thunk_target_address: int | None = None,
) -> FunctionRow:
    return FunctionRow(
        address=Address(address),
        end_address=Address(address + 0x10),
        byte_size=0x10,
        name=name,
        namespace="",
        signature=f"void {name}(void)",
        calling_convention="default",
        is_thunk=is_thunk,
        thunk_target_address=(
            Address(thunk_target_address) if thunk_target_address is not None else None
        ),
        is_noreturn=False,
        is_variadic=False,
        is_default_name=False,
    )


def test_core_enum_check_constraints_match_domain_enums(tmp_path: Path) -> None:
    staging = WorkspaceContext.from_root(tmp_path).paths.extract_staging_db_path(
        BinaryName.ATTILA_WINDOWS_32
    )
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32])
    with ExtractStagingWriter(staging) as writer:
        funcs = [
            _make_function_row(0x401000 + i * 0x20, name=f"fn_{i}")
            for i in range(len(DecompileStatus))
        ]
        writer.insert_functions_batch(funcs)
        writer.insert_pseudocode_batch(
            [
                PseudocodeRow(funcs[i].address, status, None, None, 0, 1)
                for i, status in enumerate(DecompileStatus)
            ]
        )
        writer.insert_symbols_batch(
            [
                SymbolRow(Address(0x402000 + i), f"s_{i}", "", kind, True, False, None)
                for i, kind in enumerate(SymbolKind)
            ]
        )
        writer.insert_strings_batch(
            [
                StringRow(Address(0x403000 + i * 8), f"str_{i}", enc, 5, ".rdata")
                for i, enc in enumerate(StringEncoding)
            ]
        )
        writer.insert_xrefs_batch(
            [
                XrefRow(Address(0x401000), Address(0x403000), kind, funcs[0].address)
                for kind in XrefKind
            ]
        )
    with closing(sqlite3.connect(staging)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM pseudocode").fetchone()[0] == len(DecompileStatus)
        assert conn.execute("SELECT COUNT(*) FROM symbols").fetchone()[0] == len(SymbolKind)
        assert conn.execute("SELECT COUNT(*) FROM strings").fetchone()[0] == len(StringEncoding)
        assert conn.execute("SELECT COUNT(*) FROM xrefs").fetchone()[0] == len(XrefKind)


def test_forward_thunk_promotes_cleanly_on_finalize(tmp_path: Path) -> None:
    paths = WorkspaceContext.from_root(tmp_path).paths
    staging = paths.extract_staging_db_path(BinaryName.ATTILA_WINDOWS_32)
    final = paths.extract_db_path(BinaryName.ATTILA_WINDOWS_32)
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32])

    with ExtractStagingWriter(staging) as writer:
        writer.insert_functions_batch(
            [
                _make_function_row(
                    0x401000, name="fwd_thunk", is_thunk=True, thunk_target_address=0x405000
                )
            ]
        )
        writer.insert_functions_batch([_make_function_row(0x405000, name="target_fn")])

    meta = ExtractMeta(
        binary=BinaryName.ATTILA_WINDOWS_32,
        arch=BinaryArch.PE32,
        pointer_size=4,
        binary_sha256="deadbeef",
        image_base=Address(0x400000),
        extracted_at="2026-12-03T00:00:00+00:00",
    )
    finalize_extract_staging_db(staging, final, meta=meta)
    assert is_extract_db_complete(final, "deadbeef")
    with closing(sqlite3.connect(final)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM functions").fetchone()[0] == 2


@pytest.mark.parametrize(
    ("include_dwarf", "orphan_sql"),
    [
        (
            False,
            "INSERT INTO pseudocode (function_address, status, c_code, error_message, "
            "line_count, decompile_ms) VALUES (4198400, 'ok', 'void f(){}', NULL, 1, 1)",
        ),
        (
            True,
            "INSERT INTO dwarf_members (member_id, parent_type_id, ordinal, name, "
            "member_type_id, byte_offset, byte_size) VALUES (1, 999, 0, 'x', 999, 0, 4)",
        ),
    ],
)
def test_finalize_rejects_foreign_key_violations_before_promotion(
    tmp_path: Path, include_dwarf: bool, orphan_sql: str
) -> None:
    binary = BinaryName.ATTILA_LINUX_64 if include_dwarf else BinaryName.ATTILA_WINDOWS_32
    paths = WorkspaceContext.from_root(tmp_path).paths
    staging = paths.extract_staging_db_path(binary)
    final = paths.extract_db_path(binary)
    init_extract_staging_db(staging, spec=BINARY_SPECS[binary])

    with closing(sqlite3.connect(staging)) as conn:
        conn.execute(orphan_sql)
        conn.commit()

    meta = ExtractMeta(
        binary=binary,
        arch=BinaryArch.ELF64 if include_dwarf else BinaryArch.PE32,
        pointer_size=8 if include_dwarf else 4,
        binary_sha256="deadbeef",
        image_base=Address(0x400000),
        extracted_at="2026-12-02T00:00:00+00:00",
    )
    with pytest.raises(RuntimeError, match="foreign_key_check"):
        finalize_extract_staging_db(staging, final, meta=meta)
    assert not final.exists()
    assert not is_extract_db_complete(staging, "deadbeef")


def test_is_extract_db_complete_checks_min_extracted_at(tmp_path: Path) -> None:
    paths = WorkspaceContext.from_root(tmp_path).paths
    staging = paths.extract_staging_db_path(BinaryName.ATTILA_WINDOWS_32)
    final = paths.extract_db_path(BinaryName.ATTILA_WINDOWS_32)
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32])
    meta = ExtractMeta(
        binary=BinaryName.ATTILA_WINDOWS_32,
        arch=BinaryArch.PE32,
        pointer_size=4,
        binary_sha256="abc123",
        image_base=Address(0x10000000),
        extracted_at="2026-12-07T12:00:00+00:00",
    )
    finalize_extract_staging_db(staging, final, meta=meta)

    older = datetime(2026, 12, 7, 11, 0, 0, tzinfo=UTC)
    equal = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    newer = datetime(2026, 12, 7, 13, 0, 0, tzinfo=UTC)

    assert is_extract_db_complete(final, "abc123") is True
    assert is_extract_db_complete(final, "abc123", min_extracted_at=older) is True
    assert is_extract_db_complete(final, "abc123", min_extracted_at=equal) is True
    assert is_extract_db_complete(final, "abc123", min_extracted_at=newer) is False

    # Missing or unparseable extracted_at returns False when min_extracted_at is given.
    with closing(sqlite3.connect(final)) as conn:
        conn.execute("UPDATE meta SET value = 'invalid-ts' WHERE key = 'extracted_at'")
        conn.commit()
    assert is_extract_db_complete(final, "abc123", min_extracted_at=older) is False
    assert is_extract_db_complete(final, "abc123", min_extracted_at=None) is True


def test_pe32_tables_writer_roundtrip_and_fk_enforcement(tmp_path: Path) -> None:
    paths = WorkspaceContext.from_root(tmp_path).paths
    staging = paths.extract_staging_db_path(BinaryName.ATTILA_WINDOWS_32)
    final = paths.extract_db_path(BinaryName.ATTILA_WINDOWS_32)
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32])

    with ExtractStagingWriter(staging) as writer:
        writer.insert_functions_batch([_make_function_row(0x10001000, name="vfunc_0")])
        writer.insert_pe_imports_batch(
            [
                PeImportRow(Address(0x11AF0000), "KERNEL32.DLL", "Sleep", None),
                PeImportRow(Address(0x11AF0004), "LIBEAY32.DLL", None, 656),
            ]
        )
        writer.insert_pe_function_exits_batch(
            [
                PeFunctionExitRow(
                    function_address=Address(0x10001000),
                    ret_count=1,
                    callee_pop_bytes=8,
                    has_ret_zero=False,
                    has_ret_imm16=True,
                    has_tail_jump=False,
                    has_int3_or_ud2=False,
                )
            ]
        )
        writer.insert_pe_reloc_code_ptrs_batch(
            [
                PeRelocCodePtrRow(
                    slot_address=Address(0x11AF1000),
                    target_address=Address(0x10001000),
                    source_section=".rdata",
                    target_function_address=Address(0x10001000),
                )
            ]
        )

    meta = ExtractMeta(
        binary=BinaryName.ATTILA_WINDOWS_32,
        arch=BinaryArch.PE32,
        pointer_size=4,
        binary_sha256="deadbeef",
        image_base=Address(0x10000000),
        extracted_at="2026-12-08T00:00:00+00:00",
    )
    finalize_extract_staging_db(staging, final, meta=meta)
    with closing(sqlite3.connect(final)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM pe_imports").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM pe_function_exits").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM pe_reloc_code_ptrs").fetchone()[0] == 1


def test_extract_db_provenance_and_staging_cleanup(tmp_path: Path) -> None:
    from twdll.database import cleanup_extract_staging_db, read_extract_db_provenance

    paths = WorkspaceContext.from_root(tmp_path).paths
    staging = paths.extract_staging_db_path(BinaryName.ATTILA_WINDOWS_32)
    final = paths.extract_db_path(BinaryName.ATTILA_WINDOWS_32)
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32])

    # Cleanup removes .staging alongside -wal and -shm sidecars.
    wal = Path(f"{staging}-wal")
    shm = Path(f"{staging}-shm")
    wal.write_bytes(b"wal")
    shm.write_bytes(b"shm")
    cleanup_extract_staging_db(staging)
    assert not staging.exists()
    assert not wal.exists()
    assert not shm.exists()

    # Provenance fields persist into meta and invalidate skip on Ghidra version change.
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32])
    meta = ExtractMeta(
        binary=BinaryName.ATTILA_WINDOWS_32,
        arch=BinaryArch.PE32,
        pointer_size=4,
        binary_sha256="abc123",
        image_base=Address(0x10000000),
        extracted_at="2026-12-09T00:00:00+00:00",
        ghidra_version="12.2_PUBLIC",
        twdll_rev="0123456789abcdef",
    )
    finalize_extract_staging_db(staging, final, meta=meta)

    assert read_extract_db_provenance(final) == ("12.2_PUBLIC", "0123456789abcdef")
    assert is_extract_db_complete(final, "abc123", expected_ghidra_version="12.2_PUBLIC") is True
    assert is_extract_db_complete(final, "abc123", expected_ghidra_version="12.3_PUBLIC") is False
