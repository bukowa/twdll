"""Tests for read-only `twdll.database.readonly`, `twdll.sql`, and `twdll sql` CLI."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from typer.testing import CliRunner

from twdll.cli import app
from twdll.database import (
    ExtractStagingWriter,
    finalize_extract_staging_db,
    grep_lines,
    init_extract_staging_db,
    pe_ret_kind,
    slice_lines,
    va,
)
from twdll.domain import (
    BINARY_SPECS,
    Address,
    BinaryArch,
    BinaryName,
    DecompileStatus,
    ExtractMeta,
    FunctionRow,
    PseudocodeRow,
    QueryPermissionError,
    QueryTimeoutError,
    SqlExecutionError,
    StringEncoding,
    StringRow,
    WorkspaceContext,
)
from twdll.sql import (
    load_sql_presets,
    parse_sql_preset_file,
    run_schema,
    run_sql,
    run_sql_preset,
)


def _build_extract_db(
    ctx: WorkspaceContext,
    binary: BinaryName,
    *,
    sha256: str,
    fn_name: str,
    fn_addr: int,
    c_code: str,
    string_val: str,
) -> Path:
    spec = BINARY_SPECS[binary]
    staging = ctx.paths.extract_staging_db_path(binary)
    final = ctx.paths.extract_db_path(binary)
    init_extract_staging_db(staging, spec=spec)
    with ExtractStagingWriter(staging) as writer:
        writer.insert_functions_batch(
            (
                FunctionRow(
                    address=Address(fn_addr),
                    end_address=Address(fn_addr + 0x40),
                    byte_size=0x40,
                    name=fn_name,
                    namespace="",
                    signature=f"void {fn_name}(void)",
                    calling_convention="__cdecl",
                    is_thunk=False,
                    thunk_target_address=None,
                    is_noreturn=False,
                    is_variadic=False,
                    is_default_name=False,
                ),
            )
        )
        writer.insert_pseudocode_batch(
            (
                PseudocodeRow(
                    function_address=Address(fn_addr),
                    status=DecompileStatus.OK,
                    c_code=c_code,
                    error_message=None,
                    line_count=len(c_code.splitlines()),
                    decompile_ms=12,
                ),
            )
        )
        writer.insert_strings_batch(
            (
                StringRow(
                    address=Address(fn_addr + 0x1000),
                    value=string_val,
                    encoding=StringEncoding.ASCII,
                    byte_length=len(string_val),
                    section_name=".rodata",
                ),
            )
        )
    finalize_extract_staging_db(
        staging,
        final,
        meta=ExtractMeta(
            binary=binary,
            arch=spec.arch,
            pointer_size=8 if spec.arch is BinaryArch.ELF64 else 4,
            binary_sha256=sha256,
            image_base=Address(0x400000),
            extracted_at="2026-12-09T00:00:00+00:00",
        ),
    )
    return final


@pytest.fixture(scope="module")
def sample_workspace(tmp_path_factory: pytest.TempPathFactory) -> WorkspaceContext:
    # Include space, '#', and apostrophe to exercise URI encoding and bound ATTACH.
    ws_root = tmp_path_factory.mktemp("sql_ws") / "ws #1 'quoted'"
    ctx = WorkspaceContext.from_root(ws_root)

    code_lines = "\n".join(f"line_{idx}();" for idx in range(1, 11))
    _build_extract_db(
        ctx,
        BinaryName.ATTILA_LINUX_64,
        sha256="a" * 64,
        fn_name="MESSAGE_REPORTER",
        fn_addr=0x401000,
        c_code=code_lines,
        string_val="EMPIREBATTLE::MESSAGE_REPORTER",
    )
    _build_extract_db(
        ctx,
        BinaryName.ATTILA_WINDOWS_32,
        sha256="b" * 64,
        fn_name="FUN_00402000",
        fn_addr=0x402000,
        c_code="int FUN_00402000(void) {\n  return 42;\n}",
        string_val="MESSAGE_REPORTER_WIN32",
    )

    # Add an incomplete DB and a leftover .staging file that must be skipped.
    incomplete_path = ctx.paths.extract_db_path(BinaryName.ROME2_WINDOWS_32)
    with closing(sqlite3.connect(incomplete_path)) as conn:
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT")
        conn.execute("INSERT INTO meta (key, value) VALUES ('completed', 'false')")
        conn.commit()
    ctx.paths.extract_staging_db_path(BinaryName.TOB_WINDOWS_32).write_bytes(b"partial")

    return ctx


def test_single_and_multi_binary_queries(sample_workspace: WorkspaceContext) -> None:
    single = run_sql(
        sample_workspace,
        "SELECT printf('0x%x', address) AS va, name FROM functions",
        binary=BinaryName.ATTILA_LINUX_64,
    )
    assert single.columns == ("va", "name")
    assert single.rows == (("0x401000", "MESSAGE_REPORTER"),)
    assert single.truncated is False
    assert len(single.attached_binaries) == 1
    assert single.attached_binaries[0].alias == "main"
    assert single.attached_binaries[0].binary is BinaryName.ATTILA_LINUX_64
    assert single.skipped_binaries == ()

    multi = run_sql(
        sample_workspace,
        "SELECT 'linux' AS bin, value FROM attila_linux_64.strings "
        "UNION ALL "
        "SELECT 'win32', value FROM attila_windows_32.strings "
        "ORDER BY bin",
    )
    assert multi.rows == (
        ("linux", "EMPIREBATTLE::MESSAGE_REPORTER"),
        ("win32", "MESSAGE_REPORTER_WIN32"),
    )
    assert [db.alias for db in multi.attached_binaries] == [
        "attila_linux_64",
        "attila_windows_32",
    ]
    assert [(item.binary, item.reason) for item in multi.skipped_binaries] == [
        (BinaryName.ROME2_WINDOWS_32, "incomplete"),
        (BinaryName.TOB_WINDOWS_32, "missing"),
    ]


def test_discovery_errors_for_missing_and_incomplete_dbs(
    sample_workspace: WorkspaceContext,
    tmp_path: Path,
) -> None:
    with pytest.raises(FileNotFoundError, match="tob_windows_32"):
        run_sql(sample_workspace, "SELECT 1", binary=BinaryName.TOB_WINDOWS_32)

    with pytest.raises(ValueError, match="incomplete"):
        run_sql(sample_workspace, "SELECT 1", binary=BinaryName.ROME2_WINDOWS_32)

    empty_ctx = WorkspaceContext.from_root(tmp_path / "empty_ws")
    with pytest.raises(FileNotFoundError, match="No completed extract databases"):
        run_sql(empty_ctx, "SELECT 1")


@pytest.mark.parametrize(
    "blocked_sql",
    [
        "ATTACH DATABASE '/tmp/twdll_leak.sqlite' AS leak",
        "DETACH DATABASE attila_linux_64",
        "INSERT INTO attila_linux_64.meta (key, value) VALUES ('x', 'y')",
        "UPDATE attila_linux_64.meta SET value = 'hacked'",
        "DELETE FROM attila_linux_64.meta",
        "CREATE TABLE evil (id INTEGER)",
        "DROP TABLE attila_linux_64.meta",
        "ALTER TABLE attila_linux_64.meta ADD COLUMN extra TEXT",
        "VACUUM",
        "PRAGMA query_only = OFF",
        "PRAGMA journal_mode = WAL",
        "SELECT zeroblob(100000000)",
        "SELECT randomblob(100000000)",
        "SELECT load_extension('/tmp/evil.so')",
        "SELECT fts3_tokenizer('simple')",
    ],
)
def test_readonly_authorizer_blocks_unsafe_statements(
    sample_workspace: WorkspaceContext,
    blocked_sql: str,
) -> None:
    extract_dir = sample_workspace.paths.extract_dir
    before_files = {p.name: p.stat().st_mtime_ns for p in extract_dir.iterdir()}

    with pytest.raises(QueryPermissionError):
        run_sql(sample_workspace, blocked_sql)

    after_files = {p.name: p.stat().st_mtime_ns for p in extract_dir.iterdir()}
    assert after_files == before_files
    assert not Path("/tmp/twdll_leak.sqlite").exists()


def test_stacked_queries_and_comment_only_sql_rejected(
    sample_workspace: WorkspaceContext,
) -> None:
    with pytest.raises(SqlExecutionError):
        run_sql(sample_workspace, "SELECT 1; SELECT 2;", binary=BinaryName.ATTILA_LINUX_64)

    with pytest.raises(SqlExecutionError, match="no result set"):
        run_sql(sample_workspace, "-- just a comment", binary=BinaryName.ATTILA_LINUX_64)

    with pytest.raises(ValueError, match="empty"):
        run_sql(sample_workspace, "   ", binary=BinaryName.ATTILA_LINUX_64)


@pytest.mark.parametrize(
    "allowed_sql",
    [
        (
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 5) "
            "SELECT x FROM cnt"
        ),
        "EXPLAIN QUERY PLAN SELECT * FROM functions WHERE name = 'MESSAGE_REPORTER'",
        "PRAGMA table_info('functions')",
        "PRAGMA index_list('functions')",
        "PRAGMA database_list",
        "SELECT printf('0x%x', address) FROM functions",
    ],
)
def test_positive_analytical_sql_allowed(
    sample_workspace: WorkspaceContext,
    allowed_sql: str,
) -> None:
    result = run_sql(sample_workspace, allowed_sql, binary=BinaryName.ATTILA_LINUX_64)
    assert len(result.columns) >= 1
    assert len(result.rows) >= 1


def test_timeout_aborts_infinite_recursive_cte(sample_workspace: WorkspaceContext) -> None:
    with pytest.raises(QueryTimeoutError, match="timeout"):
        run_sql(
            sample_workspace,
            (
                "WITH RECURSIVE loop(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM loop) "
                "SELECT count(*) FROM loop"
            ),
            binary=BinaryName.ATTILA_LINUX_64,
            timeout_seconds=0.1,
        )


def test_row_limit_truncation_and_blob_json_serialization(
    sample_workspace: WorkspaceContext,
) -> None:
    capped = run_sql(
        sample_workspace,
        (
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 10) "
            "SELECT x FROM cnt"
        ),
        binary=BinaryName.ATTILA_LINUX_64,
        limit=3,
    )
    assert capped.rows == ((1,), (2,), (3,))
    assert capped.truncated is True

    exact = run_sql(
        sample_workspace,
        (
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 3) "
            "SELECT x FROM cnt"
        ),
        binary=BinaryName.ATTILA_LINUX_64,
        limit=3,
    )
    assert exact.rows == ((1,), (2,), (3,))
    assert exact.truncated is False

    blobs = run_sql(
        sample_workspace,
        (
            "SELECT X'' AS empty_b, X'DEADBEEF' AS small_b, "
            "CAST(replace(printf('%80c', 'a'), ' ', 'a') AS BLOB) AS large_b"
        ),
        binary=BinaryName.ATTILA_LINUX_64,
    )
    assert blobs.rows[0][0] == "0x"
    assert blobs.rows[0][1] == "0xdeadbeef"
    large_val = blobs.rows[0][2]
    assert isinstance(large_val, str)
    assert large_val.startswith("0x")
    assert "(80 bytes)" in large_val
    # Confirm full result serializes via json.dumps without TypeError.
    encoded = json.dumps(blobs.to_dict())
    assert json.loads(encoded)["rows"][0][1] == "0xdeadbeef"


def test_slice_lines_python_and_sql_udf(sample_workspace: WorkspaceContext) -> None:
    assert slice_lines(None, 1, 5) is None
    assert slice_lines("a\nb", None, 2) is None
    assert slice_lines("", 1, 5) == ""
    assert slice_lines("a\nb\nc", 5, 10) == ""
    assert slice_lines("a\nb\nc", 3, 1) == ""
    assert slice_lines("a\nb\nc", -5, 0) == ""
    assert slice_lines("a\nb\nc", 1, 3) == "1: a\n2: b\n3: c"
    assert slice_lines("a\nb\nc", -2, 2) == "1: a\n2: b\n[lines 1..2 of 3]"

    res = run_sql(
        sample_workspace,
        "SELECT slice_lines(c_code, 2, 4) AS snippet FROM pseudocode",
        binary=BinaryName.ATTILA_LINUX_64,
    )
    assert res.rows == (("2: line_2();\n3: line_3();\n4: line_4();\n[lines 2..4 of 10]",),)


def test_schema_introspection_elf64_vs_pe32(sample_workspace: WorkspaceContext) -> None:
    schema = run_schema(sample_workspace)
    assert schema.mode == "multi"
    by_alias = {db.alias: db for db in schema.databases}
    assert set(by_alias) == {"attila_linux_64", "attila_windows_32"}

    linux_tables = {obj.name for obj in by_alias["attila_linux_64"].objects if obj.kind == "table"}
    win_tables = {obj.name for obj in by_alias["attila_windows_32"].objects if obj.kind == "table"}
    assert "dwarf_types" in linux_tables
    assert "pe_imports" not in linux_tables
    assert "pe_imports" in win_tables
    assert "dwarf_types" not in win_tables


def test_cli_sql_json_schema_and_error_contracts(
    sample_workspace: WorkspaceContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = CliRunner()
    monkeypatch.chdir(sample_workspace.root)

    # Mutual exclusivity / missing-arg checks.
    both = runner.invoke(app, ["sql", "SELECT 1", "--schema"])
    assert both.exit_code == 1
    assert both.stdout == ""
    assert "Invalid table name" in both.stderr

    neither = runner.invoke(app, ["sql"])
    assert neither.exit_code == 1
    assert neither.stdout == ""
    assert (
        "Pass a SQL QUERY, '@<preset> [ARGS...]', --presets, --schema [TABLE], or --ddl [TABLE]"
        in neither.stderr
    )

    # Valid --json query.
    ok_json = runner.invoke(
        app,
        ["sql", "-b", "attila_linux_64", "SELECT name FROM functions", "--json"],
    )
    assert ok_json.exit_code == 0
    payload = json.loads(ok_json.stdout)
    assert payload["columns"] == ["name"]
    assert payload["rows"] == [["MESSAGE_REPORTER"]]
    assert payload["truncated"] is False

    # --json error contract: empty stdout, Error: on stderr, exit 1.
    err_json = runner.invoke(
        app,
        ["sql", "-b", "attila_linux_64", "DROP TABLE meta", "--json"],
    )
    assert err_json.exit_code == 1
    assert err_json.stdout == ""
    assert "Error:" in err_json.stderr

    # Non-TTY plain TSV and multiline vertical block output.
    tsv = runner.invoke(app, ["sql", "-b", "attila_linux_64", "SELECT name FROM functions"])
    assert tsv.exit_code == 0
    assert tsv.stdout.splitlines() == ["name", "MESSAGE_REPORTER"]
    assert "(1 rows in" in tsv.stderr

    multiline = runner.invoke(
        app,
        [
            "sql",
            "-b",
            "attila_linux_64",
            "SELECT slice_lines(c_code, 1, 2) AS code FROM pseudocode",
        ],
    )
    assert multiline.exit_code == 0
    assert "--- row 1 ---" in multiline.stdout
    assert "1: line_1();" in multiline.stdout
    assert "[lines 1..2 of 10]" in multiline.stdout

    # --schema compact text, --ddl, and --json.
    schema_txt = runner.invoke(app, ["sql", "--schema"])
    assert schema_txt.exit_code == 0
    assert "Attached:" in schema_txt.stdout
    assert "Skipped: rome2_windows_32 (incomplete), tob_windows_32 (missing)" in schema_txt.stdout
    assert "dwarf_types (" in schema_txt.stdout
    assert "pe_imports (" in schema_txt.stdout
    assert "Indexes:" in schema_txt.stdout
    assert "CREATE TABLE" not in schema_txt.stdout

    schema_ddl = runner.invoke(app, ["sql", "--schema", "--ddl"])
    assert schema_ddl.exit_code == 0
    assert "CREATE TABLE dwarf_types" in schema_ddl.stdout
    assert "CREATE TABLE pe_imports" in schema_ddl.stdout

    standalone_ddl = runner.invoke(app, ["sql", "--ddl", "pe_imports"])
    assert standalone_ddl.exit_code == 0
    assert "CREATE TABLE pe_imports" in standalone_ddl.stdout
    assert "CREATE TABLE dwarf_types" not in standalone_ddl.stdout
    assert "attila_windows_32" in standalone_ddl.stdout
    assert "=== attila_linux_64" not in standalone_ddl.stdout

    filtered_schema = runner.invoke(app, ["sql", "--schema", "dwarf_types"])
    assert filtered_schema.exit_code == 0
    assert "dwarf_types (" in filtered_schema.stdout
    assert "functions (" not in filtered_schema.stdout
    assert "=== attila_windows_32" not in filtered_schema.stdout

    ddl_with_query = runner.invoke(app, ["sql", "--ddl", "SELECT 1"])
    assert ddl_with_query.exit_code == 1
    assert "Invalid table name" in ddl_with_query.stderr

    missing_table_schema = runner.invoke(app, ["sql", "--schema", "no_such_tbl"])
    assert missing_table_schema.exit_code == 1
    assert "Table 'no_such_tbl' not found" in missing_table_schema.stderr
    assert "Available tables:" in missing_table_schema.stderr

    each_with_schema = runner.invoke(app, ["sql", "--each", "--schema"])
    assert each_with_schema.exit_code == 1
    assert "--each cannot be combined with --schema or --ddl" in each_with_schema.stderr

    each_with_ddl = runner.invoke(app, ["sql", "--each", "--ddl"])
    assert each_with_ddl.exit_code == 1
    assert "--each cannot be combined with --schema or --ddl" in each_with_ddl.stderr

    schema_json = runner.invoke(app, ["sql", "-b", "attila_windows_32", "--schema", "--json"])
    assert schema_json.exit_code == 0
    schema_payload = json.loads(schema_json.stdout)
    assert schema_payload["mode"] == "single"
    assert schema_payload["databases"][0]["alias"] == "main"
    assert schema_payload["databases"][0]["arch"] == BinaryArch.PE32.value


def test_va_and_grep_lines_python_and_sql_udfs(sample_workspace: WorkspaceContext) -> None:
    assert va(None) is None
    assert va("not-an-int") is None
    assert va(0) == "0x0"
    assert va(0x10F4B140) == "0x10f4b140"
    assert va(-16) == "-0x10"

    assert pe_ret_kind(0, 1, 0) == "ret_zero"
    assert pe_ret_kind(8, 0, 1) == "callee_pop:8"
    assert pe_ret_kind(None, 0, 0) == "no_ret"
    assert pe_ret_kind(None, 1, 1) == "ambiguous"
    assert pe_ret_kind(4, 1, 1) == "ambiguous"
    assert pe_ret_kind(None, 0, 1) == "ambiguous"
    assert pe_ret_kind(0, 0, 1) == "ambiguous"
    assert pe_ret_kind(4, 1, 0) == "ambiguous"
    assert pe_ret_kind(4, 0, 0) == "ambiguous"
    assert pe_ret_kind(None, None, None) == "unknown"
    assert pe_ret_kind(0, 2, 0) == "unknown"

    pe_ret_res = run_sql(
        sample_workspace,
        (
            "SELECT pe_ret_kind(0, 1, 0) AS r_zero, "
            "pe_ret_kind(4, 0, 1) AS r_pop, "
            "pe_ret_kind(NULL, 0, 0) AS r_none, "
            "pe_ret_kind(NULL, 1, 1) AS r_amb, "
            "pe_ret_kind(NULL, 0, 1) AS r_amb_imm, "
            "pe_ret_kind(NULL, NULL, NULL) AS r_unk "
            "FROM functions f"
        ),
        binary=BinaryName.ATTILA_WINDOWS_32,
    )
    assert pe_ret_res.rows == (
        ("ret_zero", "callee_pop:4", "no_ret", "ambiguous", "ambiguous", "unknown"),
    )

    assert grep_lines(None, "foo") is None
    assert grep_lines("abc", None) is None
    assert grep_lines("abc", "") == ""
    assert grep_lines("a\nb\nc", "zzz") == ""
    assert grep_lines("a\nb\nc\nd\ne\nf\ng", "B", 1) == "1: a\n2: b\n3: c"
    assert grep_lines("a\nb\nc\nd\ne\nf\ng", "a", 0) == "1: a"
    hunks = grep_lines("l1\nMATCH\nl3\nl4\nl5\nl6\nmatch\nl8", "match", 1)
    assert hunks == "1: l1\n2: MATCH\n3: l3\n--\n6: l6\n7: match\n8: l8"

    many = "\n".join(f"hit_{i}" for i in range(120))
    capped = grep_lines(many, "hit_", 0)
    assert capped is not None
    assert "[truncated at 80 lines; 120 matches in 120 lines]" in capped

    res = run_sql(
        sample_workspace,
        (
            "SELECT va(function_address) AS hex_va, "
            "grep_lines(c_code, 'LINE_5') AS default_ctx, "
            "grep_lines(c_code, 'line_5', 1) AS ctx_1 "
            "FROM pseudocode"
        ),
        binary=BinaryName.ATTILA_LINUX_64,
    )
    assert res.rows[0][0] == "0x401000"
    assert res.rows[0][1] == "3: line_3();\n4: line_4();\n5: line_5();\n6: line_6();\n7: line_7();"
    assert res.rows[0][2] == "4: line_4();\n5: line_5();\n6: line_6();"


def test_each_mode_repeatable_binary_and_error_prefix(
    sample_workspace: WorkspaceContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    res = run_sql(
        sample_workspace,
        "SELECT va(address) AS hex_va, name FROM functions",
        each=True,
    )
    assert res.columns == ("binary", "hex_va", "name")
    assert res.rows == (
        ("attila_linux_64", "0x401000", "MESSAGE_REPORTER"),
        ("attila_windows_32", "0x402000", "FUN_00402000"),
    )
    assert res.truncated is False

    capped = run_sql(
        sample_workspace,
        "SELECT name FROM functions",
        each=True,
        limit=1,
    )
    assert capped.rows == (("attila_linux_64", "MESSAGE_REPORTER"),)
    assert capped.truncated is True

    # PE32-only table fails loudly with binary name prefix when run over ELF64 too.
    with pytest.raises(SqlExecutionError, match=r"\[attila_linux_64\].*pe_imports"):
        run_sql(sample_workspace, "SELECT count(*) FROM pe_imports", each=True)

    # CLI repeatable -b with --each and --json.
    runner = CliRunner()
    monkeypatch.chdir(sample_workspace.root)
    cli_each = runner.invoke(
        app,
        [
            "sql",
            "--each",
            "-b",
            "attila_windows_32",
            "-b",
            "attila_linux_64",
            "SELECT va(address) AS va, name FROM functions",
            "--json",
        ],
    )
    assert cli_each.exit_code == 0
    payload = json.loads(cli_each.stdout)
    assert payload["columns"] == ["binary", "va", "name"]
    assert payload["rows"] == [
        ["attila_windows_32", "0x402000", "FUN_00402000"],
        ["attila_linux_64", "0x401000", "MESSAGE_REPORTER"],
    ]

    # Explicit -b selection scopes --each and --schema cleanly without arch flags.
    win_each = run_sql(
        sample_workspace,
        "SELECT count(*) FROM pe_imports",
        binary=BinaryName.ATTILA_WINDOWS_32,
        each=True,
    )
    assert win_each.rows == (("attila_windows_32", 0),)
    assert [db.binary for db in win_each.attached_binaries] == [BinaryName.ATTILA_WINDOWS_32]

    linux_schema = run_schema(sample_workspace, binary=BinaryName.ATTILA_LINUX_64)
    assert [db.binary for db in linux_schema.databases] == [BinaryName.ATTILA_LINUX_64]

    cli_win_each = runner.invoke(
        app,
        [
            "sql",
            "--each",
            "-b",
            "attila_windows_32",
            "SELECT count(*) AS n FROM pe_imports",
            "--json",
        ],
    )
    assert cli_win_each.exit_code == 0
    win_payload = json.loads(cli_win_each.stdout)
    assert win_payload["rows"] == [["attila_windows_32", 0]]


def test_dot_commands_and_schema_error_hints(sample_workspace: WorkspaceContext) -> None:
    with pytest.raises(SqlExecutionError, match=r"dot-commands.*--schema \[TABLE\]"):
        run_sql(sample_workspace, ".schema functions", binary=BinaryName.ATTILA_LINUX_64)

    with pytest.raises(SqlExecutionError, match=r"dot-commands.*--ddl \[TABLE\]"):
        run_sql(sample_workspace, "  .tables", each=True)

    # Column typo in single-DB query includes actual columns of referenced table.
    with pytest.raises(SqlExecutionError) as col_err:
        run_sql(
            sample_workspace,
            "SELECT name FROM dwarf_functions",
            binary=BinaryName.ATTILA_LINUX_64,
        )
    assert "no such column: name" in str(col_err.value)
    assert "Hint: dwarf_functions(" in str(col_err.value)
    assert "qualified_name" in str(col_err.value)

    # Table typo in single-DB query includes available tables.
    with pytest.raises(SqlExecutionError) as tbl_err:
        run_sql(
            sample_workspace,
            "SELECT * FROM dwarf_struct_members",
            binary=BinaryName.ATTILA_LINUX_64,
        )
    assert "no such table: dwarf_struct_members" in str(tbl_err.value)
    assert "Available tables:" in str(tbl_err.value)
    assert "dwarf_members" in str(tbl_err.value)

    # Unknown table in multi-DB query hints about attached schemas and -b / --each.
    with pytest.raises(SqlExecutionError) as multi_err:
        run_sql(sample_workspace, "SELECT * FROM nope_table")
    assert "Attached schemas: attila_linux_64, attila_windows_32" in str(multi_err.value)
    assert "--each" in str(multi_err.value)

    # Filtered run_schema works via Python API as well.
    filtered = run_schema(
        sample_workspace,
        binary=BinaryName.ATTILA_LINUX_64,
        table="dwarf_functions",
    )
    assert len(filtered.databases) == 1
    assert [obj.name for obj in filtered.databases[0].objects if obj.kind == "table"] == [
        "dwarf_functions"
    ]


def test_multi_db_rejects_unqualified_tables_and_preserves_qualified_and_cte(
    sample_workspace: WorkspaceContext,
) -> None:
    # Shared table (exists in both attached DBs) fails at prepare time even for count(*)/LIMIT 0.
    for query in (
        "SELECT count(*) FROM functions",
        "SELECT address FROM functions",
        "SELECT 1 FROM functions LIMIT 0",
        "SELECT bogus_col FROM functions",
    ):
        with pytest.raises(SqlExecutionError) as err:
            run_sql(sample_workspace, query)
        msg = str(err.value)
        assert "functions" in msg
        assert "attila_linux_64, attila_windows_32" in msg
        assert "<binary>.functions" in msg
        assert "--each" in msg

    # Single-owner table in multi-DB mode also requires explicit qualification or -b.
    with pytest.raises(SqlExecutionError) as single_owner_err:
        run_sql(sample_workspace, "SELECT count(*) FROM dwarf_functions")
    assert "attila_linux_64.dwarf_functions" in str(single_owner_err.value)
    assert "-b attila_linux_64" in str(single_owner_err.value)

    # Direct call to the internal guard UDF is blocked by the read-only sandbox.
    with pytest.raises(QueryPermissionError):
        run_sql(sample_workspace, "SELECT _twdll_require_qualified('functions')")

    # Qualified table names and CTEs using the same name still succeed in multi-DB mode.
    qualified = run_sql(
        sample_workspace,
        "SELECT l.name, w.name FROM attila_linux_64.functions l, attila_windows_32.functions w",
    )
    assert qualified.rows == (("MESSAGE_REPORTER", "FUN_00402000"),)

    cte = run_sql(
        sample_workspace,
        "WITH functions AS (SELECT 42 AS address) SELECT count(*), max(address) FROM functions",
    )
    assert cte.rows == ((1, 42),)

    # Single-DB explicit attachment allows unqualified tables.
    single_bin = run_sql(
        sample_workspace,
        "SELECT name FROM functions",
        binary=BinaryName.ATTILA_LINUX_64,
    )
    assert single_bin.rows == (("MESSAGE_REPORTER",),)


def test_sql_presets_discovery_binding_and_cli(
    sample_workspace: WorkspaceContext,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    presets = load_sql_presets()
    preset_names = {p.name for p in presets}
    assert {"layout", "members", "vtable", "refs", "str_refs", "code", "code_grep", "sym"} <= (
        preset_names
    )

    # Positional hex int + default bounds on @code.
    code_res = run_sql_preset(
        sample_workspace,
        "@code",
        ("0x401000",),
        binary=BinaryName.ATTILA_LINUX_64,
    )
    assert code_res.columns == ("va", "name", "status", "line_count", "code")
    assert len(code_res.rows) == 1
    assert code_res.rows[0][0] == "0x401000"
    assert code_res.rows[0][1] == "MESSAGE_REPORTER"

    # Keyword name=value binding + explicit bounds.
    code_kw = run_sql_preset(
        sample_workspace,
        "code",
        ("va=0x401000", "start=2", "end=2"),
        binary=BinaryName.ATTILA_LINUX_64,
    )
    assert code_kw.rows[0][4] == "2: line_2();\n[lines 2..2 of 10]"

    # @sym across all completed DBs automatically runs in --each mode when 2+ DBs match.
    sym_all = run_sql_preset(sample_workspace, "@sym", ("FUN_",))
    assert sym_all.columns[0] == "binary"
    assert sym_all.rows[0][0] == "attila_windows_32"
    assert sym_all.rows[0][1] == "0x402000"

    # @str_refs requires pe_function_exits -> skips attila_linux_64 automatically when -b omitted.
    str_res = run_sql_preset(sample_workspace, "@str_refs", ("lua",))
    assert [db.binary for db in str_res.attached_binaries] == [BinaryName.ATTILA_WINDOWS_32]
    assert any(
        sk.binary == BinaryName.ATTILA_LINUX_64 and sk.reason == "missing required tables"
        for sk in str_res.skipped_binaries
    )

    # Explicitly targeting a binary lacking a required table raises a clear error.
    with pytest.raises(SqlExecutionError, match=r"pe_function_exits"):
        run_sql_preset(
            sample_workspace,
            "@str_refs",
            ("lua",),
            binary=BinaryName.ATTILA_LINUX_64,
        )

    # Missing required param or unknown preset raises ValueError.
    with pytest.raises(ValueError, match=r"missing required parameter"):
        run_sql_preset(sample_workspace, "@refs", (), binary=BinaryName.ATTILA_LINUX_64)
    with pytest.raises(ValueError, match=r"Unknown SQL preset"):
        run_sql_preset(sample_workspace, "@does_not_exist", ())

    # '-- arch:' header is explicitly forbidden in drop-in presets.
    bad_arch_preset = tmp_path / "bad_arch.sql"
    bad_arch_preset.write_text(
        "-- summary: Forbidden\n-- arch: elf64\n-- example: @bad_arch\nSELECT 1;\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"'-- arch' is forbidden"):
        parse_sql_preset_file(bad_arch_preset)

    # CLI integration: --presets and @<preset> invocation.
    monkeypatch.chdir(sample_workspace.paths.root)
    runner = CliRunner()

    list_res = runner.invoke(app, ["sql", "--presets", "--json"])
    assert list_res.exit_code == 0
    listed = json.loads(list_res.stdout)
    assert any(item["name"] == "layout" for item in listed)

    cli_preset = runner.invoke(
        app,
        ["sql", "-b", "attila_linux_64", "@sym", "message", "--json"],
    )
    assert cli_preset.exit_code == 0
    payload = json.loads(cli_preset.stdout)
    assert payload["rows"][0][0] == "0x401000"
    assert payload["rows"][0][2] == "MESSAGE_REPORTER"


def test_sql_history_logging_raw_preset_schema_and_unwritable(
    sample_workspace: WorkspaceContext,
) -> None:
    history_path = sample_workspace.paths.data_dir / "sql_history.jsonl"
    history_path.unlink(missing_ok=True)
    assert not history_path.exists()

    # Schema inspection does not write query history.
    run_schema(sample_workspace, binary=BinaryName.ATTILA_LINUX_64)
    assert not history_path.exists()

    # Raw query and preset execution append structured JSONL entries.
    run_sql(
        sample_workspace,
        "SELECT name FROM functions LIMIT 1",
        binary=BinaryName.ATTILA_LINUX_64,
    )
    run_sql_preset(
        sample_workspace,
        "@sym",
        ("message",),
        binary=BinaryName.ATTILA_LINUX_64,
    )

    lines = [
        json.loads(line)
        for line in history_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) == 2
    assert lines[0]["kind"] == "raw"
    assert lines[0]["preset"] is None
    assert lines[0]["binaries"] == ["attila_linux_64"]
    assert lines[0]["sql"] == "SELECT name FROM functions LIMIT 1"
    assert lines[0]["rows"] == 1

    assert lines[1]["kind"] == "preset"
    assert lines[1]["preset"] == "sym"
    assert lines[1]["sql"] is None
    assert lines[1]["binaries"] == ["attila_linux_64"]
    assert lines[1]["rows"] == 1

    # Unwritable history path (directory colliding with file name) never fails queries.
    history_path.unlink()
    history_path.mkdir()
    try:
        res = run_sql(
            sample_workspace,
            "SELECT 1",
            binary=BinaryName.ATTILA_LINUX_64,
        )
        assert res.rows == ((1,),)
    finally:
        history_path.rmdir()
