"""Isolated unit tests for `tools/check_*.py`."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import struct
import sys
from collections.abc import Callable, Sequence
from contextlib import closing
from pathlib import Path
from types import ModuleType
from typing import cast

import pytest

from twdll.database import (
    ExtractStagingWriter,
    finalize_extract_staging_db,
    init_extract_staging_db,
)
from twdll.domain import (
    BINARY_SPECS,
    Address,
    BinaryArch,
    BinaryName,
    BinarySpec,
    DecompileStatus,
    ExtractMeta,
    FunctionRow,
    PeFunctionExitRow,
    PeImportRow,
    PeRelocCodePtrRow,
    PseudocodeRow,
    SectionRow,
    StringEncoding,
    StringRow,
    WorkspaceContext,
    XrefKind,
    XrefRow,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_TOOLS_DIR = _REPO_ROOT / "tools"

_CheckExtractFn = Callable[[WorkspaceContext, Path, BinarySpec | None], bool]
_RunCheckExtractFn = Callable[[Path, Sequence[str]], int]
_RunCheckBinariesFn = Callable[[Path, Sequence[str]], int]
_RunCheckAnalyzeFn = Callable[[Path, Sequence[str]], int]
_RunCheckAgentsFn = Callable[[Path, Sequence[str]], int]


def _load_tool_module(module_name: str) -> ModuleType:
    tools_dir_str = str(_TOOLS_DIR)
    if tools_dir_str not in sys.path:
        sys.path.insert(0, tools_dir_str)
    module_path = _TOOLS_DIR / f"{module_name}.py"
    spec = importlib.util.spec_from_file_location(f"_test_{module_name}", module_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _seed_valid_extract_db(tmp_path: Path) -> Path:
    staging_path = tmp_path / "rome2_windows_32.sqlite.staging"
    final_path = tmp_path / "rome2_windows_32.sqlite"
    init_extract_staging_db(staging_path, spec=BINARY_SPECS[BinaryName.ROME2_WINDOWS_32])
    with ExtractStagingWriter(staging_path) as writer:
        writer.insert_sections_batch(
            [
                SectionRow(
                    name=".text",
                    start_address=Address(0x10001000),
                    end_address=Address(0x10002000),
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
                    address=Address(0x10001000),
                    end_address=Address(0x10001010),
                    byte_size=16,
                    name="FUN_10001000",
                    namespace="Global",
                    signature="void FUN_10001000(void)",
                    calling_convention="__cdecl",
                    is_thunk=False,
                    thunk_target_address=None,
                    is_noreturn=False,
                    is_variadic=False,
                    is_default_name=True,
                )
            ]
        )
        writer.insert_pseudocode_batch(
            [
                PseudocodeRow(
                    function_address=Address(0x10001000),
                    status=DecompileStatus.OK,
                    c_code="void FUN_10001000(void) { return; }",
                    error_message=None,
                    line_count=1,
                    decompile_ms=2,
                )
            ]
        )
        writer.insert_pe_imports_batch(
            [PeImportRow(Address(0x10003000), "KERNEL32.DLL", "Sleep", None)]
        )
        writer.insert_pe_function_exits_batch(
            [
                PeFunctionExitRow(
                    function_address=Address(0x10001000),
                    ret_count=1,
                    callee_pop_bytes=0,
                    has_ret_zero=True,
                    has_ret_imm16=False,
                    has_tail_jump=False,
                    has_int3_or_ud2=False,
                )
            ]
        )
        writer.insert_pe_reloc_code_ptrs_batch(
            [
                PeRelocCodePtrRow(
                    slot_address=Address(0x10003100),
                    target_address=Address(0x10001000),
                    source_section=".rdata",
                    target_function_address=Address(0x10001000),
                )
            ]
        )
        writer.insert_strings_batch(
            [
                StringRow(
                    address=Address(0x10003200),
                    value="sample_string",
                    encoding=StringEncoding.ASCII,
                    byte_length=14,
                    section_name=".rdata",
                )
            ]
        )
        writer.insert_xrefs_batch(
            [
                XrefRow(
                    from_address=Address(0x10003100),
                    to_address=Address(0x10001000),
                    ref_type=XrefKind.DATA_OFFSET,
                    from_function_address=None,
                )
            ]
        )
    meta = ExtractMeta(
        binary=BinaryName.ROME2_WINDOWS_32,
        arch=BinaryArch.PE32,
        pointer_size=4,
        binary_sha256="0" * 64,
        image_base=Address(0x10000000),
        extracted_at="2026-12-02T00:00:00Z",
    )
    finalize_extract_staging_db(staging_path, final_path, meta=meta)
    return final_path


def test_check_extract_passes_valid_strict_db(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_extract = _load_tool_module("check_extract")
    check_fn = cast("_CheckExtractFn", check_extract.check_single_extract_db)
    ctx = WorkspaceContext.from_root(tmp_path)
    db_path = _seed_valid_extract_db(tmp_path)

    passed = check_fn(ctx, db_path, BINARY_SPECS[BinaryName.ROME2_WINDOWS_32])
    out = capsys.readouterr().out

    assert passed is True
    assert "[PASS] schema_strict_and_foreign_keys" in out


def test_check_extract_fails_on_foreign_key_violation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_extract = _load_tool_module("check_extract")
    check_fn = cast("_CheckExtractFn", check_extract.check_single_extract_db)
    ctx = WorkspaceContext.from_root(tmp_path)
    db_path = _seed_valid_extract_db(tmp_path)

    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute(
            "INSERT INTO pseudocode "
            "(function_address, status, c_code, error_message, line_count, decompile_ms) "
            "VALUES (?, 'ok', 'void x(void) {}', NULL, 1, 1)",
            (0x10009999,),
        )
        conn.commit()

    passed = check_fn(ctx, db_path, BINARY_SPECS[BinaryName.ROME2_WINDOWS_32])
    out = capsys.readouterr().out

    assert passed is False
    assert "[FAIL] schema_strict_and_foreign_keys" in out
    assert "PRAGMA foreign_key_check" in out


def test_check_extract_fails_on_non_strict_table(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_extract = _load_tool_module("check_extract")
    check_fn = cast("_CheckExtractFn", check_extract.check_single_extract_db)
    ctx = WorkspaceContext.from_root(tmp_path)
    db_path = _seed_valid_extract_db(tmp_path)

    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("CREATE TABLE loose_table (id INTEGER, val TEXT)")
        conn.commit()

    passed = check_fn(ctx, db_path, BINARY_SPECS[BinaryName.ROME2_WINDOWS_32])
    out = capsys.readouterr().out

    assert passed is False
    assert "[FAIL] schema_strict_and_foreign_keys" in out
    assert "non-STRICT tables found: ['loose_table']" in out


def test_check_extract_report_named_explicit_and_unknown_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_extract = _load_tool_module("check_extract")
    run_fn = cast("_RunCheckExtractFn", check_extract.run_check_extract)
    ctx = WorkspaceContext.from_root(tmp_path)

    # Unknown option returns exit code 2.
    bad_rc = run_fn(tmp_path, ["--bogus"])
    bad_err = capsys.readouterr().err
    assert bad_rc == 2
    assert "Unknown option: --bogus" in bad_err

    # Seed a richer DB in workspace .twdll/extract/rome2_windows_32.sqlite.
    staging_path = ctx.paths.extract_staging_db_path(BinaryName.ROME2_WINDOWS_32)
    final_path = ctx.paths.extract_db_path(BinaryName.ROME2_WINDOWS_32)
    init_extract_staging_db(staging_path, spec=BINARY_SPECS[BinaryName.ROME2_WINDOWS_32])
    with ExtractStagingWriter(staging_path) as writer:
        writer.insert_sections_batch(
            [
                SectionRow(
                    ".text",
                    Address(0x10001000),
                    Address(0x10002000),
                    0x1000,
                    True,
                    False,
                    True,
                    True,
                )
            ]
        )
        writer.insert_functions_batch(
            [
                FunctionRow(
                    Address(0x10001000 + i * 0x10),
                    Address(0x1000100F + i * 0x10),
                    16,
                    f"FUN_{i}",
                    "Global",
                    f"void FUN_{i}(void)",
                    "__cdecl",
                    False,
                    None,
                    False,
                    False,
                    True,
                )
                for i in range(4)
            ]
        )
        writer.insert_pseudocode_batch(
            [
                PseudocodeRow(
                    Address(0x10001000),
                    DecompileStatus.OK,
                    "/* WARNING: BADSPACEBASE */\nvoid FUN_0(void) { int in_stack_00000004; }",
                    None,
                    2,
                    10,
                ),
                PseudocodeRow(
                    Address(0x10001010),
                    DecompileStatus.OK,
                    "/* Could not recover jumptable */\nvoid FUN_1(void) {}",
                    None,
                    2,
                    50,
                ),
                PseudocodeRow(
                    Address(0x10001020),
                    DecompileStatus.ERROR,
                    None,
                    "Response buffer size exceeded\njava.lang.RuntimeException",
                    0,
                    90,
                ),
                PseudocodeRow(
                    Address(0x10001030),
                    DecompileStatus.SKIPPED,
                    None,
                    None,
                    0,
                    999,
                ),
            ]
        )
    finalize_extract_staging_db(
        staging_path,
        final_path,
        meta=ExtractMeta(
            binary=BinaryName.ROME2_WINDOWS_32,
            arch=BinaryArch.PE32,
            pointer_size=4,
            binary_sha256="0" * 64,
            image_base=Address(0x10000000),
            extracted_at="2026-12-07T00:00:00+00:00",
        ),
    )

    rc_named = run_fn(tmp_path, ["--report", BinaryName.ROME2_WINDOWS_32.value])
    out_named = capsys.readouterr().out
    assert rc_named == 0
    report_path = ctx.paths.extract_report_path(BinaryName.ROME2_WINDOWS_32)
    assert report_path.is_file()
    assert f"saved:      {report_path}" in out_named
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    assert payload["binary"] == BinaryName.ROME2_WINDOWS_32.value
    assert payload["pseudocode_statuses"] == {"error": 1, "ok": 2, "skipped": 1}
    assert payload["warning_function_counts"]["BADSPACEBASE"] == 1
    assert payload["warning_function_counts"]["in_stack_"] == 1
    assert payload["warning_function_counts"]["Could not recover jumptable"] == 1
    assert payload["warning_function_counts"]["halt_baddata"] == 0
    assert payload["top_error_buckets"] == [
        {"message": "Response buffer size exceeded", "count": 1}
    ]
    # decompile_ms excludes status='skipped' (999ms).
    assert payload["decompile_ms_stats"] == {"count": 3, "p50": 50, "p95": 50, "max": 90}

    # Explicit file path prints stdout-only and does not create a sidecar report file.
    external_db = tmp_path / "custom_snapshot.sqlite"
    external_db.write_bytes(final_path.read_bytes())
    report_path.unlink()
    rc_path = run_fn(tmp_path, ["--report", str(external_db)])
    out_path = capsys.readouterr().out
    assert rc_path == 0
    assert "pseudocode: error=1, ok=2, skipped=1" in out_path
    assert "saved:" not in out_path
    assert not report_path.exists()
    assert not external_db.with_suffix(".report.json").exists()


def test_check_binaries_fails_when_staged_binary_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_binaries = _load_tool_module("check_binaries")
    run_fn = cast("_RunCheckBinariesFn", check_binaries.run_check_binaries)

    rc = run_fn(tmp_path, [BinaryName.ROME2_WINDOWS_32.value])
    out = capsys.readouterr().out

    assert rc == 1
    assert "staged binary missing" in out


def test_check_binaries_fails_on_sha256_mismatch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_binaries = _load_tool_module("check_binaries")
    run_fn = cast("_RunCheckBinariesFn", check_binaries.run_check_binaries)
    ctx = WorkspaceContext.from_root(tmp_path)
    staged_path = ctx.paths.staged_binary_path(BinaryName.ROME2_WINDOWS_32)
    staged_path.parent.mkdir(parents=True, exist_ok=True)
    staged_path.write_bytes(b"not-a-valid-pe32-binary")

    rc = run_fn(tmp_path, [BinaryName.ROME2_WINDOWS_32.value])
    out = capsys.readouterr().out

    assert rc == 1
    assert "SHA256 mismatch" in out
    assert "--report" in out


def test_check_analyze_rejects_unknown_option(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_analyze = _load_tool_module("check_analyze")
    run_fn = cast("_RunCheckAnalyzeFn", check_analyze.run_check_analyze)

    rc = run_fn(tmp_path, ["--bogus"])
    err = capsys.readouterr().err

    assert rc == 2
    assert "Unknown option: --bogus" in err


def test_check_analyze_report_fails_when_staged_binary_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_analyze = _load_tool_module("check_analyze")
    run_fn = cast("_RunCheckAnalyzeFn", check_analyze.run_check_analyze)

    rc = run_fn(tmp_path, ["--report", BinaryName.ROME2_WINDOWS_32.value])
    captured = capsys.readouterr()

    assert rc == 1
    assert "staged binary missing" in captured.err


def test_check_analyze_interval_helpers_preserve_byte_conservation() -> None:
    check_analyze = _load_tool_module("check_analyze")
    merged = check_analyze._merge_intervals([(10, 20), (15, 30), (40, 45), (45, 50)])
    assert merged == [(10, 30), (40, 50)]

    subtracted = check_analyze._subtract_intervals([(0, 100)], merged)
    assert subtracted == [(0, 10), (30, 40), (50, 100)]

    intersected = check_analyze._intersect_intervals([(5, 42)], merged)
    assert intersected == [(10, 30), (40, 42)]
    assert (
        check_analyze._interval_bytes(subtracted)
        + check_analyze._interval_bytes(check_analyze._intersect_intervals([(0, 100)], merged))
        == 100
    )


def test_check_agents_sync_and_verification(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_agents = _load_tool_module("check_agents")
    run_fn = cast("_RunCheckAgentsFn", check_agents.run_check_agents)

    skill_path = tmp_path / ".agents" / "skills" / "my-skill" / "SKILL.md"
    skill_path.parent.mkdir(parents=True, exist_ok=True)
    skill_path.write_text(
        "---\nname: my-skill\ndescription: Sample skill.\n---\n\n# Sample\n",
        encoding="utf-8",
    )
    orphan = tmp_path / ".claude" / "skills" / "old-skill" / "SKILL.md"
    orphan.parent.mkdir(parents=True, exist_ok=True)
    orphan.write_text("# orphan\n", encoding="utf-8")

    plugin_mcp = tmp_path / ".agents" / "plugins" / "twdll" / "mcp_config.json"
    plugin_mcp.parent.mkdir(parents=True, exist_ok=True)
    plugin_mcp.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "twdll": {
                        "command": "./twdll",
                        "args": ["mcp"],
                        "cwd": "../../..",
                    },
                    "nested": {
                        "command": "./run",
                        "cwd": "../../../tools",
                    },
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    rc_before = run_fn(tmp_path, ())
    out_before = capsys.readouterr().out
    assert rc_before == 1
    assert "[PASS] skill_frontmatter" in out_before
    assert "[FAIL] skills_mirror_sync (.agents/skills/ -> .claude/skills/)" in out_before
    assert "[FAIL] mcp_mirror_sync (.agents/plugins/*/mcp_config.json -> .mcp.json)" in out_before

    rc_sync = run_fn(tmp_path, ("--sync",))
    out_sync = capsys.readouterr().out
    assert rc_sync == 0
    assert "[SYNC] .agents/skills/my-skill/SKILL.md -> .claude/skills/my-skill/SKILL.md" in out_sync
    assert "[SYNC] removed orphan .claude/skills/old-skill/SKILL.md" in out_sync
    assert "[SYNC] .agents/plugins/*/mcp_config.json -> .mcp.json" in out_sync
    assert "[PASS] skills_mirror_sync (.agents/skills/ -> .claude/skills/)" in out_sync
    assert "[PASS] mcp_mirror_sync (.agents/plugins/*/mcp_config.json -> .mcp.json)" in out_sync
    assert not orphan.exists()

    mirror_path = tmp_path / ".claude" / "skills" / "my-skill" / "SKILL.md"
    assert mirror_path.read_bytes() == skill_path.read_bytes()

    mcp_mirror = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert mcp_mirror == {
        "mcpServers": {
            "twdll": {"command": "./twdll", "args": ["mcp"]},
            "nested": {"command": "./run", "cwd": "tools"},
        }
    }

    # Manual drift in .mcp.json is caught and fixed by --sync from .agents/.
    (tmp_path / ".mcp.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
    rc_drift = run_fn(tmp_path, ())
    out_drift = capsys.readouterr().out
    assert rc_drift == 1
    assert "[FAIL] mcp_mirror_sync" in out_drift
    assert "edit .agents/plugins/<name>/mcp_config.json" in out_drift


def test_check_agents_rejects_broken_sql_preset(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_agents = _load_tool_module("check_agents")
    run_fn = cast("_RunCheckAgentsFn", check_agents.run_check_agents)

    queries_dir = tmp_path / "cli" / "src" / "twdll" / "queries"
    queries_dir.mkdir(parents=True, exist_ok=True)
    (queries_dir / "bad_col.sql").write_text(
        "-- summary: Broken column\n"
        "-- requires: functions\n"
        "-- param needle: Substring\n"
        "-- example: @bad_col foo\n\n"
        "SELECT nonexistent_col FROM functions WHERE name = :needle;\n",
        encoding="utf-8",
    )
    (queries_dir / "undeclared.sql").write_text(
        "-- summary: Undeclared param\n"
        "-- requires: functions\n"
        "-- example: @undeclared\n\n"
        "SELECT name FROM functions WHERE address = :missing_param;\n",
        encoding="utf-8",
    )

    rc = run_fn(tmp_path, ())
    out = capsys.readouterr().out
    assert rc == 1
    assert "[FAIL] sql_presets_valid" in out
    assert "nonexistent_col" in out
    assert "missing_param" in out


def test_check_agents_rejects_invalid_frontmatter(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_agents = _load_tool_module("check_agents")
    run_fn = cast("_RunCheckAgentsFn", check_agents.run_check_agents)

    skill_path = tmp_path / ".agents" / "skills" / "my-skill" / "SKILL.md"
    skill_path.parent.mkdir(parents=True, exist_ok=True)
    skill_path.write_text("---\nname: wrong-name\n---\n", encoding="utf-8")

    rc = run_fn(tmp_path, ())
    out = capsys.readouterr().out
    assert rc == 1
    assert "[FAIL] skill_frontmatter" in out
    assert "does not match directory 'my-skill'" in out
    assert "missing non-empty 'description'" in out


def _build_synthetic_pe32(path: Path) -> dict[str, int]:
    """Build a minimal valid PE32 i386 DLL exercising `_pe32` extractors."""
    image_base = 0x10000000
    sec_align = 0x1000
    file_align = 0x200

    # Section layout (custom non-default names to prove permission-driven logic):
    #   .code  RVA 0x1000  vsize 0x0100  raw 0x200 @ 0x200  (RX)
    #   .ro    RVA 0x2000  vsize 0x0380  raw 0x400 @ 0x400  (R)
    #   .rw    RVA 0x3000  vsize 0x1500  raw 0x200 @ 0x800  (RW, 0x1300 BSS tail)
    #   .reloc RVA 0x5000  vsize 0x0100  raw 0x200 @ 0xA00  (R)
    code_rva, code_vsize, code_raw_off, code_raw_sz = 0x1000, 0x0100, 0x200, 0x200
    ro_rva, ro_vsize, ro_raw_off, ro_raw_sz = 0x2000, 0x0380, 0x400, 0x400
    rw_rva, rw_vsize, rw_raw_off, rw_raw_sz = 0x3000, 0x1500, 0x800, 0x200
    rel_rva, rel_vsize, rel_raw_off, rel_raw_sz = 0x5000, 0x0100, 0xA00, 0x200

    entry_rva = code_rva + 0x00
    exec_export_rva = code_rva + 0x10
    tls_cb_rva = code_rva + 0x20
    vtable_slot0_rva = code_rva + 0x30
    out_of_sec_slot_rva = code_rva + 0x40
    out_of_sec_target_va = image_base - 0x1000
    data_export_rva = rw_rva + 0x00

    img = bytearray(rel_raw_off + rel_raw_sz)

    def put_bytes(rva: int, data: bytes) -> None:
        if code_rva <= rva < code_rva + code_raw_sz:
            off = code_raw_off + (rva - code_rva)
        elif ro_rva <= rva < ro_rva + ro_raw_sz:
            off = ro_raw_off + (rva - ro_rva)
        elif rw_rva <= rva < rw_rva + rw_raw_sz:
            off = rw_raw_off + (rva - rw_rva)
        elif rel_rva <= rva < rel_rva + rel_raw_sz:
            off = rel_raw_off + (rva - rel_rva)
        else:
            raise AssertionError(f"Unmapped synthetic RVA {rva:#x}")
        img[off : off + len(data)] = data

    def put_u32(rva: int, val: int) -> None:
        put_bytes(rva, struct.pack("<I", val))

    # .code: simple RET instructions + out-of-section reloc slot
    put_bytes(entry_rva, b"\xc3")
    put_bytes(exec_export_rva, b"\xc3")
    put_bytes(tls_cb_rva, b"\xc3")
    put_bytes(vtable_slot0_rva, b"\xc3")
    put_u32(out_of_sec_slot_rva, out_of_sec_target_va)

    # .ro: Export directory (RVA 0x2000..0x207F)
    # 3 exports: exec_fn (code), data_global (rw), forwarded_fn (forwarder string inside export dir)
    exp_dir_rva = ro_rva + 0x000
    exp_dir_size = 0x80
    exp_funcs_rva = ro_rva + 0x028
    exp_names_rva = ro_rva + 0x034
    exp_ords_rva = ro_rva + 0x040
    exp_dll_name_rva = ro_rva + 0x048
    exp_name0_rva = ro_rva + 0x052
    exp_name1_rva = ro_rva + 0x05A
    exp_name2_rva = ro_rva + 0x066
    exp_fwd_rva = ro_rva + 0x070  # inside [exp_dir_rva, exp_dir_rva + exp_dir_size)

    put_bytes(
        exp_dir_rva,
        struct.pack(
            "<IIHHIIIIIII",
            0,  # Characteristics
            0,  # TimeDateStamp
            0,  # MajorVersion
            0,  # MinorVersion
            exp_dll_name_rva,
            1,  # Base
            3,  # NumberOfFunctions
            3,  # NumberOfNames
            exp_funcs_rva,
            exp_names_rva,
            exp_ords_rva,
        ),
    )
    put_bytes(
        exp_funcs_rva,
        struct.pack("<III", exec_export_rva, data_export_rva, exp_fwd_rva),
    )
    put_bytes(
        exp_names_rva,
        struct.pack("<III", exp_name0_rva, exp_name1_rva, exp_name2_rva),
    )
    put_bytes(exp_ords_rva, struct.pack("<HHH", 0, 1, 2))
    put_bytes(exp_dll_name_rva, b"synth.dll\x00")
    put_bytes(exp_name0_rva, b"exec_fn\x00")
    put_bytes(exp_name1_rva, b"data_global\x00")
    put_bytes(exp_name2_rva, b"fwd_fn\x00")
    put_bytes(exp_fwd_rva, b"K32.Sleep\x00")

    # .ro: TLS directory (RVA 0x2080) + callback array (RVA 0x20A0)
    tls_dir_rva = ro_rva + 0x080
    tls_cbs_rva = ro_rva + 0x0A0
    put_bytes(
        tls_dir_rva,
        struct.pack("<IIIIII", 0, 0, 0, image_base + tls_cbs_rva, 0, 0),
    )
    put_bytes(tls_cbs_rva, struct.pack("<II", image_base + tls_cb_rva, 0))

    # .ro: Valid 3-hop MSVC RTTI chain + vtable slot 0
    td_rva = ro_rva + 0x100
    bca_rva = ro_rva + 0x120
    chd_rva = ro_rva + 0x130
    col_valid_rva = ro_rva + 0x150
    vtable_hdr_rva = ro_rva + 0x170

    put_bytes(td_rva, struct.pack("<II", 0, 0) + b".?AVValidClass@@\x00")
    put_u32(bca_rva, image_base + ro_rva + 0x140)
    put_bytes(chd_rva, struct.pack("<IIII", 0, 0, 1, image_base + bca_rva))
    put_bytes(
        col_valid_rva,
        struct.pack("<IIIII", 0, 0, 0, image_base + td_rva, image_base + chd_rva),
    )
    put_bytes(
        vtable_hdr_rva,
        struct.pack(
            "<II",
            image_base + col_valid_rva,
            image_base + vtable_slot0_rva,
        ),
    )

    # .ro: Broken 3-hop MSVC RTTI chain (CHD has numBaseClasses == 0 -> must be rejected)
    col_broken_rva = ro_rva + 0x180
    chd_broken_rva = ro_rva + 0x1A0
    put_bytes(
        col_broken_rva,
        struct.pack("<IIIII", 0, 0, 0, image_base + td_rva, image_base + chd_broken_rva),
    )
    put_bytes(chd_broken_rva, struct.pack("<IIII", 0, 0, 0, image_base + bca_rva))

    # .ro: Standard Import directory (RVA 0x2200) — 1 named + 1 ordinal
    imp_dir_rva = ro_rva + 0x200
    imp_ilt_rva = ro_rva + 0x230
    imp_iat_rva = ro_rva + 0x240
    imp_dll_rva = ro_rva + 0x250
    imp_hint_rva = ro_rva + 0x260
    put_bytes(
        imp_dir_rva,
        struct.pack("<IIIII", imp_ilt_rva, 0, 0, imp_dll_rva, imp_iat_rva) + b"\x00" * 20,
    )
    ordinal_thunk = 0x80000000 | 42
    put_bytes(imp_ilt_rva, struct.pack("<III", imp_hint_rva, ordinal_thunk, 0))
    put_bytes(imp_iat_rva, struct.pack("<III", imp_hint_rva, ordinal_thunk, 0))
    put_bytes(imp_dll_rva, b"KERNEL32.dll\x00")
    put_bytes(imp_hint_rva, struct.pack("<H", 0) + b"CreateFileA\x00")

    # .ro: Delay Import directory (RVA 0x2280) — 1 delayed named import (attributes=1 -> RVAs)
    delay_dir_rva = ro_rva + 0x280
    delay_dll_rva = ro_rva + 0x2C0
    delay_int_rva = ro_rva + 0x2D0
    delay_iat_rva = ro_rva + 0x2E0
    delay_hint_rva = ro_rva + 0x2F0
    put_bytes(
        delay_dir_rva,
        struct.pack(
            "<IIIIIIII",
            1,  # grAttrs = dlattrRva
            delay_dll_rva,
            0,  # phmod
            delay_iat_rva,
            delay_int_rva,
            0,
            0,
            0,
        )
        + b"\x00" * 32,
    )
    put_bytes(delay_dll_rva, b"DELAYED.dll\x00")
    put_bytes(delay_int_rva, struct.pack("<II", delay_hint_rva, 0))
    put_bytes(delay_iat_rva, struct.pack("<II", delay_hint_rva, 0))
    put_bytes(delay_hint_rva, struct.pack("<H", 0) + b"DelayedCall\x00")

    # .reloc: Base relocation blocks (HIGHLOW type=3 + ABSOLUTE type=0 padding)
    code_reloc_entries = [
        (3 << 12) | (out_of_sec_slot_rva - code_rva),
        0,  # IMAGE_REL_BASED_ABSOLUTE padding
    ]
    ro_reloc_rvas = [
        chd_rva + 12,
        col_valid_rva + 12,
        col_valid_rva + 16,
        vtable_hdr_rva,
        vtable_hdr_rva + 4,
        col_broken_rva + 12,
        col_broken_rva + 16,
        chd_broken_rva + 12,
    ]
    ro_reloc_entries = [(3 << 12) | (r - ro_rva) for r in ro_reloc_rvas]

    def build_reloc_block(page_rva: int, entries: list[int]) -> bytes:
        if len(entries) % 2 == 1:
            entries = [*entries, 0]
        block_size = 8 + len(entries) * 2
        return struct.pack("<II", page_rva, block_size) + struct.pack(f"<{len(entries)}H", *entries)

    reloc_bytes = build_reloc_block(code_rva, code_reloc_entries) + build_reloc_block(
        ro_rva, ro_reloc_entries
    )
    put_bytes(rel_rva, reloc_bytes)

    # DOS header + PE signature + COFF header + PE32 Optional header + 4 section headers
    pe_off = 0x80
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, pe_off)
    img[pe_off : pe_off + 4] = b"PE\x00\x00"

    coff_off = pe_off + 4
    opt_size = 224  # standard PE32 optional header with 16 data directories
    struct.pack_into(
        "<HHIIIHH",
        img,
        coff_off,
        0x014C,  # IMAGE_FILE_MACHINE_I386
        4,  # NumberOfSections
        1700000000,  # TimeDateStamp
        0,
        0,
        opt_size,
        0x2102,  # EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL
    )

    opt_off = coff_off + 20
    size_of_image = 0x6000
    struct.pack_into(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        img,
        opt_off,
        0x010B,  # PE32 magic
        14,
        21,
        code_raw_sz,
        ro_raw_sz + rw_raw_sz,
        0,
        entry_rva,
        code_rva,
        ro_rva,
        image_base,
        sec_align,
        file_align,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        size_of_image,
        0x200,  # SizeOfHeaders
        0,
        3,  # Subsystem = CUI
        0x0140,  # DYNAMIC_BASE | NX_COMPAT
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,  # NumberOfRvaAndSizes
    )

    dd_off = opt_off + 96
    data_dirs: dict[int, tuple[int, int]] = {
        0: (exp_dir_rva, exp_dir_size),  # EXPORT
        1: (imp_dir_rva, 40),  # IMPORT
        5: (rel_rva, len(reloc_bytes)),  # BASERELOC
        9: (tls_dir_rva, 24),  # TLS
        13: (delay_dir_rva, 64),  # DELAY_IMPORT
    }
    for idx, (dd_rva, dd_sz) in data_dirs.items():
        struct.pack_into("<II", img, dd_off + idx * 8, dd_rva, dd_sz)

    sec_off = opt_off + opt_size
    sec_defs = [
        (b".code", code_vsize, code_rva, code_raw_sz, code_raw_off, 0x60000020),
        (b".ro", ro_vsize, ro_rva, ro_raw_sz, ro_raw_off, 0x40000040),
        (b".rw", rw_vsize, rw_rva, rw_raw_sz, rw_raw_off, 0xC0000040),
        (b".reloc", rel_vsize, rel_rva, rel_raw_sz, rel_raw_off, 0x42000040),
    ]
    for i, (sname, vsz, vrva, rsz, roff, chars) in enumerate(sec_defs):
        struct.pack_into(
            "<8sIIIIIIHHI",
            img,
            sec_off + i * 40,
            sname.ljust(8, b"\x00"),
            vsz,
            vrva,
            rsz,
            roff,
            0,
            0,
            0,
            0,
            chars,
        )

    path.write_bytes(img)
    return {
        "image_base": image_base,
        "entry_va": image_base + entry_rva,
        "exec_export_va": image_base + exec_export_rva,
        "data_export_va": image_base + data_export_rva,
        "tls_cb_va": image_base + tls_cb_rva,
        "vtable_slot0_va": image_base + vtable_slot0_rva,
        "col_valid_va": image_base + col_valid_rva,
        "td_va": image_base + td_rva,
        "chd_va": image_base + chd_rva,
        "bca_va": image_base + bca_rva,
        "out_of_sec_slot_va": image_base + out_of_sec_slot_rva,
        "out_of_sec_target_va": out_of_sec_target_va,
        "iat_named_va": image_base + imp_iat_rva,
        "iat_ordinal_va": image_base + imp_iat_rva + 4,
    }


def test_pe32_helper_and_check_integration_on_synthetic_pe32(tmp_path: Path) -> None:
    pe32_mod = _load_tool_module("_pe32")
    check_binaries = _load_tool_module("check_binaries")
    check_analyze = _load_tool_module("check_analyze")

    dll_path = tmp_path / "synth.dll"
    addrs = _build_synthetic_pe32(dll_path)

    info = pe32_mod.inspect_pe32_file(dll_path)
    assert info.image_base == addrs["image_base"]
    assert info.entry_point_va == addrs["entry_va"]

    # Permission-driven sections + initialized vs BSS split
    by_name = {sec.name: sec for sec in info.sections}
    assert set(by_name) == {".code", ".ro", ".rw", ".reloc"}
    assert by_name[".code"].is_exec is True
    assert by_name[".code"].initialized_size == 0x100
    assert by_name[".code"].bss_size == 0
    assert by_name[".rw"].is_exec is False
    assert by_name[".rw"].is_write is True
    assert by_name[".rw"].initialized_size == 0x200
    assert by_name[".rw"].bss_size == 0x1300

    # Executable roots vs non-executable exports (forwarded export excluded from both)
    assert info.exec_root_vas == frozenset(
        {addrs["entry_va"], addrs["exec_export_va"], addrs["tls_cb_va"]}
    )
    assert info.non_exec_export_vas == frozenset({addrs["data_export_va"]})
    assert info.tls_callback_vas == (addrs["tls_cb_va"],)

    # Relocations preserve out-of-section targets and classify permissions
    assert len(info.relocs) == 9
    outside = [r for r in info.relocs if not r.target_in_sections]
    assert len(outside) == 1
    assert outside[0].slot_va == addrs["out_of_sec_slot_va"]
    assert outside[0].target_va == addrs["out_of_sec_target_va"]
    assert outside[0].target_section == "<outside>"

    # 3-hop verified RTTI keeps valid COL + slot 0 and rejects broken CHD chain
    assert len(info.rtti_cols) == 1
    col = info.rtti_cols[0]
    assert col.col_va == addrs["col_valid_va"]
    assert col.td_va == addrs["td_va"]
    assert col.chd_va == addrs["chd_va"]
    assert col.bca_va == addrs["bca_va"]
    assert col.type_name == ".?AVValidClass@@"
    assert col.num_base_classes == 1
    assert col.vtable_slot0_va == addrs["vtable_slot0_va"]

    # Standard IAT imports (named + ordinal) and delay imports
    assert len(info.imports) == 2
    assert info.imports[0].iat_slot_va == addrs["iat_named_va"]
    assert info.imports[0].dll_name == "KERNEL32.dll"
    assert info.imports[0].import_name == "CreateFileA"
    assert info.imports[0].ordinal is None
    assert info.imports[1].iat_slot_va == addrs["iat_ordinal_va"]
    assert info.imports[1].import_name is None
    assert info.imports[1].ordinal == 42
    assert info.delay_import_count == 1

    # Additive census summary & check_binaries.inspect_pe32 integration
    census = pe32_mod.pe32_census_summary(info)
    assert census["exec_roots"] == 3
    assert census["non_exec_exports"] == 1
    assert census["out_of_section_relocs"] == 1
    assert census["rtti_valid_cols"] == 1
    assert census["rtti_slot0_count"] == 1
    assert census["iat_import_count"] == 2
    assert census["delay_import_count"] == 1

    report = check_binaries.inspect_pe32(dll_path)
    assert report["reloc_highlow_total"] == 9
    assert report["reloc_data_rdata_to_text_unique_vas"] == 1
    assert report["rtti_complete_object_locators"] == 1
    assert report["rtti_backed_vtable_headers"] == 1
    assert report["pe32_census"] == census

    # check_analyze delegates PE32 section and reloc parsing to _pe32
    sec_infos = check_analyze._extract_binary_sections(
        BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32], dll_path
    )
    assert [s.name for s in sec_infos] == [".code", ".ro", ".rw", ".reloc"]
    assert check_analyze._parse_pe32_reloc_code_targets(dll_path) == {addrs["vtable_slot0_va"]}


class _FakeAddr:
    def __init__(self, offset: int) -> None:
        self._offset = offset

    def getOffset(self) -> int:
        return self._offset

    def isMemoryAddress(self) -> bool:
        return True


class _FakeRange:
    def __init__(self, start: int, end_incl: int) -> None:
        self._start = _FakeAddr(start)
        self._end = _FakeAddr(end_incl)

    def getMinAddress(self) -> _FakeAddr:
        return self._start

    def getMaxAddress(self) -> _FakeAddr:
        return self._end


class _FakeBody:
    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        self._ranges = [_FakeRange(lo, hi - 1) for lo, hi in ranges]

    def getAddressRanges(self) -> list[_FakeRange]:
        return self._ranges


class _FakeFunction:
    def __init__(self, entry: int, name: str, ranges: list[tuple[int, int]]) -> None:
        self._entry = _FakeAddr(entry)
        self._name = name
        self._ranges = ranges
        self._body = _FakeBody(ranges)

    def isExternal(self) -> bool:
        return False

    def getEntryPoint(self) -> _FakeAddr:
        return self._entry

    def getName(self) -> str:
        return self._name

    def getBody(self) -> _FakeBody:
        return self._body

    def contains(self, va: int) -> bool:
        return any(lo <= va < hi for lo, hi in self._ranges)


class _FakeInstruction:
    def __init__(self, va: int, raw: bytes) -> None:
        self._va = _FakeAddr(va)
        self._raw = raw

    def getMinAddress(self) -> _FakeAddr:
        return self._va

    def getBytes(self) -> bytes:
        return self._raw

    def getLength(self) -> int:
        return len(self._raw)


class _FakeAddrSpace:
    def getAddress(self, offset: int) -> _FakeAddr:
        return _FakeAddr(offset)


class _FakeAddrFactory:
    def getDefaultAddressSpace(self) -> _FakeAddrSpace:
        return _FakeAddrSpace()


class _FakeFunctionManager:
    def __init__(self, funcs: list[_FakeFunction]) -> None:
        self._funcs = funcs

    def getFunctions(self, _forward: bool) -> list[_FakeFunction]:
        return self._funcs

    def getFunctionContaining(self, addr: _FakeAddr) -> _FakeFunction | None:
        va = addr.getOffset()
        for fn in self._funcs:
            if fn.contains(va):
                return fn
        return None


class _FakeListing:
    def __init__(self, insns: list[_FakeInstruction]) -> None:
        self._insns = insns
        self._by_va = {i.getMinAddress().getOffset(): i for i in insns}

    def getInstructions(self, _forward: bool) -> list[_FakeInstruction]:
        return self._insns

    def getInstructionAt(self, addr: _FakeAddr) -> _FakeInstruction | None:
        return self._by_va.get(addr.getOffset())


class _FakeMemory:
    def __init__(self, base_va: int, data: bytes) -> None:
        self._base = base_va
        self._data = data

    def getBytes(self, addr: _FakeAddr, buf: bytearray) -> bytes:
        off = addr.getOffset() - self._base
        chunk = self._data[off : off + len(buf)]
        buf[: len(chunk)] = chunk
        return chunk


class _FakeProgram:
    def __init__(
        self,
        funcs: list[_FakeFunction],
        insns: list[_FakeInstruction],
        base_va: int,
        data: bytes,
    ) -> None:
        self._fm = _FakeFunctionManager(funcs)
        self._listing = _FakeListing(insns)
        self._mem = _FakeMemory(base_va, data)
        self._af = _FakeAddrFactory()

    def getFunctionManager(self) -> _FakeFunctionManager:
        return self._fm

    def getListing(self) -> _FakeListing:
        return self._listing

    def getMemory(self) -> _FakeMemory:
        return self._mem

    def getAddressFactory(self) -> _FakeAddrFactory:
        return self._af


def test_pe32_direct_branch_closure_valid_call_plus_5_and_failures() -> None:
    check_analyze = _load_tool_module("check_analyze")
    base = 0x10001000
    # Valid layout:
    # 0x10001000: call $+5 (e8 00 00 00 00)  -> exempted PIC thunk
    # 0x10001005: call 0x10001020 (e8 16 00 00 00) -> valid fn entry
    # 0x1000100a: je   0x1000100e (74 02)          -> defined insn in fn
    # 0x1000100c: jmp  0x10001020 (eb 12)          -> defined insn in fn
    # 0x1000100e: ret             (c3)
    # 0x10001020: ret             (c3)
    valid_insns = [
        _FakeInstruction(base + 0x00, b"\xe8\x00\x00\x00\x00"),
        _FakeInstruction(base + 0x05, b"\xe8\x16\x00\x00\x00"),
        _FakeInstruction(base + 0x0A, b"\x74\x02"),
        _FakeInstruction(base + 0x0C, b"\xeb\x12"),
        _FakeInstruction(base + 0x0E, b"\xc3"),
        _FakeInstruction(base + 0x20, b"\xc3"),
    ]
    valid_funcs = [
        _FakeFunction(base + 0x00, "caller", [(base + 0x00, base + 0x0F)]),
        _FakeFunction(base + 0x20, "callee", [(base + 0x20, base + 0x21)]),
    ]
    valid_prog = _FakeProgram(valid_funcs, valid_insns, base, b"\x00" * 0x40)
    assert check_analyze._check_pe32_direct_branch_closure(valid_prog) == []

    # Invalid layout:
    # 0x10001000: call 0x10001030 (not a function entry)
    # 0x10001005: jmp  0x10001040 (not a defined instruction / outside function)
    bad_insns = [
        _FakeInstruction(base + 0x00, b"\xe8\x2b\x00\x00\x00"),
        _FakeInstruction(base + 0x05, b"\xeb\x39"),
    ]
    bad_funcs = [_FakeFunction(base + 0x00, "broken", [(base + 0x00, base + 0x07)])]
    bad_prog = _FakeProgram(bad_funcs, bad_insns, base, b"\x00" * 0x50)
    failures = check_analyze._check_pe32_direct_branch_closure(bad_prog)
    assert len(failures) == 2
    assert "direct CALL" in failures[0]
    assert "0x10001030" in failures[0]
    assert "direct JMP/Jcc" in failures[1]
    assert "0x10001040" in failures[1]


def test_pe32_ret_imm16_boundary_consistency() -> None:
    check_analyze = _load_tool_module("check_analyze")
    base = 0x10001000
    # fn_single:   RET 8             (c2 08 00)             -> PASS
    # fn_zero_mix: RET; RET 8        (c3 c2 08 00)          -> PASS (0xC3 ignored)
    # fn_conflict: RET 4; RET 8      (c2 04 00 c2 08 00)    -> FAIL
    code = (
        b"\xc2\x08\x00"  # +0x00..0x03
        b"\xc3\xc2\x08\x00"  # +0x03..0x07
        b"\xc2\x04\x00\xc2\x08\x00"  # +0x07..0x0D
    )
    ok_prog = _FakeProgram(
        [
            _FakeFunction(base + 0x00, "fn_single", [(base + 0x00, base + 0x03)]),
            _FakeFunction(base + 0x03, "fn_zero_mix", [(base + 0x03, base + 0x07)]),
        ],
        [],
        base,
        code,
    )
    assert check_analyze._check_pe32_ret_imm16_boundary_consistency(ok_prog) == []

    bad_prog = _FakeProgram(
        [
            _FakeFunction(base + 0x00, "fn_single", [(base + 0x00, base + 0x03)]),
            _FakeFunction(base + 0x03, "fn_zero_mix", [(base + 0x03, base + 0x07)]),
            _FakeFunction(base + 0x07, "fn_conflict", [(base + 0x07, base + 0x0D)]),
        ],
        [],
        base,
        code,
    )
    failures = check_analyze._check_pe32_ret_imm16_boundary_consistency(bad_prog)
    assert len(failures) == 1
    assert "fn_conflict" in failures[0]
    assert "[4, 8]" in failures[0]


def test_check_extract_rejects_non_external_function_in_non_exec_section(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_extract = _load_tool_module("check_extract")
    check_fn = cast("_CheckExtractFn", check_extract.check_single_extract_db)
    ctx = WorkspaceContext.from_root(tmp_path)
    db_path = _seed_valid_extract_db(tmp_path)

    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "INSERT INTO sections "
            "(name, start_address, end_address, byte_size, is_read, is_write, "
            "is_exec, is_initialized) "
            "VALUES ('.data', ?, ?, 4096, 1, 1, 0, 1)",
            (0x10005000, 0x10005FFF),
        )
        conn.execute(
            "INSERT INTO functions "
            "(address, end_address, byte_size, name, namespace, signature, calling_convention, "
            "is_thunk, thunk_target_address, is_noreturn, is_variadic, is_default_name) "
            "VALUES (?, ?, 16, 'BAD_DATA_FN', 'Global', 'void BAD_DATA_FN()', "
            "'__cdecl', 0, NULL, 0, 0, 1)",
            (0x10005000, 0x1000500F),
        )
        conn.execute(
            "INSERT INTO pseudocode "
            "(function_address, status, c_code, error_message, line_count, decompile_ms) "
            "VALUES (?, 'ok', 'void BAD_DATA_FN() {}', NULL, 1, 1)",
            (0x10005000,),
        )
        conn.execute(
            "INSERT INTO pe_function_exits "
            "(function_address, ret_count, callee_pop_bytes, has_ret_zero, has_ret_imm16, "
            "has_tail_jump, has_int3_or_ud2) VALUES (?, 1, 0, 1, 0, 0, 0)",
            (0x10005000,),
        )
        conn.commit()

    passed = check_fn(ctx, db_path, BINARY_SPECS[BinaryName.ROME2_WINDOWS_32])
    out = capsys.readouterr().out
    assert passed is False
    assert "[FAIL] function_section_bounds" in out
    assert "non-exec or uninitialized sections" in out


def test_pe32_reloc_text_imm32_defined_checks_imm_and_ignores_mem_disp() -> None:
    check_analyze = _load_tool_module("check_analyze")
    base = 0x10001000
    # +0x00: push 0x10001020 (68 20 10 00 10)          -> IMMEDIATE32 callback target
    # +0x05: jmp [eax*4 + 0x10001030] (ff 24 85 ...)   -> MEMORY disp32 switch table (ignored)
    # +0x20: ret (c3)
    code = bytearray(b"\x90" * 0x40)
    code[0x00:0x05] = b"\x68" + (base + 0x20).to_bytes(4, "little")
    code[0x05:0x0C] = b"\xff\x24\x85" + (base + 0x30).to_bytes(4, "little")
    code[0x20:0x21] = b"\xc3"
    e2e_by_slot = {
        base + 0x01: base + 0x20,
        base + 0x08: base + 0x30,
    }
    sec_bytes = [(base, base + len(code), bytes(code))]

    class _AddrSet:
        def __init__(self, addrs: set[int] | None = None) -> None:
            self.addrs: set[int] = set(addrs or ())

        def clear(self) -> None:
            self.addrs.clear()

        def add(self, item: object) -> None:
            if isinstance(item, _AddrSet):
                self.addrs.update(item.addrs)
            elif hasattr(item, "getAddressRanges"):
                for r in item.getAddressRanges():  # type: ignore[union-attr]
                    self.addrs.update(
                        range(r.getMinAddress().getOffset(), r.getMaxAddress().getOffset() + 1)
                    )

        def intersectRange(self, lo: object, hi: object) -> _AddrSet:
            return _AddrSet(
                {a for a in self.addrs if lo.getOffset() <= a <= hi.getOffset()}  # type: ignore[union-attr]
            )

        def subtract(self, other: _AddrSet) -> _AddrSet:
            return _AddrSet(self.addrs - other.addrs)

    class _ImmProgram(_FakeProgram):
        def __init__(
            self,
            funcs: list[_FakeFunction],
            insns: list[_FakeInstruction],
            base_va: int,
            data: bytes,
        ) -> None:
            super().__init__(funcs, insns, base_va, data)
            self._imm_insns = insns

        def getAddressFactory(self) -> object:
            af = super().getAddressFactory()
            af.getAddressSet = lambda _lo, _hi: _AddrSet()  # type: ignore[attr-defined]
            return af

        def getMemory(self) -> object:
            mem = super().getMemory()
            mem.getLoadedAndInitializedAddressSet = lambda: _AddrSet(  # type: ignore[attr-defined]
                set(range(base, base + len(code)))
            )
            return mem

        def getListing(self) -> object:
            listing = super().getListing()
            listing.getInstructions = lambda aset, _fwd: [  # type: ignore[attr-defined]
                ins for ins in self._imm_insns if ins.getMinAddress().getOffset() in aset.addrs
            ]
            return listing

    ok_insns = [
        _FakeInstruction(base + 0x00, bytes(code[0x00:0x05])),
        _FakeInstruction(base + 0x05, bytes(code[0x05:0x0C])),
        _FakeInstruction(base + 0x20, b"\xc3"),
    ]
    ok_funcs = [
        _FakeFunction(base + 0x00, "caller", [(base + 0x00, base + 0x0C)]),
        _FakeFunction(base + 0x20, "cb", [(base + 0x20, base + 0x21)]),
    ]
    ok_prog = _ImmProgram(ok_funcs, ok_insns, base, bytes(code))
    assert (
        check_analyze._check_pe32_reloc_text_imm32_defined(
            ok_prog, e2e_by_slot, sec_bytes_map=sec_bytes
        )
        == []
    )

    bad_prog = _ImmProgram([ok_funcs[0]], ok_insns[:2], base, bytes(code))
    failures = check_analyze._check_pe32_reloc_text_imm32_defined(
        bad_prog, e2e_by_slot, sec_bytes_map=sec_bytes
    )
    assert len(failures) == 2
    assert "0x10001020" in failures[0]
    assert "0x10001030" not in failures[0]


def test_check_extract_halt_baddata_allows_truncated_jumptable_but_rejects_real(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_extract = _load_tool_module("check_extract")
    check_fn = cast("_CheckExtractFn", check_extract.check_single_extract_db)
    ctx = WorkspaceContext.from_root(tmp_path)
    db_path = _seed_valid_extract_db(tmp_path)

    # Verified upstream Ghidra negatively-biased 1-based jumptable truncation quirk passes.
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "UPDATE pseudocode SET c_code = ? WHERE function_address = ?",
            (
                "/* WARNING (jumptable): Sanity check requires truncation of jumptable */\n"
                "void FUN_10001000(void) { halt_baddata(); }",
                0x10001000,
            ),
        )
        conn.commit()
    assert check_fn(ctx, db_path, BINARY_SPECS[BinaryName.ROME2_WINDOWS_32]) is True
    capsys.readouterr()

    # Genuine halt_baddata without jumptable truncation still fails extract_health.
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "UPDATE pseudocode SET c_code = ? WHERE function_address = ?",
            ("void FUN_10001000(void) { halt_baddata(); }", 0x10001000),
        )
        conn.commit()
    assert check_fn(ctx, db_path, BINARY_SPECS[BinaryName.ROME2_WINDOWS_32]) is False
    out = capsys.readouterr().out
    assert "[FAIL] extract_health" in out
    assert "halt_baddata" in out


def test_check_extract_register_args_rejects_calls_that_lose_this(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_extract = _load_tool_module("check_extract")
    check_fn = cast("_CheckExtractFn", check_extract.check_single_extract_db)
    ctx = WorkspaceContext.from_root(tmp_path)
    db_path = _seed_valid_extract_db(tmp_path)
    callee = "bool __thiscall FUN_10001000(int param_1,int param_2)\n{\n  %s\n}\n"

    for call, expected in (
        ("return FUN_10001000(*(int *)(param_1 + 0x10),(int)FUN_10001000);", True),
        ("return FUN_10001000(0);", False),
    ):
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute("UPDATE pseudocode SET c_code = ?", (callee % call,))
            conn.commit()
        assert check_fn(ctx, db_path, BINARY_SPECS[BinaryName.ROME2_WINDOWS_32]) is expected
        assert ("[FAIL] pe32_register_args" in capsys.readouterr().out) is not expected


def test_check_extract_finds_functions_reading_memory_through_incoming_ecx() -> None:
    check_extract = _load_tool_module("check_extract")
    reads_this = check_extract._dereferences_incoming_ecx

    assert reads_this(b"\x8b\x41\x04\xc3", 0x10001000)  # mov eax,[ecx+4]
    assert not reads_this(b"\x8b\x4c\x24\x04\x8b\x01\xc3", 0x10001000)  # mov ecx,[esp+4]
    assert not reads_this(b"\x8d\x41\x04\xc3", 0x10001000)  # lea eax,[ecx+4]


def test_check_extract_dwarf_ghidra_roundtrip_catches_abi_and_vptr_bugs(
    tmp_path: Path,
) -> None:
    check_extract = _load_tool_module("check_extract")
    ctx = WorkspaceContext.from_root(tmp_path)
    staging = ctx.paths.extract_staging_db_path(BinaryName.ATTILA_LINUX_64)
    final = ctx.paths.extract_db_path(BinaryName.ATTILA_LINUX_64)
    init_extract_staging_db(staging, spec=BINARY_SPECS[BinaryName.ATTILA_LINUX_64])

    with ExtractStagingWriter(staging) as writer:
        writer.insert_sections_batch(
            [
                SectionRow(
                    ".text", Address(0x401000), Address(0x402000), 0x1000, True, False, True, True
                )
            ]
        )
        writer.insert_functions_batch(
            [
                FunctionRow(
                    Address(0x401000),
                    Address(0x401020),
                    32,
                    "create_object",
                    "SOUND_ENGINE",
                    "HANDLE * create_object(HANDLE * __ret, SOUND_ENGINE * this, uint flags)",
                    "__stdcall",
                    False,
                    None,
                    False,
                    False,
                    True,
                )
            ]
        )
        writer.insert_pseudocode_batch(
            [
                PseudocodeRow(
                    Address(0x401000),
                    DecompileStatus.OK,
                    "void create_object(void) { (*ship->_vptr_TOGGLE_OBJECT->enabled)(ship); }",
                    None,
                    1,
                    5,
                )
            ]
        )

    with closing(sqlite3.connect(staging)) as conn:
        conn.execute(
            "INSERT INTO dwarf_units (unit_id, name, comp_dir, producer, language) "
            "VALUES (1, 'a.cpp', '/src', 'clang', 4)"
        )
        conn.executemany(
            "INSERT INTO dwarf_types "
            "(type_id, kind, qualified_name, byte_size, target_type_id, is_declaration, "
            "is_non_trivial_for_calls, is_stl_stub, is_referenced, abi_class) "
            "VALUES (?, ?, ?, ?, ?, 0, ?, 0, 1, ?)",
            (
                (1, "class", "SOUND_ENGINE", 8, None, 1, "memory"),
                (2, "pointer", "SOUND_ENGINE *", 8, 1, 0, "int"),
                (3, "class", "EMPTY_BASE", 1, None, 0, "no_class"),
                (4, "class", "EMPTY_DERIVED", 1, None, 0, "no_class"),
                (5, "primitive", "unsigned int", 4, None, 0, "int"),
                (6, "class", "HANDLE", 8, None, 1, "memory"),
                (7, "class", "TOGGLE_OBJECT", 16, None, 1, "memory"),
                (8, "class", "SHIP", 64, None, 1, "memory"),
            ),
        )
        conn.executemany(
            "INSERT INTO dwarf_inheritance "
            "(inheritance_id, derived_type_id, base_type_id, byte_offset, is_virtual, "
            "is_empty_base, has_tail_padding_overlap) VALUES (?, ?, ?, ?, 0, 0, ?)",
            (
                (1, 4, 3, 0, 0),
                (2, 8, 7, 16, 1),
            ),
        )
        conn.execute(
            "INSERT INTO dwarf_members "
            "(member_id, parent_type_id, ordinal, name, member_type_id, byte_offset, byte_size, "
            "is_artificial, is_flattened_base_member, is_layout_conflict) "
            "VALUES (1, 8, 0, '_vptr$TOGGLE_OBJECT', 2, 16, 8, 1, 1, 0)"
        )
        conn.execute(
            "INSERT INTO dwarf_functions "
            "(function_id, unit_id, address, byte_size, linkage_name, qualified_name, "
            "containing_type_id, return_type_id, is_sret, has_object_pointer) "
            "VALUES (10, 1, ?, 32, '_ZN12SOUND_ENGINE13create_objectE13EMPTY_DERIVEDj', "
            "'SOUND_ENGINE::create_object', 1, 6, 1, 1)",
            (0x401000,),
        )
        conn.executemany(
            "INSERT INTO dwarf_parameters "
            "(function_id, ordinal, name, type_id, is_artificial, is_object_pointer, storage_kind) "
            "VALUES (?, ?, ?, ?, ?, ?, 'none')",
            (
                (10, 0, "this", 2, 1, 1),
                (10, 1, "tag", 4, 0, 0),
                (10, 2, "flags", 5, 0, 0),
            ),
        )
        conn.executemany(
            "INSERT INTO dwarf_vtable_entries "
            "(class_type_id, slot_index, method_name, function_id, target_address, "
            "is_pure_virtual) VALUES (?, ?, ?, ?, ?, 0)",
            (
                (1, 0, "create_object", 10, 0x401000),
                (7, 0, "enabled", None, None),
            ),
        )
        conn.commit()

    finalize_extract_staging_db(
        staging,
        final,
        meta=ExtractMeta(
            binary=BinaryName.ATTILA_LINUX_64,
            arch=BinaryArch.ELF64,
            pointer_size=8,
            binary_sha256="0" * 64,
            image_base=Address(0x400000),
            extracted_at="2026-12-08T00:00:00+00:00",
        ),
    )

    def _run_rule() -> list[str]:
        with closing(sqlite3.connect(f"{final.resolve().as_uri()}?mode=ro", uri=True)) as conn:
            rctx = check_extract.ExtractCheckContext(
                spec=BINARY_SPECS[BinaryName.ATTILA_LINUX_64],
                db_path=final,
                conn=conn,
                binary_path=None,
                tables=frozenset({"functions", "pseudocode", "dwarf_functions"}),
                has_extract=True,
            )
            return list(check_extract._rule_dwarf_ghidra_roundtrip(rctx))

    # Clean DB passes all 4 round-trip sub-checks.
    assert _run_rule() == []

    # Inject all 3 regressions and verify each is caught deterministically.
    with closing(sqlite3.connect(final)) as conn:
        conn.execute("UPDATE dwarf_types SET abi_class = 'int' WHERE type_id = 4")
        conn.execute(
            "UPDATE functions SET signature = ? WHERE address = ?",
            (
                "HANDLE * create_object("
                "HANDLE * __ret, SOUND_ENGINE * this, EMPTY_DERIVED tag, uint flags)",
                0x401000,
            ),
        )
        conn.execute(
            "UPDATE pseudocode SET c_code = ? WHERE function_address = ?",
            ("void create_object(void) { (*ship->_vptr_TOGGLE_OBJECT[2])(ship); }", 0x401000),
        )
        conn.commit()

    failures = _run_rule()
    assert any("missing abi_class='no_class'" in msg for msg in failures)
    assert any("untyped secondary _vptr_*[N](" in msg for msg in failures)

    # Verify arity mismatch when abi_class is right but Ghidra kept a phantom arg.
    with closing(sqlite3.connect(final)) as conn:
        conn.execute("UPDATE dwarf_types SET abi_class = 'no_class' WHERE type_id = 4")
        conn.commit()

    failures_arity = _run_rule()
    assert any("disagree on DWARF vs Ghidra signature arity" in msg for msg in failures_arity)
    assert any("vtable slots disagree on canonical arity" in msg for msg in failures_arity)
