"""Isolated unit tests for `tools/check_*.py`."""

from __future__ import annotations

import importlib.util
import sqlite3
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
    PseudocodeRow,
    SectionRow,
    WorkspaceContext,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_TOOLS_DIR = _REPO_ROOT / "tools"

_CheckExtractFn = Callable[[WorkspaceContext, Path, BinarySpec | None], bool]
_RunCheckBinariesFn = Callable[[Path, Sequence[str]], int]
_RunCheckAnalyzeFn = Callable[[Path, Sequence[str]], int]
_RunCheckDocsFn = Callable[[Path, Sequence[str]], int]


def _load_tool_module(module_name: str) -> ModuleType:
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
    init_extract_staging_db(staging_path, include_dwarf=False)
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


def _seed_valid_docs_layout(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (tmp_path / "PLAN.md").write_text(
        "# Plan\n\n- [ ] **[A1]** Open task\n\nSee [derive](docs/plans/derive.md).\n",
        encoding="utf-8",
    )
    plans_dir = tmp_path / "docs" / "plans"
    plans_dir.mkdir(parents=True, exist_ok=True)
    (plans_dir / "derive.md").write_text(
        "# Derive\n\n- **Status:** Shelved\n- [ ] Open item\n",
        encoding="utf-8",
    )
    for binary in BinaryName:
        analysis_path = tmp_path / "docs" / "re" / binary.value / "analysis.md"
        analysis_path.parent.mkdir(parents=True, exist_ok=True)
        analysis_path.write_text(f"# {binary.value}\n", encoding="utf-8")
    rules_dir = tmp_path / ".agents" / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    (rules_dir / "bukdevice.md").write_text(
        "```powershell\ntry { [void](Add-Type -MemberDefinition $s) } catch {}\n```\n",
        encoding="utf-8",
    )


def test_check_docs_passes_valid_repo_layout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_docs = _load_tool_module("check_docs")
    run_fn = cast("_RunCheckDocsFn", check_docs.run_check_docs)
    _seed_valid_docs_layout(tmp_path)

    rc = run_fn(tmp_path, ())
    out = capsys.readouterr().out

    assert rc == 0
    assert "[PASS] no_completed_plan_items" in out
    assert "[PASS] link_and_plan_integrity" in out
    assert "[PASS] re_binary_coverage" in out


def test_check_docs_rejects_completed_checkbox_orphan_plan_and_broken_link(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    check_docs = _load_tool_module("check_docs")
    run_fn = cast("_RunCheckDocsFn", check_docs.run_check_docs)
    _seed_valid_docs_layout(tmp_path)

    (tmp_path / "PLAN.md").write_text(
        "# Plan\n\n- [x] **[A0]** Done item\n\nSee [derive](docs/plans/derive.md) "
        "and [missing](nope.md).\n",
        encoding="utf-8",
    )
    (tmp_path / "docs" / "plans" / "orphan.md").write_text("# Orphan\n", encoding="utf-8")

    rc = run_fn(tmp_path, ())
    out = capsys.readouterr().out

    assert rc == 1
    assert "[FAIL] no_completed_plan_items" in out
    assert "[FAIL] link_and_plan_integrity" in out
    assert "orphan.md" in out
    assert "nope.md" in out
    assert "[PASS] re_binary_coverage" in out
