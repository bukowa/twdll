"""Unit tests for `twdll.domain` DWARF models, staging paths, and exporter resolution."""

from __future__ import annotations

import json
import os
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from twdll.domain import (
    BINARY_SPECS,
    DWARF_EXPORTER_BUILD_REL_DIR,
    DWARF_EXPORTER_DIR_NAME,
    DWARF_EXPORTER_EXECUTABLES,
    BinaryName,
    DwarfGlobalRow,
    DwarfInjectionReport,
    DwarfPassName,
    DwarfUnitRow,
    ExtractTargetResult,
    FileSuffix,
    HostOS,
    PassStats,
    WorkspaceContext,
    is_analyze_meta_valid,
    is_extract_ghidra_meta_valid,
    read_analyze_timestamp,
    read_analyze_timestamp_raw,
    resolve_dwarf_exporter,
    to_dict,
)


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_extract_staging_db_path(tmp_path: Path, host_os: HostOS) -> None:
    ctx = replace(WorkspaceContext.from_root(tmp_path), host_os=host_os)
    staging = ctx.paths.extract_staging_db_path(BinaryName.ATTILA_LINUX_64)
    final = ctx.paths.extract_db_path(BinaryName.ATTILA_LINUX_64)

    assert staging.parent == ctx.paths.extract_dir
    assert staging.name == f"attila_linux_64{FileSuffix.SQLITE_STAGING.value}"
    assert final.name == f"attila_linux_64{FileSuffix.SQLITE.value}"
    assert staging != final


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_resolve_dwarf_exporter_prefers_newer_build(
    tmp_path: Path,
    host_os: HostOS,
) -> None:
    ctx = replace(WorkspaceContext.from_root(tmp_path), host_os=host_os)
    exe = DWARF_EXPORTER_EXECUTABLES[host_os]

    repo_bin = tmp_path.joinpath(*DWARF_EXPORTER_BUILD_REL_DIR, exe)
    repo_bin.parent.mkdir(parents=True, exist_ok=True)
    repo_bin.write_bytes(b"repo-bin")

    assert resolve_dwarf_exporter(ctx) == repo_bin

    tools_bin = ctx.paths.tools_dir / DWARF_EXPORTER_DIR_NAME / exe
    tools_bin.parent.mkdir(parents=True, exist_ok=True)
    tools_bin.write_bytes(b"tools-bin")

    os.utime(repo_bin, ns=(1_000_000_000, 1_000_000_000))
    os.utime(tools_bin, ns=(1_000_000_000, 1_000_000_000))
    assert resolve_dwarf_exporter(ctx) == repo_bin

    os.utime(tools_bin, ns=(2_000_000_000, 2_000_000_000))
    assert resolve_dwarf_exporter(ctx) == tools_bin

    os.utime(repo_bin, ns=(3_000_000_000, 3_000_000_000))
    assert resolve_dwarf_exporter(ctx) == repo_bin


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_resolve_dwarf_exporter_tools_only_fallback(
    tmp_path: Path,
    host_os: HostOS,
) -> None:
    ctx = replace(WorkspaceContext.from_root(tmp_path), host_os=host_os)
    exe = DWARF_EXPORTER_EXECUTABLES[host_os]
    tools_bin = ctx.paths.tools_dir / DWARF_EXPORTER_DIR_NAME / exe
    tools_bin.parent.mkdir(parents=True, exist_ok=True)
    tools_bin.write_bytes(b"tools-bin")
    assert resolve_dwarf_exporter(ctx) == tools_bin


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_resolve_dwarf_exporter_missing_raises_with_searched_paths(
    tmp_path: Path,
    host_os: HostOS,
) -> None:
    ctx = replace(WorkspaceContext.from_root(tmp_path), host_os=host_os)
    exe = DWARF_EXPORTER_EXECUTABLES[host_os]
    with pytest.raises(RuntimeError, match=exe):
        resolve_dwarf_exporter(ctx)


def test_dwarf_row_and_report_serialization() -> None:
    unit = DwarfUnitRow(
        unit_id=1,
        name="Source/UnityEmpireCampaign9.cpp",
        comp_dir="/build",
        producer="Ubuntu clang version 3.4.2",
        language=4,
    )
    assert to_dict(unit)["unit_id"] == 1

    global_row = DwarfGlobalRow(
        global_id=1,
        unit_id=1,
        address=0x57D0A0,
        linkage_name="_ZN17EMPIRE_APP_MODULE10s_instanceE",
        qualified_name="EMPIRE_APP_MODULE::s_instance",
        type_id=10,
        byte_size=8,
        is_static_member=True,
    )
    assert to_dict(global_row)["is_static_member"] is True

    p1 = PassStats(
        pass_name=DwarfPassName.PASS1_TYPES,
        counts=(("created", 12),),
        error_counts=(("enum_failed", 1),),
        sample_errors=("enum X: ValueError: bad",),
        duration_seconds=1.25,
    )
    p2 = PassStats(pass_name=DwarfPassName.PASS2_LAYOUTS)
    p3 = PassStats(pass_name=DwarfPassName.PASS3_SIGNATURES)
    p4 = PassStats(pass_name=DwarfPassName.PASS4_LOCALS)
    report = DwarfInjectionReport(pass1=p1, pass2=p2, pass3=p3, pass4=p4, total_errors=1)

    assert p1.to_dict() == {
        "pass_name": "pass1_types",
        "counts": {"created": 12},
        "error_counts": {"enum_failed": 1},
        "sample_errors": ["enum X: ValueError: bad"],
        "duration_seconds": 1.25,
    }
    assert report.to_dict()["total_errors"] == 1
    attr_name = "counts"
    with pytest.raises(FrozenInstanceError):
        setattr(p1, attr_name, ())


def test_has_dwarf_flag_and_analyze_meta_validation(tmp_path: Path) -> None:
    assert BINARY_SPECS[BinaryName.ATTILA_LINUX_64].has_dwarf is True
    assert BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32].has_dwarf is False
    assert BINARY_SPECS[BinaryName.ROME2_WINDOWS_32].has_dwarf is False
    assert BINARY_SPECS[BinaryName.TOB_WINDOWS_32].has_dwarf is False

    meta_path = tmp_path / "attila_linux_64.meta.json"
    assert not is_analyze_meta_valid(meta_path, BinaryName.ATTILA_LINUX_64, "sha1")
    meta_path.write_text(
        '{"binary": "attila_linux_64", "binary_sha256": "sha1"}\n',
        encoding="utf-8",
    )
    assert is_analyze_meta_valid(meta_path, BinaryName.ATTILA_LINUX_64, "sha1")
    assert not is_analyze_meta_valid(meta_path, BinaryName.ATTILA_LINUX_64, "sha2")
    assert not is_analyze_meta_valid(meta_path, BinaryName.ATTILA_WINDOWS_32, "sha1")

    res = ExtractTargetResult(
        binary=BinaryName.ATTILA_LINUX_64,
        db_path=tmp_path / "attila_linux_64.sqlite",
        functions_total=10,
        pseudocode_ok=9,
        pseudocode_error=1,
    )
    payload = to_dict(res)
    assert payload["binary"] == "attila_linux_64"
    assert payload["pseudocode_skipped"] == 0


def test_extract_ghidra_meta_and_timestamp_raw_validation(tmp_path: Path) -> None:
    ctx = WorkspaceContext.from_root(tmp_path)
    meta_path = ctx.paths.extract_ghidra_meta_path(BinaryName.ATTILA_LINUX_64)
    assert meta_path == ctx.paths.extract_dir / "attila_linux_64.meta.json"

    # Missing file
    assert read_analyze_timestamp_raw(meta_path) is None
    assert not is_extract_ghidra_meta_valid(meta_path, BinaryName.ATTILA_LINUX_64, "sha1")

    # Corrupt / non-dict JSON
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text("not json", encoding="utf-8")
    assert read_analyze_timestamp_raw(meta_path) is None
    assert not is_extract_ghidra_meta_valid(meta_path, BinaryName.ATTILA_LINUX_64, "sha1")

    meta_path.write_text("[]", encoding="utf-8")
    assert read_analyze_timestamp_raw(meta_path) is None
    assert not is_extract_ghidra_meta_valid(meta_path, BinaryName.ATTILA_LINUX_64, "sha1")

    # Valid JSON with whitespace
    meta_path.write_text(
        json.dumps(
            {
                "binary": "attila_linux_64",
                "binary_sha256": "sha1",
                "analyzed_at": "  2026-01-01T00:00:00+00:00  \n",
            }
        ),
        encoding="utf-8",
    )
    assert read_analyze_timestamp_raw(meta_path) == "2026-01-01T00:00:00+00:00"

    # Valid without expected_analyzed_at (e.g. pulled archive without analyze cache)
    assert is_extract_ghidra_meta_valid(meta_path, BinaryName.ATTILA_LINUX_64, "sha1")
    assert not is_extract_ghidra_meta_valid(meta_path, BinaryName.ATTILA_LINUX_64, "sha2")
    assert not is_extract_ghidra_meta_valid(meta_path, BinaryName.ATTILA_WINDOWS_32, "sha1")

    # Valid with matching expected_analyzed_at (whitespace tolerant)
    assert is_extract_ghidra_meta_valid(
        meta_path,
        BinaryName.ATTILA_LINUX_64,
        "sha1",
        expected_analyzed_at="2026-01-01T00:00:00+00:00",
    )
    assert is_extract_ghidra_meta_valid(
        meta_path,
        BinaryName.ATTILA_LINUX_64,
        "sha1",
        expected_analyzed_at="  2026-01-01T00:00:00+00:00  ",
    )
    # Stale timestamp invalidates
    assert not is_extract_ghidra_meta_valid(
        meta_path,
        BinaryName.ATTILA_LINUX_64,
        "sha1",
        expected_analyzed_at="2026-02-02T00:00:00+00:00",
    )


def test_ghidra_registries_cover_all_binaries() -> None:
    """Per-binary profile and pass registries must cover every `BinaryName`."""
    from twdll._ghidra import ANALYZE_PASSES, ANALYZER_PROFILES, ENRICH_PASSES, EXTRACT_PASSES

    expected = set(BinaryName)
    assert set(ANALYZER_PROFILES) == expected
    assert set(ANALYZE_PASSES) == expected
    assert set(ENRICH_PASSES) == expected
    assert set(EXTRACT_PASSES) == expected


def test_save_ghidra_projects_config_and_extract_paths(tmp_path: Path) -> None:
    ctx = WorkspaceContext.from_root(tmp_path)
    assert ctx.config.save_ghidra_projects is False
    assert ctx.paths.extract_ghidra_gpr_path(BinaryName.ATTILA_LINUX_64) == (
        ctx.paths.extract_dir / "attila_linux_64.gpr"
    )
    assert ctx.paths.extract_ghidra_rep_dir(BinaryName.ATTILA_LINUX_64) == (
        ctx.paths.extract_dir / "attila_linux_64.rep"
    )

    ctx.paths.config_file.write_text(
        'targets = ["attila_windows_32"]\nsave_ghidra_projects = true\n',
        encoding="utf-8",
    )
    assert WorkspaceContext.from_root(tmp_path).config.save_ghidra_projects is True

    ctx.paths.config_file.write_text(
        'targets = ["attila_windows_32"]\nsave_ghidra_projects = "yes"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="save_ghidra_projects"):
        WorkspaceContext.from_root(tmp_path)


def test_extract_report_path(tmp_path: Path) -> None:
    ctx = WorkspaceContext.from_root(tmp_path)
    report = ctx.paths.extract_report_path(BinaryName.ATTILA_WINDOWS_32)
    assert report.parent == ctx.paths.extract_dir
    assert report.name == f"attila_windows_32{FileSuffix.REPORT_JSON.value}"


def test_read_analyze_timestamp_valid_and_invalid_cases(tmp_path: Path) -> None:
    meta = tmp_path / "attila_windows_32.meta.json"
    assert read_analyze_timestamp(meta) is None

    meta.write_text("{corrupt", encoding="utf-8")
    assert read_analyze_timestamp(meta) is None

    meta.write_text('["not-a-dict"]', encoding="utf-8")
    assert read_analyze_timestamp(meta) is None

    meta.write_text(json.dumps({"binary": "attila_windows_32"}), encoding="utf-8")
    assert read_analyze_timestamp(meta) is None

    meta.write_text(json.dumps({"analyzed_at": 12345}), encoding="utf-8")
    assert read_analyze_timestamp(meta) is None

    meta.write_text(json.dumps({"analyzed_at": "   "}), encoding="utf-8")
    assert read_analyze_timestamp(meta) is None

    meta.write_text(json.dumps({"analyzed_at": "not-a-timestamp"}), encoding="utf-8")
    assert read_analyze_timestamp(meta) is None

    meta.write_text(json.dumps({"analyzed_at": "2026-12-07T10:00:00+02:00"}), encoding="utf-8")
    assert read_analyze_timestamp(meta) == datetime(2026, 12, 7, 8, 0, 0, tzinfo=UTC)

    meta.write_text(json.dumps({"analyzed_at": "2026-12-07T08:00:00"}), encoding="utf-8")
    assert read_analyze_timestamp(meta) == datetime(2026, 12, 7, 8, 0, 0, tzinfo=UTC)


def test_provenance_helpers_and_ghidra_version_matching(tmp_path: Path) -> None:
    from twdll.domain import (
        format_provenance_warning,
        read_ghidra_version,
        read_meta_provenance,
        read_twdll_rev,
        write_json_atomic,
    )

    ghidra_dir = tmp_path / "ghidra_12.2_PUBLIC"
    ghidra_dir.mkdir()
    assert read_ghidra_version(ghidra_dir) == "ghidra_12.2_PUBLIC"

    props = ghidra_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True)
    props.write_text(
        "# comment\napplication.version=12.2\napplication.release.name=PUBLIC\n",
        encoding="utf-8",
    )
    assert read_ghidra_version(ghidra_dir) == "12.2_PUBLIC"

    props.write_text("application.version=12.3\n", encoding="utf-8")
    assert read_ghidra_version(ghidra_dir) == "12.3"

    # Outside a git repo, read_twdll_rev returns None without error.
    assert read_twdll_rev(tmp_path) is None

    # Provenance warnings cover missing, changed, dirty, and matching states.
    assert format_provenance_warning(None, "abcdef1234567890") is not None
    assert (
        format_provenance_warning(None, "abcdef1234567890", recorded_ghidra_version="12.2_PUBLIC")
        is not None
    )
    changed = format_provenance_warning("111111111111aaaa", "222222222222bbbb-dirty")
    assert changed is not None
    assert "111111111111 -> 222222222222-dirty" in changed
    assert format_provenance_warning("abcdef1234567890", "abcdef1234567890") is None

    # Atomic JSON write + ghidra_version mismatch invalidates meta checks.
    meta_path = tmp_path / "attila_linux_64.meta.json"
    write_json_atomic(
        meta_path,
        {
            "binary": "attila_linux_64",
            "binary_sha256": "sha1",
            "analyzed_at": "2026-12-09T00:00:00+00:00",
            "ghidra_version": "12.2_PUBLIC",
            "twdll_rev": "abcdef123456",
        },
    )
    assert read_meta_provenance(meta_path) == ("12.2_PUBLIC", "abcdef123456")
    assert is_analyze_meta_valid(
        meta_path, BinaryName.ATTILA_LINUX_64, "sha1", expected_ghidra_version="12.2_PUBLIC"
    )
    assert not is_analyze_meta_valid(
        meta_path, BinaryName.ATTILA_LINUX_64, "sha1", expected_ghidra_version="12.3_PUBLIC"
    )
    assert is_extract_ghidra_meta_valid(
        meta_path,
        BinaryName.ATTILA_LINUX_64,
        "sha1",
        expected_analyzed_at="2026-12-09T00:00:00+00:00",
        expected_ghidra_version="12.2_PUBLIC",
    )
    assert not is_extract_ghidra_meta_valid(
        meta_path,
        BinaryName.ATTILA_LINUX_64,
        "sha1",
        expected_analyzed_at="2026-12-09T00:00:00+00:00",
        expected_ghidra_version="12.3_PUBLIC",
    )
