"""Offline unit tests for `twdll.extract` and `twdll extract` CLI command."""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections import Counter
from collections.abc import Generator
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import twdll.extract as extract_mod
from twdll.cli import app
from twdll.database import ExtractStagingWriter, list_sqlite_tables
from twdll.domain import (
    DWARF_EXPORTER_BUILD_REL_DIR,
    DWARF_EXPORTER_EXECUTABLES,
    Address,
    BinaryName,
    DecompileStatus,
    DwarfPassName,
    ExtractPassName,
    FunctionRow,
    HostOS,
    PassStats,
    ProgressCallback,
    PseudocodeRow,
    SectionRow,
    StringEncoding,
    StringRow,
    SymbolKind,
    SymbolRow,
    ToolchainConfig,
    WorkspaceConfig,
    WorkspaceContext,
    XrefKind,
    XrefRow,
    compute_file_sha256,
    noop_progress,
)


def _make_ctx(
    tmp_path: Path,
    *,
    host_os: HostOS = HostOS.LINUX,
) -> WorkspaceContext:
    ghidra_dir = tmp_path / "opt_ghidra"
    java_home = tmp_path / "opt_jdk"
    ghidra_dir.mkdir(parents=True, exist_ok=True)
    java_home.mkdir(parents=True, exist_ok=True)
    config = WorkspaceConfig(
        targets=(BinaryName.ATTILA_WINDOWS_32,),
        toolchain=ToolchainConfig(ghidra_dir=ghidra_dir, java_home=java_home),
    )
    return replace(WorkspaceContext.from_root(tmp_path), host_os=host_os, config=config)


def _stage_analyzed_binary(
    ctx: WorkspaceContext,
    binary: BinaryName,
    *,
    analyzed_at: str = "2026-01-01T00:00:00+00:00",
) -> str:
    staged = ctx.paths.staged_binary_path(binary)
    staged.parent.mkdir(parents=True, exist_ok=True)
    staged.write_bytes(f"binary-{binary.value}".encode())
    sha = compute_file_sha256(staged)
    assert sha is not None

    gpr = ctx.paths.ghidra_gpr_path(binary)
    rep = ctx.paths.ghidra_rep_dir(binary)
    meta = ctx.paths.analyze_meta_path(binary)
    gpr.parent.mkdir(parents=True, exist_ok=True)
    gpr.write_text("gpr", encoding="utf-8")
    rep.mkdir(parents=True, exist_ok=True)
    meta.write_text(
        json.dumps(
            {
                "binary": binary.value,
                "binary_sha256": sha,
                "analyzed_at": analyzed_at,
            }
        ),
        encoding="utf-8",
    )
    return sha


def _stage_fake_dwarf_exporter(ctx: WorkspaceContext) -> Path:
    exe = DWARF_EXPORTER_EXECUTABLES[ctx.host_os]
    bin_path = ctx.root.joinpath(*DWARF_EXPORTER_BUILD_REL_DIR, exe)
    bin_path.parent.mkdir(parents=True, exist_ok=True)
    bin_path.write_bytes(b"fake-exporter")
    return bin_path


class _FakeProgram:
    def __init__(self, image_base: int = 0x400000, pointer_size: int = 4) -> None:
        self._image_base = image_base
        self._pointer_size = pointer_size

    def getImageBase(self) -> Any:
        base = self._image_base

        class _Addr:
            def getOffset(self) -> int:
                return base

        return _Addr()

    def getDefaultPointerSize(self) -> int:
        return self._pointer_size


def _fake_core_tables_pass(
    _prog: Any,
    writer: ExtractStagingWriter,
    _ctx: WorkspaceContext,
    *,
    prefix: str = "",
    on_progress: ProgressCallback = noop_progress,
    **_kwargs: Any,
) -> PassStats:
    _ = (prefix, on_progress)
    writer.insert_sections_batch(
        [SectionRow(".text", Address(0x401000), Address(0x402000), 0x1000, True, False, True, True)]
    )
    writer.insert_functions_batch(
        [
            FunctionRow(
                Address(0x401000),
                Address(0x401020),
                0x20,
                "update",
                "UNIT",
                "void update(void)",
                "default",
                False,
                None,
                False,
                False,
                False,
            )
        ]
    )
    writer.insert_symbols_batch(
        [SymbolRow(Address(0x401000), "update", "UNIT", SymbolKind.FUNCTION, True, False, None)]
    )
    writer.insert_strings_batch(
        [StringRow(Address(0x405000), "ok", StringEncoding.ASCII, 2, ".rdata")]
    )
    writer.insert_xrefs_batch(
        [XrefRow(Address(0x401004), Address(0x405000), XrefKind.DATA_OFFSET, Address(0x401000))]
    )
    return PassStats(ExtractPassName.CORE_TABLES, counts=(("functions", 1),))


def _make_fake_core_tables_pass(functions: int) -> Any:
    """Write the row of `_fake_core_tables_pass` and `functions - 1` more of four bytes each."""

    def _run_core_tables(prog: Any, writer: ExtractStagingWriter, *args: Any, **kwargs: Any) -> Any:
        stats = _fake_core_tables_pass(prog, writer, *args, **kwargs)
        starts = [0x401020 + 4 * i for i in range(functions - 1)]
        writer.insert_functions_batch(
            [
                FunctionRow(
                    Address(start),
                    Address(start + 4),
                    4,
                    f"FUN_{start:08x}",
                    "",
                    "undefined FUN(void)",
                    "unknown",
                    False,
                    None,
                    False,
                    False,
                    False,
                )
                for start in starts
            ]
        )
        return replace(stats, counts=(("functions", functions),))

    return _run_core_tables


def _make_fake_pseudocode_pass(status: DecompileStatus, affected: int | None = None) -> Any:
    """Give `status` to `affected` functions, by default to all. The others get a text."""

    def _run_pseudocode(
        _prog: Any,
        writer: ExtractStagingWriter,
        _ctx: WorkspaceContext,
        *,
        prefix: str = "",
        on_progress: ProgressCallback = noop_progress,
        **_kwargs: Any,
    ) -> PassStats:
        _ = (prefix, on_progress)
        addrs = writer.load_function_addresses()
        statuses = [
            status if affected is None or i < affected else DecompileStatus.OK
            for i in range(len(addrs))
        ]
        writer.insert_pseudocode_batch(
            [
                PseudocodeRow(a, s, "void update(void) {}", None, 1, 5)
                if s is DecompileStatus.OK
                else PseudocodeRow(a, s, None, "failed", 0, 5)
                for a, s in zip(addrs, statuses, strict=True)
            ]
        )
        found = Counter(statuses)
        return PassStats(
            ExtractPassName.PSEUDOCODE,
            counts=(
                ("functions_total", len(addrs)),
                *((s.value, found[s]) for s in DecompileStatus),
            ),
        )

    return _run_pseudocode


def _make_fake_subprocess_run(dwarf_func_addr: int | None) -> Any:
    def _run(cmd: list[str], *, check: bool = True) -> None:
        _ = check
        if dwarf_func_addr is None:
            return
        with closing(sqlite3.connect(Path(cmd[2]))) as conn:
            conn.execute(
                "INSERT INTO dwarf_units (unit_id, name, comp_dir, producer, language) "
                "VALUES (1, 'unit.cpp', '/build', 'clang 3.4.2', 4)"
            )
            conn.execute(
                "INSERT INTO dwarf_functions "
                "(function_id, unit_id, address, qualified_name, is_declaration) "
                "VALUES (1, 1, ?, 'UNIT::update', 0)",
                (dwarf_func_addr,),
            )
            conn.commit()

    return _run


def _fake_collect_addrs(_prog: Any) -> tuple[Address, ...]:
    return (Address(0x401000),)


def _fake_noop_enrich(name: DwarfPassName) -> Any:
    def _fn(_prog: Any, _db: Path) -> PassStats:
        return PassStats(name)

    return _fn


def _install_extract_fakes(
    monkeypatch: pytest.MonkeyPatch,
    *,
    image_base: int = 0x400000,
    pointer_size: int = 4,
    pseudocode_status: DecompileStatus = DecompileStatus.OK,
    functions: int = 1,
    affected: int | None = None,
    dwarf_func_addr: int | None = 0x401000,
) -> dict[str, int]:
    calls = {"start": 0, "dwarf_passes": 0, "save_to": 0, "launch": 0}

    def _fake_start(_ctx: WorkspaceContext, *, redirect_stdout: bool = False) -> Path:
        _ = redirect_stdout
        calls["start"] += 1
        return Path("/fake/ghidra")

    @contextmanager
    def _fake_open_copy(
        _gpr: Path,
        _rep: Path,
        _name: str,
        _host_os: HostOS,
        *,
        save_to: tuple[Path, Path] | None = None,
        save_comment: str = "twdll enriched analysis",
    ) -> Generator[_FakeProgram]:
        _ = save_comment
        yield _FakeProgram(image_base=image_base, pointer_size=pointer_size)
        if save_to is not None:
            calls["save_to"] += 1
            dst_gpr, dst_rep = save_to
            dst_gpr.parent.mkdir(parents=True, exist_ok=True)
            dst_gpr.write_text("enriched-gpr", encoding="utf-8")
            dst_rep.mkdir(parents=True, exist_ok=True)

    def _fake_launch(_ctx: WorkspaceContext, gpr_path: Path) -> Path:
        calls["launch"] += 1
        return gpr_path

    def _fake_enrich_p1(_prog: Any, _db: Path) -> PassStats:
        calls["dwarf_passes"] += 1
        return PassStats(DwarfPassName.PASS1_TYPES)

    extract_tuple = (
        _make_fake_core_tables_pass(functions),
        _make_fake_pseudocode_pass(pseudocode_status, affected),
    )
    monkeypatch.setattr(extract_mod, "start_ghidra", _fake_start)
    monkeypatch.setattr(extract_mod, "open_ghidra_program_copy", _fake_open_copy)
    monkeypatch.setattr(extract_mod, "launch_ghidra_gui", _fake_launch)
    monkeypatch.setattr(extract_mod, "collect_program_function_addresses", _fake_collect_addrs)
    monkeypatch.setattr(
        extract_mod,
        "ENRICH_PASSES",
        {
            BinaryName.ATTILA_LINUX_64: (
                _fake_enrich_p1,
                _fake_noop_enrich(DwarfPassName.PASS2_LAYOUTS),
                _fake_noop_enrich(DwarfPassName.PASS3_SIGNATURES),
                _fake_noop_enrich(DwarfPassName.PASS4_LOCALS),
            ),
            BinaryName.ATTILA_WINDOWS_32: (),
            BinaryName.ROME2_WINDOWS_32: (),
            BinaryName.TOB_WINDOWS_32: (),
        },
    )
    monkeypatch.setattr(
        extract_mod,
        "EXTRACT_PASSES",
        dict.fromkeys(BinaryName, extract_tuple),
    )
    monkeypatch.setattr(extract_mod.subprocess, "run", _make_fake_subprocess_run(dwarf_func_addr))
    return calls


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_extract_pe32_skip_and_force(
    tmp_path: Path,
    host_os: HostOS,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path, host_os=host_os)
    _stage_analyzed_binary(ctx, BinaryName.ATTILA_WINDOWS_32)
    calls = _install_extract_fakes(monkeypatch)

    first = extract_mod.extract(ctx, (BinaryName.ATTILA_WINDOWS_32,))
    assert len(first.targets) == 1
    t = first.targets[0]
    assert t.skipped is False
    assert t.functions_total == 1
    assert t.pseudocode_ok == 1
    assert t.db_path.name == "attila_windows_32.sqlite"
    assert list_sqlite_tables(t.db_path) == (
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

    second = extract_mod.extract(ctx, (BinaryName.ATTILA_WINDOWS_32,))
    assert second.targets[0].skipped is True
    assert calls["start"] == 1

    forced = extract_mod.extract(ctx, (BinaryName.ATTILA_WINDOWS_32,), force=True)
    assert forced.targets[0].skipped is False
    assert calls["start"] == 2


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_extract_elf64_runs_dwarf_and_overlap_guard(
    tmp_path: Path,
    host_os: HostOS,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path, host_os=host_os)
    _stage_analyzed_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _stage_fake_dwarf_exporter(ctx)
    calls = _install_extract_fakes(monkeypatch, pointer_size=8, dwarf_func_addr=0x401000)

    res = extract_mod.extract(ctx, (BinaryName.ATTILA_LINUX_64,))
    assert calls["dwarf_passes"] == 1
    db_path = res.targets[0].db_path
    assert "dwarf_functions" in list_sqlite_tables(db_path)
    with closing(sqlite3.connect(db_path)) as conn:
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
    assert "dwarf_injection_report" in meta

    calls_zero = _install_extract_fakes(monkeypatch, pointer_size=8, dwarf_func_addr=0x999999)
    with pytest.raises(RuntimeError, match="Zero address overlap"):
        extract_mod.extract(ctx, (BinaryName.ATTILA_LINUX_64,), force=True)
    assert calls_zero["dwarf_passes"] == 0


def test_extract_blocks_promotion_when_all_decompiles_fail(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    _stage_analyzed_binary(ctx, BinaryName.ATTILA_WINDOWS_32)
    _install_extract_fakes(monkeypatch, pseudocode_status=DecompileStatus.ERROR)

    with pytest.raises(RuntimeError, match="1 of 1 functions have no text"):
        extract_mod.extract(ctx, (BinaryName.ATTILA_WINDOWS_32,))
    assert not ctx.paths.extract_db_path(BinaryName.ATTILA_WINDOWS_32).exists()


@pytest.mark.parametrize("status", [DecompileStatus.ERROR, DecompileStatus.TIMEOUT])
def test_extract_keeps_an_earlier_db_when_too_many_functions_have_no_text(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    status: DecompileStatus,
) -> None:
    ctx = _make_ctx(tmp_path)
    binary = BinaryName.ATTILA_WINDOWS_32
    _stage_analyzed_binary(ctx, binary)
    db_path = ctx.paths.extract_db_path(binary)

    _install_extract_fakes(monkeypatch, pseudocode_status=status, functions=1000, affected=1)
    accepted = extract_mod.extract(ctx, (binary,)).targets[0]
    assert (accepted.functions_total, accepted.pseudocode_ok) == (1000, 999)
    earlier = db_path.read_bytes()

    _install_extract_fakes(monkeypatch, pseudocode_status=status, functions=1000, affected=2)
    with pytest.raises(RuntimeError, match=r"2 of 1000 functions have no text(.|\n)*2x failed"):
        extract_mod.extract(ctx, (binary,), force=True)
    assert db_path.read_bytes() == earlier


def test_cli_extract_json_and_error_handling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    _stage_analyzed_binary(ctx, BinaryName.ATTILA_WINDOWS_32)
    _install_extract_fakes(monkeypatch)
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()

    res = runner.invoke(
        app,
        [
            "--ghidra-dir",
            str(ctx.config.toolchain.ghidra_dir),
            "--java-home",
            str(ctx.config.toolchain.java_home),
            "extract",
            BinaryName.ATTILA_WINDOWS_32.value,
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert "decompiler" not in payload
    assert payload["targets"][0]["pseudocode_ok"] == 1

    bad = runner.invoke(
        app,
        [
            "--ghidra-dir",
            str(ctx.config.toolchain.ghidra_dir),
            "--java-home",
            str(ctx.config.toolchain.java_home),
            "extract",
            BinaryName.ROME2_WINDOWS_32.value,
        ],
    )
    assert bad.exit_code == 1
    assert "Error:" in bad.output


def test_extract_save_ghidra_project_from_config_and_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    _stage_analyzed_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _stage_fake_dwarf_exporter(ctx)
    calls = _install_extract_fakes(monkeypatch, pointer_size=8, dwarf_func_addr=0x401000)

    # Default config has save_ghidra_projects=False -> no enriched project saved.
    first = extract_mod.extract(ctx, (BinaryName.ATTILA_LINUX_64,))
    assert first.targets[0].ghidra_project_path is None
    assert calls["save_to"] == 0
    assert not ctx.paths.extract_ghidra_gpr_path(BinaryName.ATTILA_LINUX_64).exists()

    # Explicitly enabling save_ghidra_project on already-extracted DB builds only the Ghidra copy.
    second = extract_mod.extract(ctx, (BinaryName.ATTILA_LINUX_64,), save_ghidra_project=True)
    assert second.targets[0].skipped is True
    assert second.targets[0].ghidra_project_path == ctx.paths.extract_ghidra_gpr_path(
        BinaryName.ATTILA_LINUX_64
    )
    assert calls["save_to"] == 1
    assert calls["dwarf_passes"] == 2
    extract_meta = ctx.paths.extract_ghidra_meta_path(BinaryName.ATTILA_LINUX_64)
    assert extract_meta.exists()
    saved_meta = json.loads(extract_meta.read_text(encoding="utf-8"))
    assert saved_meta["binary"] == BinaryName.ATTILA_LINUX_64.value
    assert saved_meta["binary_sha256"] is not None
    assert saved_meta["analyzed_at"] == "2026-01-01T00:00:00+00:00"

    # Config save_ghidra_projects=True saves on forced extract; False override skips saving.
    ctx_save = replace(ctx, config=replace(ctx.config, save_ghidra_projects=True))
    forced = extract_mod.extract(ctx_save, (BinaryName.ATTILA_LINUX_64,), force=True)
    assert forced.targets[0].ghidra_project_path is not None
    assert calls["save_to"] == 2

    skipped_save = extract_mod.extract(
        ctx_save, (BinaryName.ATTILA_LINUX_64,), force=True, save_ghidra_project=False
    )
    assert skipped_save.targets[0].ghidra_project_path is None
    assert calls["save_to"] == 2


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_open_ghidra_builds_on_demand_and_launches(
    tmp_path: Path,
    host_os: HostOS,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path, host_os=host_os)
    _stage_analyzed_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _stage_fake_dwarf_exporter(ctx)
    calls = _install_extract_fakes(monkeypatch, pointer_size=8, dwarf_func_addr=0x401000)

    first = extract_mod.open_ghidra(ctx, BinaryName.ATTILA_LINUX_64)
    assert first.built is True
    assert first.project_path == ctx.paths.extract_ghidra_gpr_path(BinaryName.ATTILA_LINUX_64)
    assert calls["start"] == 1
    assert calls["dwarf_passes"] == 1
    assert calls["save_to"] == 1
    assert calls["launch"] == 1

    # Second open reuses existing enriched project without starting headless JVM.
    second = extract_mod.open_ghidra(ctx, BinaryName.ATTILA_LINUX_64)
    assert second.built is False
    assert calls["start"] == 1
    assert calls["launch"] == 2

    # Even if .twdll/analyze/ is completely deleted, enriched project opens without rebuilding.
    shutil.rmtree(ctx.paths.analyze_dir)
    third = extract_mod.open_ghidra(ctx, BinaryName.ATTILA_LINUX_64)
    assert third.built is False
    assert calls["start"] == 1
    assert calls["launch"] == 3

    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    cli_res = runner.invoke(
        app,
        [
            "--ghidra-dir",
            str(ctx.config.toolchain.ghidra_dir),
            "--java-home",
            str(ctx.config.toolchain.java_home),
            "open",
            BinaryName.ATTILA_LINUX_64.value,
            "--json",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    payload = json.loads(cli_res.stdout)
    assert payload["binary"] == BinaryName.ATTILA_LINUX_64.value
    assert payload["built"] is False


def test_pass4_inline_comments_use_post_comment_type(monkeypatch: pytest.MonkeyPatch) -> None:
    from twdll._ghidra.enrich_passes.dwarf_locals import _apply_inline_comments
    from twdll._ghidra.runtime import StatsCollector
    from twdll.domain import DwarfInlineRow

    recorded: list[tuple[str, str]] = []

    class _FakeCommentType:
        PRE = "PRE"
        POST = "POST"

    class _FakeCodeUnit:
        def setComment(self, ctype: str, text: str) -> None:
            recorded.append((ctype, text))

    class _FakeListing:
        def getCodeUnitAt(self, _addr: int) -> _FakeCodeUnit:
            return _FakeCodeUnit()

    class _FakeSpace:
        def getAddress(self, val: int) -> int:
            return val

    class _FakeAddrFactory:
        def getDefaultAddressSpace(self) -> _FakeSpace:
            return _FakeSpace()

    class _FakeProgram:
        def getListing(self) -> _FakeListing:
            return _FakeListing()

        def getAddressFactory(self) -> _FakeAddrFactory:
            return _FakeAddrFactory()

    monkeypatch.setattr(
        "twdll._ghidra.runtime.jclass",
        lambda _name: _FakeCommentType,
    )
    stats = StatsCollector(DwarfPassName.PASS4_LOCALS)
    inlines = (
        DwarfInlineRow(
            inline_id=1,
            caller_function_id=1,
            callee_function_id=2,
            callee_name="EMPIREBATTLE::UNIT::centre",
            start_address=0x401000,
            end_address=0x401010,
            call_file="/TW/Source/Unit.h",
            call_line=42,
        ),
    )
    _apply_inline_comments(_FakeProgram(), inlines, stats)
    assert recorded == [("POST", "inline EMPIREBATTLE::UNIT::centre @ /TW/Source/Unit.h:42")]


def test_resolve_gui_project_path_linux_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from twdll._ghidra import runtime as runtime_mod

    clean_gpr = tmp_path / "plain" / "attila_linux_64.gpr"
    clean_gpr.parent.mkdir(parents=True)
    clean_gpr.write_text("plain", encoding="utf-8")
    assert runtime_mod.resolve_gui_project_path(clean_gpr, HostOS.LINUX) == clean_gpr.resolve()

    dot_gpr = tmp_path / ".twdll" / "extract" / "attila_linux_64.gpr"
    dot_gpr.parent.mkdir(parents=True)
    dot_gpr.write_text("enriched", encoding="utf-8")
    link_root = tmp_path / "gui_links"
    monkeypatch.setattr(runtime_mod, "_dot_free_gui_link_root", lambda _os: link_root)

    first = runtime_mod.resolve_gui_project_path(dot_gpr, HostOS.LINUX)
    assert not any(part.startswith(".") for part in first.parts)
    assert first.parent.is_symlink()
    assert first.read_text(encoding="utf-8") == "enriched"

    # Idempotent reuse on second call.
    second = runtime_mod.resolve_gui_project_path(dot_gpr, HostOS.LINUX)
    assert second == first

    # Stale symlink pointing elsewhere is replaced cleanly.
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    first.parent.unlink()
    first.parent.symlink_to(other_dir, target_is_directory=True)
    refreshed = runtime_mod.resolve_gui_project_path(dot_gpr, HostOS.LINUX)
    assert refreshed == first
    assert refreshed.resolve() == dot_gpr.resolve()


def test_resolve_gui_project_path_windows_junction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess

    from twdll._ghidra import runtime as runtime_mod

    dot_gpr = tmp_path / ".twdll" / "extract" / "attila_linux_64.gpr"
    dot_gpr.parent.mkdir(parents=True)
    dot_gpr.write_text("enriched", encoding="utf-8")
    link_root = tmp_path / "win_links"
    monkeypatch.setattr(runtime_mod, "_dot_free_gui_link_root", lambda _os: link_root)

    cmds: list[list[str]] = []

    def _fake_run(
        cmd: list[str],
        *,
        capture_output: bool = False,
        text: bool = False,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        _ = capture_output, text, check
        cmds.append(cmd)
        Path(cmd[4]).symlink_to(Path(cmd[5]), target_is_directory=True)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(runtime_mod.subprocess, "run", _fake_run)
    launched = runtime_mod.resolve_gui_project_path(dot_gpr, HostOS.WINDOWS)
    assert not any(part.startswith(".") for part in launched.parts)
    assert len(cmds) == 1
    assert cmds[0][:4] == ["cmd.exe", "/c", "mklink", "/J"]
    assert Path(cmds[0][4]) == launched.parent
    assert Path(cmds[0][5]) == dot_gpr.parent.resolve()


def test_launch_ghidra_gui_passes_dot_free_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from twdll._ghidra import runtime as runtime_mod

    ctx = _make_ctx(tmp_path, host_os=HostOS.LINUX)
    ghidra_dir = ctx.config.toolchain.ghidra_dir
    assert ghidra_dir is not None
    launcher = ghidra_dir / "ghidraRun"
    launcher.write_text("#!/bin/sh\n", encoding="utf-8")
    gpr = ctx.paths.extract_ghidra_gpr_path(BinaryName.ATTILA_LINUX_64)
    gpr.parent.mkdir(parents=True, exist_ok=True)
    gpr.write_text("enriched", encoding="utf-8")

    link_root = tmp_path / "gui_links"
    monkeypatch.setattr(runtime_mod, "_dot_free_gui_link_root", lambda _os: link_root)
    popen_calls: list[tuple[list[str], dict[str, str]]] = []

    def _fake_popen(
        cmd: list[str],
        *,
        env: dict[str, str],
        start_new_session: bool = False,
    ) -> object:
        assert start_new_session is True
        popen_calls.append((cmd, env))
        return object()

    monkeypatch.setattr(runtime_mod.subprocess, "Popen", _fake_popen)
    used_launcher = runtime_mod.launch_ghidra_gui(ctx, gpr)
    assert used_launcher == launcher
    assert len(popen_calls) == 1
    launched_cmd, launched_env = popen_calls[0]
    assert launched_cmd[0] == str(launcher)
    launched_gpr = Path(launched_cmd[1])
    assert not any(part.startswith(".") for part in launched_gpr.parts)
    assert launched_gpr.resolve() == gpr.resolve()
    assert launched_env["JAVA_HOME"] == str(ctx.config.toolchain.java_home)
    assert launched_env["JAVA_HOME_OVERRIDE"] == str(ctx.config.toolchain.java_home)


def test_ghidra_temp_dir_windows_uses_inherited_mkdir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from twdll._ghidra import runtime as runtime_mod

    monkeypatch.setattr(runtime_mod.tempfile, "gettempdir", lambda: str(tmp_path))

    def _forbid_tempdir(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("TemporaryDirectory must not be used on Windows")

    monkeypatch.setattr(runtime_mod.tempfile, "TemporaryDirectory", _forbid_tempdir)

    with runtime_mod.ghidra_temp_dir(HostOS.WINDOWS) as created:
        assert created.is_dir()
        assert created.parent == tmp_path
        assert created.name.startswith("twdll_ghidra_")
        assert not any(part.startswith(".") for part in created.parts)
    assert not created.exists()


def test_extract_detects_stale_analyze_timestamp_and_blocks_truncated_runs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    sha = _stage_analyzed_binary(ctx, BinaryName.ATTILA_WINDOWS_32)
    meta_path = ctx.paths.analyze_meta_path(BinaryName.ATTILA_WINDOWS_32)
    t0 = datetime.now(UTC) - timedelta(seconds=60)
    meta_path.write_text(
        json.dumps(
            {
                "binary": BinaryName.ATTILA_WINDOWS_32.value,
                "binary_sha256": sha,
                "analyzed_at": t0.isoformat(),
            }
        ),
        encoding="utf-8",
    )
    calls = _install_extract_fakes(monkeypatch)

    first = extract_mod.extract(ctx, (BinaryName.ATTILA_WINDOWS_32,))
    assert first.targets[0].skipped is False
    assert calls["start"] == 1

    # Fresh analyze timestamp newer than DB extracted_at invalidates skip automatically.
    t_future = datetime.now(UTC) + timedelta(seconds=60)
    meta_path.write_text(
        json.dumps(
            {
                "binary": BinaryName.ATTILA_WINDOWS_32.value,
                "binary_sha256": sha,
                "analyzed_at": t_future.isoformat(),
            }
        ),
        encoding="utf-8",
    )
    re_run = extract_mod.extract(ctx, (BinaryName.ATTILA_WINDOWS_32,))
    assert re_run.targets[0].skipped is False
    assert calls["start"] == 2

    # Truncated pseudocode pass (0 of 1 core functions) must raise without overwriting final DB.
    final_db = ctx.paths.extract_db_path(BinaryName.ATTILA_WINDOWS_32)
    prior_bytes = final_db.read_bytes()

    def _truncated_pseudocode(
        _prog: Any,
        _writer: ExtractStagingWriter,
        _ctx: WorkspaceContext,
        **_kwargs: Any,
    ) -> PassStats:
        return PassStats(
            ExtractPassName.PSEUDOCODE,
            counts=(
                ("functions_total", 0),
                ("ok", 0),
                ("timeout", 0),
                ("error", 0),
                ("skipped", 0),
            ),
        )

    monkeypatch.setattr(
        extract_mod,
        "EXTRACT_PASSES",
        dict.fromkeys(BinaryName, (_fake_core_tables_pass, _truncated_pseudocode)),
    )
    with pytest.raises(RuntimeError, match="Extraction incomplete"):
        extract_mod.extract(ctx, (BinaryName.ATTILA_WINDOWS_32,), force=True)
    assert final_db.read_bytes() == prior_bytes


def test_open_ghidra_pe32_skips_copy_and_linux_rebuilds_stale_enriched(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    _stage_analyzed_binary(ctx, BinaryName.ATTILA_WINDOWS_32)
    calls = _install_extract_fakes(monkeypatch)

    # PE32 has empty ENRICH_PASSES: extract --save-ghidra-project does not duplicate .rep.
    ext_res = extract_mod.extract(ctx, (BinaryName.ATTILA_WINDOWS_32,), save_ghidra_project=True)
    assert ext_res.targets[0].ghidra_project_path is None
    assert calls["save_to"] == 0
    assert not ctx.paths.extract_ghidra_gpr_path(BinaryName.ATTILA_WINDOWS_32).exists()

    # open_ghidra opens .twdll/analyze/<bin>.gpr directly without starting JVM or copying.
    opened_pe32 = extract_mod.open_ghidra(ctx, BinaryName.ATTILA_WINDOWS_32)
    assert opened_pe32.built is False
    assert opened_pe32.project_path == ctx.paths.ghidra_gpr_path(BinaryName.ATTILA_WINDOWS_32)
    assert calls["start"] == 1
    assert calls["launch"] == 1
    assert not ctx.paths.extract_ghidra_gpr_path(BinaryName.ATTILA_WINDOWS_32).exists()

    # Linux with non-empty ENRICH_PASSES rebuilds enriched project when analyzed_at becomes newer.
    linux_sha = _stage_analyzed_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _stage_fake_dwarf_exporter(ctx)
    first_linux = extract_mod.open_ghidra(ctx, BinaryName.ATTILA_LINUX_64)
    assert first_linux.built is True
    assert calls["save_to"] == 1

    linux_meta = ctx.paths.analyze_meta_path(BinaryName.ATTILA_LINUX_64)
    future_ts = (datetime.now(UTC) + timedelta(seconds=60)).isoformat()
    linux_meta.write_text(
        json.dumps(
            {
                "binary": BinaryName.ATTILA_LINUX_64.value,
                "binary_sha256": linux_sha,
                "analyzed_at": future_ts,
            }
        ),
        encoding="utf-8",
    )
    rebuilt_linux = extract_mod.open_ghidra(ctx, BinaryName.ATTILA_LINUX_64)
    assert rebuilt_linux.built is True
    assert calls["save_to"] == 2


def test_extract_gate_failure_preserves_enriched_project_and_cleans_staging(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    _stage_analyzed_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _stage_fake_dwarf_exporter(ctx)
    _install_extract_fakes(monkeypatch, image_base=0x400000, pointer_size=8)

    # First run succeeds and persists enriched project + SQLite DB + .meta.json.
    first = extract_mod.extract(
        ctx,
        (BinaryName.ATTILA_LINUX_64,),
        save_ghidra_project=True,
    )
    assert first.targets[0].skipped is False
    dst_gpr = ctx.paths.extract_ghidra_gpr_path(BinaryName.ATTILA_LINUX_64)
    dst_rep = ctx.paths.extract_ghidra_rep_dir(BinaryName.ATTILA_LINUX_64)
    dst_meta = ctx.paths.extract_ghidra_meta_path(BinaryName.ATTILA_LINUX_64)
    marker = dst_rep / "sentinel.txt"
    dst_gpr.write_text("prior-enriched-gpr", encoding="utf-8")
    marker.write_text("keep-me", encoding="utf-8")
    prior_meta = dst_meta.read_text(encoding="utf-8")

    # Forced re-run fails the ok == 0 gate: live enriched project & meta remain untouched,
    # and staging SQLite files are cleaned up.
    _install_extract_fakes(
        monkeypatch,
        image_base=0x400000,
        pointer_size=8,
        pseudocode_status=DecompileStatus.ERROR,
    )
    with pytest.raises(RuntimeError, match="1 of 1 functions have no text"):
        extract_mod.extract(
            ctx,
            (BinaryName.ATTILA_LINUX_64,),
            force=True,
            save_ghidra_project=True,
        )

    assert dst_gpr.read_text(encoding="utf-8") == "prior-enriched-gpr"
    assert marker.read_text(encoding="utf-8") == "keep-me"
    assert dst_meta.read_text(encoding="utf-8") == prior_meta
    staging = ctx.paths.extract_staging_db_path(BinaryName.ATTILA_LINUX_64)
    assert not staging.exists()
    assert not Path(f"{staging}-wal").exists()
    assert not Path(f"{staging}-shm").exists()


def test_extract_records_provenance_warns_on_rev_change_and_invalidates_on_ghidra_upgrade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    _stage_analyzed_binary(ctx, BinaryName.ATTILA_WINDOWS_32)
    assert ctx.config.toolchain.ghidra_dir is not None
    props = ctx.config.toolchain.ghidra_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True)
    props.write_text(
        "application.version=12.2\napplication.release.name=PUBLIC\n", encoding="utf-8"
    )
    _install_extract_fakes(monkeypatch)
    monkeypatch.setattr(extract_mod, "read_twdll_rev", lambda _root: "111111111111aaaa")

    first = extract_mod.extract(ctx, (BinaryName.ATTILA_WINDOWS_32,))
    assert first.targets[0].skipped is False

    # Changing twdll_rev skips with an explicit warning.
    monkeypatch.setattr(extract_mod, "read_twdll_rev", lambda _root: "222222222222bbbb")
    messages: list[str] = []
    second = extract_mod.extract(
        ctx,
        (BinaryName.ATTILA_WINDOWS_32,),
        on_progress=lambda e: messages.append(e.label),
    )
    assert second.targets[0].skipped is True
    assert any("twdll_rev changed" in msg and "--force" in msg for msg in messages)

    # Upgrading Ghidra invalidates the extract skip (even when analyze meta matches new version).
    props.write_text(
        "application.version=12.3\napplication.release.name=PUBLIC\n", encoding="utf-8"
    )
    third = extract_mod.extract(ctx, (BinaryName.ATTILA_WINDOWS_32,))
    assert third.targets[0].skipped is False


def test_extract_wraps_dwarf_exporter_failure_as_runtime_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess

    ctx = _make_ctx(tmp_path)
    _stage_analyzed_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _stage_fake_dwarf_exporter(ctx)
    _install_extract_fakes(monkeypatch, image_base=0x400000, pointer_size=8)

    def _failing_run(cmd: list[str], *, check: bool = True) -> None:
        _ = check
        raise subprocess.CalledProcessError(returncode=2, cmd=cmd)

    monkeypatch.setattr(extract_mod.subprocess, "run", _failing_run)
    with pytest.raises(RuntimeError, match=r"DWARF export failed for attila_linux_64.*code 2"):
        extract_mod.extract(ctx, (BinaryName.ATTILA_LINUX_64,))

    staging = ctx.paths.extract_staging_db_path(BinaryName.ATTILA_LINUX_64)
    assert not staging.exists()
