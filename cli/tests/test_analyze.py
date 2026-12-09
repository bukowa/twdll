"""Unit tests for `twdll.analyze`."""

from __future__ import annotations

import json
import sys
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from twdll._ghidra import (
    ANALYZE_PASSES,
    AnalyzerProfile,
    apply_analyzer_profile,
    ghidra_temp_dir,
    make_task_monitor,
    replace_ghidra_project,
    start_ghidra,
)
from twdll._ghidra.analyze_passes.pe32_reloc_recovery import run_pe32_reloc_recovery
from twdll.analyze import analyze
from twdll.cli import app
from twdll.domain import (
    AnalyzePassName,
    BinaryName,
    FileSuffix,
    HostOS,
    ToolchainConfig,
    WorkspaceConfig,
    WorkspaceContext,
)


def _make_ctx(
    tmp_path: Path,
    *,
    host_os: HostOS = HostOS.LINUX,
    with_toolchain: bool = True,
) -> WorkspaceContext:
    ghidra_dir = tmp_path / "opt_ghidra"
    java_home = tmp_path / "opt_jdk"
    if with_toolchain:
        ghidra_dir.mkdir(parents=True, exist_ok=True)
        java_home.mkdir(parents=True, exist_ok=True)

    config = WorkspaceConfig(
        targets=(BinaryName.ATTILA_LINUX_64,),
        toolchain=ToolchainConfig(
            ghidra_dir=ghidra_dir if with_toolchain else None,
            java_home=java_home if with_toolchain else None,
        ),
    )
    ctx = WorkspaceContext.from_root(tmp_path)
    return replace(ctx, host_os=host_os, config=config)


def _stage_binary(ctx: WorkspaceContext, binary: BinaryName) -> Path:
    staged = ctx.paths.staged_binary_path(binary)
    staged.parent.mkdir(parents=True, exist_ok=True)
    staged.write_bytes(b"binary-data")
    return staged


def _make_loader_builder() -> MagicMock:
    loader_cm = MagicMock()
    loader_cm.__enter__ = MagicMock(return_value=MagicMock())
    loader_cm.__exit__ = MagicMock(return_value=False)
    builder = MagicMock()
    builder.project.return_value = builder
    builder.source.return_value = builder
    builder.addLoaderArg.return_value = builder
    builder.load.return_value = loader_cm
    return builder


def _install_fake_pyghidra(
    monkeypatch: pytest.MonkeyPatch,
    *,
    analyzed_state: bool = True,
) -> tuple[MagicMock, list[tuple[Path, Path, str, bool]], list[MagicMock], MagicMock]:
    calls: list[tuple[Path, Path, str, bool]] = []
    programs: list[MagicMock] = []
    start_mock = MagicMock()
    loader_builder = _make_loader_builder()
    launcher_cls = MagicMock(return_value=MagicMock(start=start_mock))

    @contextmanager
    def _open_project(
        project_location: Path,
        project_name: str,
        *,
        create: bool = False,
    ) -> Generator[MagicMock]:
        calls.append((project_location, project_location, project_name, create))
        if create:
            (project_location / f"{project_name}{FileSuffix.GHIDRA_GPR.value}").write_text(
                "gpr", encoding="utf-8"
            )
            (project_location / f"{project_name}{FileSuffix.GHIDRA_REP.value}").mkdir(
                parents=True, exist_ok=True
            )
        yield MagicMock()

    @contextmanager
    def _program_context(_project: object, _path: str) -> Generator[MagicMock]:
        program = MagicMock()
        program.startTransaction.return_value = 7
        options = MagicMock()
        options.getOptionNames.return_value = ["DWARF"]
        options.contains.return_value = True
        program.getOptions.return_value = options
        programs.append(program)
        yield program

    fake_pyghidra = ModuleType("pyghidra")
    fake_pyghidra.__dict__.update(
        {
            "start": start_mock,
            "HeadlessPyGhidraLauncher": launcher_cls,
            "open_project": _open_project,
            "program_context": _program_context,
            "program_loader": MagicMock(return_value=loader_builder),
            "analyze": MagicMock(),
            "task_monitor": MagicMock(),
        }
    )

    fake_ghidra = ModuleType("ghidra")
    fake_program = ModuleType("ghidra.program")
    fake_util = ModuleType("ghidra.program.util")

    class _FakeGhidraProgramUtilities:
        @staticmethod
        def isAnalyzed(_program: object) -> bool:
            return analyzed_state

    fake_util.__dict__.update({"GhidraProgramUtilities": _FakeGhidraProgramUtilities})

    monkeypatch.setitem(sys.modules, "pyghidra", fake_pyghidra)
    monkeypatch.setitem(sys.modules, "ghidra", fake_ghidra)
    monkeypatch.setitem(sys.modules, "ghidra.program", fake_program)
    monkeypatch.setitem(sys.modules, "ghidra.program.util", fake_util)
    return start_mock, calls, programs, loader_builder


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_analyze_missing_toolchain_raises(tmp_path: Path, host_os: HostOS) -> None:
    ctx = _make_ctx(tmp_path, host_os=host_os, with_toolchain=False)
    with pytest.raises(FileNotFoundError, match="Ghidra"):
        analyze(ctx)


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_analyze_missing_staged_binary_raises(tmp_path: Path, host_os: HostOS) -> None:
    ctx = _make_ctx(tmp_path, host_os=host_os)
    with pytest.raises(FileNotFoundError, match="No staged binaries"):
        analyze(ctx)


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_analyze_fresh_and_skip_when_analyzed(
    tmp_path: Path,
    host_os: HostOS,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path, host_os=host_os)
    _stage_binary(ctx, BinaryName.ATTILA_LINUX_64)
    start_mock, calls, programs, loader_builder = _install_fake_pyghidra(
        monkeypatch, analyzed_state=True
    )

    messages: list[str] = []
    first = analyze(ctx, on_progress=lambda e: messages.append(e.label))
    assert len(first.targets) == 1
    assert (first.targets[0].analyzed, first.targets[0].skipped) == (True, False)
    assert first.targets[0].project_path == ctx.paths.ghidra_gpr_path(BinaryName.ATTILA_LINUX_64)
    assert first.targets[0].project_path.name == "attila_linux_64.gpr"
    meta_path = ctx.paths.analyze_meta_path(BinaryName.ATTILA_LINUX_64)
    assert meta_path.is_file()
    meta_payload = json.loads(meta_path.read_text(encoding="utf-8"))
    assert "schema_version" not in meta_payload
    assert "decompiler" not in meta_payload
    assert (start_mock.call_count, len(calls), calls[-1][3], len(programs)) == (1, 1, True, 1)
    loader_builder.addLoaderArg.assert_called_once_with("-loader-includeOtherBlocks", "false")
    programs[0].startTransaction.assert_called_once_with(
        "Configure attila_linux_64 low-RAM external-DWARF analyzers"
    )
    programs[0].getOptions.assert_called_once_with("Analyzers")
    set_bool = programs[0].getOptions.return_value.setBoolean
    for opt_name in (
        "DWARF",
        "GCC Exception Handlers",
        "Embedded Media",
        "Call Convention ID",
        "Demangler GNU.Apply Function Signatures",
        "Demangler GNU.Apply Function Calling Conventions",
        "Create Address Tables",
        "Stack",
        "Variadic Function Signature Override",
        "Non-Returning Functions - Discovered",
    ):
        set_bool.assert_any_call(opt_name, False)
    programs[0].endTransaction.assert_called_once_with(7, True)

    second = analyze(ctx)
    assert len(second.targets) == 1
    assert second.targets[0].analyzed is True
    assert second.targets[0].skipped is True
    assert start_mock.call_count == 1
    assert len(calls) == 1


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_analyze_pe32_keeps_dwarf_option_untouched(
    tmp_path: Path,
    host_os: HostOS,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_ctx = _make_ctx(tmp_path, host_os=host_os)
    ctx = replace(
        base_ctx,
        config=replace(base_ctx.config, targets=(BinaryName.ATTILA_WINDOWS_32,)),
    )
    _stage_binary(ctx, BinaryName.ATTILA_WINDOWS_32)
    _, _, programs, loader_builder = _install_fake_pyghidra(monkeypatch, analyzed_state=True)

    result = analyze(ctx, binaries=(BinaryName.ATTILA_WINDOWS_32,))
    assert len(result.targets) == 1
    assert result.targets[0].binary == BinaryName.ATTILA_WINDOWS_32
    assert len(programs) == 1
    loader_builder.addLoaderArg.assert_not_called()
    programs[0].startTransaction.assert_not_called()
    programs[0].getOptions.assert_not_called()


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_ghidra_temp_dir_is_dot_free(host_os: HostOS) -> None:
    with ghidra_temp_dir(host_os) as tmp_dir:
        assert tmp_dir.is_dir()
        assert all(not part.startswith(".") for part in tmp_dir.parts)
    assert not tmp_dir.exists()


def test_make_task_monitor_wraps_jproxy_in_jobject(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_jpype = ModuleType("jpype")
    jproxy_calls: list[tuple[str, object]] = []
    jobject_calls: list[tuple[object, str]] = []
    seen_messages: list[str] = []

    def _fake_jproxy(iface: str, *, inst: object) -> object:
        jproxy_calls.append((iface, inst))
        return ("proxy", inst)

    def _fake_jobject(proxy: tuple[str, object], iface: str) -> object:
        jobject_calls.append((proxy, iface))
        return proxy[1]

    fake_jpype.__dict__.update({"JProxy": _fake_jproxy, "JObject": _fake_jobject})
    monkeypatch.setitem(sys.modules, "jpype", fake_jpype)

    monitor = make_task_monitor(
        BinaryName.ATTILA_LINUX_64,
        lambda _e: None,
        on_message=lambda msg: seen_messages.append(msg),
    )
    assert len(jproxy_calls) == 1
    assert len(jobject_calls) == 1
    assert jobject_calls[0][1] == "ghidra.util.task.TaskMonitor"
    monitor.setMessage("Disassembling Entry Points")
    monitor.initialize(100, "Searching for Strings")
    assert seen_messages == ["Disassembling Entry Points", "Searching for Strings"]
    assert monitor.isCancelled() is False
    monitor.cancel()
    assert monitor.isCancelled() is True


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_analyze_recreates_incomplete_or_corrupt_meta_project(
    tmp_path: Path,
    host_os: HostOS,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path, host_os=host_os)
    _stage_binary(ctx, BinaryName.ATTILA_LINUX_64)
    gpr = ctx.paths.ghidra_gpr_path(BinaryName.ATTILA_LINUX_64)
    rep = ctx.paths.ghidra_rep_dir(BinaryName.ATTILA_LINUX_64)
    meta = ctx.paths.analyze_meta_path(BinaryName.ATTILA_LINUX_64)
    gpr.parent.mkdir(parents=True, exist_ok=True)
    gpr.write_text("stale", encoding="utf-8")
    rep.mkdir(parents=True, exist_ok=True)
    (rep / "stale.txt").write_text("stale", encoding="utf-8")
    meta.write_text("{corrupt-json", encoding="utf-8")

    _, calls, _, _ = _install_fake_pyghidra(monkeypatch, analyzed_state=False)
    result = analyze(ctx)

    assert len(result.targets) == 1
    assert result.targets[0].analyzed is True
    assert result.targets[0].skipped is False
    assert not (rep / "stale.txt").exists()
    assert meta.is_file()
    assert [c[3] for c in calls] == [True]


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_analyze_filters_by_active_binaries(
    tmp_path: Path,
    host_os: HostOS,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path, host_os=host_os)
    _stage_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _stage_binary(ctx, BinaryName.ATTILA_WINDOWS_32)
    _install_fake_pyghidra(monkeypatch, analyzed_state=True)

    result = analyze(ctx)
    assert [target.binary for target in result.targets] == [BinaryName.ATTILA_LINUX_64]


def test_cli_analyze_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _make_ctx(tmp_path)
    _stage_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _install_fake_pyghidra(monkeypatch, analyzed_state=True)

    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "--ghidra-dir",
            str(ctx.config.toolchain.ghidra_dir),
            "--java-home",
            str(ctx.config.toolchain.java_home),
            "analyze",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert "decompiler" not in payload
    assert len(payload["targets"]) == 1
    assert payload["targets"][0]["binary"] == BinaryName.ATTILA_LINUX_64.value
    assert payload["targets"][0]["analyzed"] is True


def test_start_ghidra_is_idempotent_when_pyghidra_already_started(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    start_mock, _, _, _ = _install_fake_pyghidra(monkeypatch, analyzed_state=True)
    started_flag = {"value": False}

    def _is_started() -> bool:
        return started_flag["value"]

    def _mark_started() -> None:
        started_flag["value"] = True

    start_mock.side_effect = _mark_started
    sys.modules["pyghidra"].__dict__["started"] = _is_started

    start_ghidra(ctx)
    start_ghidra(ctx)
    assert start_mock.call_count == 1


def test_analyze_force_rebuilds_and_cli_error_handling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    _stage_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _, calls, _, _ = _install_fake_pyghidra(monkeypatch, analyzed_state=True)

    first = analyze(ctx)
    assert first.targets[0].skipped is False
    assert len(calls) == 1

    forced = analyze(ctx, force=True)
    assert forced.targets[0].skipped is False
    assert len(calls) == 2

    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    cli_force = runner.invoke(
        app,
        [
            "--ghidra-dir",
            str(ctx.config.toolchain.ghidra_dir),
            "--java-home",
            str(ctx.config.toolchain.java_home),
            "analyze",
            "--force",
            "--json",
        ],
    )
    assert cli_force.exit_code == 0, cli_force.output
    assert json.loads(cli_force.stdout)["targets"][0]["skipped"] is False
    assert len(calls) == 3

    missing_res = runner.invoke(
        app,
        [
            "--ghidra-dir",
            str(ctx.config.toolchain.ghidra_dir),
            "--java-home",
            str(ctx.config.toolchain.java_home),
            "analyze",
            BinaryName.ROME2_WINDOWS_32.value,
        ],
    )
    assert missing_res.exit_code == 1
    assert "Error:" in missing_res.output


def test_analyze_failure_preserves_prior_working_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    _stage_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _install_fake_pyghidra(monkeypatch, analyzed_state=True)

    analyze(ctx)
    gpr = ctx.paths.ghidra_gpr_path(BinaryName.ATTILA_LINUX_64)
    rep = ctx.paths.ghidra_rep_dir(BinaryName.ATTILA_LINUX_64)
    meta = ctx.paths.analyze_meta_path(BinaryName.ATTILA_LINUX_64)
    gpr.write_text("prior-good-gpr", encoding="utf-8")
    (rep / "marker.txt").write_text("prior-good-rep", encoding="utf-8")
    prior_meta = meta.read_text(encoding="utf-8")

    def _boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("simulated analysis crash")

    monkeypatch.setattr("twdll.analyze.analyze_and_save_project", _boom)
    with pytest.raises(RuntimeError, match="simulated analysis crash"):
        analyze(ctx, force=True)

    assert gpr.read_text(encoding="utf-8") == "prior-good-gpr"
    assert (rep / "marker.txt").read_text(encoding="utf-8") == "prior-good-rep"
    assert meta.read_text(encoding="utf-8") == prior_meta


def test_replace_ghidra_project_partial_stale_and_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src_dir = tmp_path / "src"
    dst_dir = tmp_path / "dst"
    src_dir.mkdir()
    dst_dir.mkdir()

    src_gpr = src_dir / "game.gpr"
    src_rep = src_dir / "game.rep"
    src_gpr.write_text("new-gpr", encoding="utf-8")
    src_rep.mkdir()
    (src_rep / "data.bin").write_text("new-rep", encoding="utf-8")

    dst_gpr = dst_dir / "game.gpr"
    dst_rep = dst_dir / "game.rep"
    # Partial prior project (only .gpr) plus stale .new/.old leftovers.
    dst_gpr.write_text("partial-old", encoding="utf-8")
    dst_gpr.with_name("game.gpr.new").write_text("stale-new", encoding="utf-8")
    dst_rep.with_name("game.rep.old").mkdir()

    replace_ghidra_project(src_gpr, src_rep, dst_gpr, dst_rep)
    assert dst_gpr.read_text(encoding="utf-8") == "new-gpr"
    assert (dst_rep / "data.bin").read_text(encoding="utf-8") == "new-rep"
    assert not dst_gpr.with_name("game.gpr.new").exists()
    assert not dst_rep.with_name("game.rep.old").exists()

    # Rollback when mid-swap rename of new_rep -> dst_rep fails.
    src_gpr.write_text("broken-v2-gpr", encoding="utf-8")
    (src_rep / "data.bin").write_text("broken-v2-rep", encoding="utf-8")
    orig_rename = Path.rename

    def _failing_rename(self: Path, target: Path) -> Path:
        if self.name == "game.rep.new" and target == dst_rep:
            raise OSError("simulated swap failure")
        return orig_rename(self, target)

    monkeypatch.setattr(Path, "rename", _failing_rename)
    with pytest.raises(OSError, match="simulated swap failure"):
        replace_ghidra_project(src_gpr, src_rep, dst_gpr, dst_rep)

    assert dst_gpr.read_text(encoding="utf-8") == "new-gpr"
    assert (dst_rep / "data.bin").read_text(encoding="utf-8") == "new-rep"
    assert not dst_gpr.with_name("game.gpr.new").exists()
    assert not dst_rep.with_name("game.rep.new").exists()


def test_apply_analyzer_profile_validates_options_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    program = MagicMock()
    program.startTransaction.return_value = 11
    options = MagicMock()
    options.getOptionNames.return_value = ["DWARF"]
    options.contains.side_effect = lambda name: name == "DWARF"
    program.getOptions.return_value = options

    init_calls: list[object] = []

    class _FakeAutoAnalysisManager:
        @staticmethod
        def getAnalysisManager(prog: object) -> None:
            init_calls.append(prog)
            options.getOptionNames.return_value = [
                "Decompiler Parameter ID.Prototype Evaluation",
                "DWARF",
            ]
            valid_options = {
                "Decompiler Parameter ID.Prototype Evaluation",
                "DWARF",
            }
            options.contains.side_effect = valid_options.__contains__

    monkeypatch.setattr(
        "twdll._ghidra.runtime.jclass",
        lambda _name: _FakeAutoAnalysisManager,
    )

    bad_profile = AnalyzerProfile(
        description="Test strict options",
        analyzer_options=(("DWARF", False), ("NoSuchAnalyzer", False)),
    )
    with pytest.raises(ValueError, match="NoSuchAnalyzer"):
        apply_analyzer_profile(program, bad_profile)

    assert init_calls == [program]
    options.setBoolean.assert_not_called()
    program.endTransaction.assert_called_once_with(11, False)

    # Pre-populated loader options (e.g. ElfLoader) still leave analyzer options unregistered,
    # so AutoAnalysisManager initialization must run whenever any target option is missing.
    init_calls.clear()
    options.getOptionNames.return_value = ["Decompiler Parameter ID.Prototype Evaluation"]
    options.contains.side_effect = lambda name: (
        name == "Decompiler Parameter ID.Prototype Evaluation"
    )
    good_profile = AnalyzerProfile(
        description="Valid option",
        analyzer_options=(("DWARF", False),),
    )
    apply_analyzer_profile(program, good_profile)
    assert init_calls == [program]
    options.setBoolean.assert_called_once_with("DWARF", False)
    program.endTransaction.assert_any_call(11, True)


def test_analyze_passes_registers_pe32_reloc_recovery_on_windows_only() -> None:
    assert ANALYZE_PASSES[BinaryName.ATTILA_LINUX_64] == ()
    for binary in (
        BinaryName.ATTILA_WINDOWS_32,
        BinaryName.ROME2_WINDOWS_32,
        BinaryName.TOB_WINDOWS_32,
    ):
        assert ANALYZE_PASSES[binary] == (run_pe32_reloc_recovery,)


def test_run_pe32_reloc_recovery_recovers_targets_calls_branches_and_xrefs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text_base = 0x10001000
    rdata_base = 0x10002000
    # Layout in .text (0x10001000..0x10001060):
    # +0x00: embedded reloc slot (pointer table in .text -> must be skipped!)
    # +0x10: d2e target fn (not disassembled yet):
    #        call $+5 (e8 00 00 00 00)                 -> exempted
    #        call +0x30 (e8 16 00 00 00)               -> blocked by undefined1 at +0x30
    #        push imm32 (+0x40) (68 40 10 00 10)       -> e2e imm32 callback at +0x40
    #        jmp [eax*4 + 0x10001050] (ff 24 85 ...)   -> memory disp32 switch table -> skipped!
    # +0x28: loose JMP target: ret (c3)
    # +0x30: blocked CALL target: jmp +0x28 (eb f6)
    # +0x40: e2e imm32 callback target: ret (c3)
    # +0x50: switch jump-table data (not an imm32 target)
    text_bytes = bytearray(b"\x90" * 0x60)
    text_bytes[0x10:0x15] = b"\xe8\x00\x00\x00\x00"
    text_bytes[0x15:0x1A] = b"\xe8\x16\x00\x00\x00"
    text_bytes[0x1A:0x1F] = b"\x68" + (text_base + 0x40).to_bytes(4, "little")
    text_bytes[0x1F:0x26] = b"\xff\x24\x85" + (text_base + 0x50).to_bytes(4, "little")
    text_bytes[0x28:0x29] = b"\xc3"
    text_bytes[0x30:0x32] = b"\xeb\xf6"
    text_bytes[0x40:0x41] = b"\xc3"

    class _Addr:
        def __init__(self, va: int) -> None:
            self._va = va

        def getOffset(self) -> int:
            return self._va

        def isMemoryAddress(self) -> bool:
            return True

    class _Range:
        def __init__(self, lo: int, hi_incl: int) -> None:
            self._lo = _Addr(lo)
            self._hi = _Addr(hi_incl)

        def getMinAddress(self) -> _Addr:
            return self._lo

        def getMaxAddress(self) -> _Addr:
            return self._hi

    class _AddrSet:
        def __init__(self, addrs: set[int] | None = None) -> None:
            self.addrs: set[int] = set(addrs or ())

        def clear(self) -> None:
            self.addrs.clear()

        def add(self, item: object) -> None:
            if isinstance(item, _Addr):
                self.addrs.add(item.getOffset())
            elif isinstance(item, _AddrSet):
                self.addrs.update(item.addrs)

        def isEmpty(self) -> bool:
            return not self.addrs

        def getNumAddresses(self) -> int:
            return len(self.addrs)

        def intersectRange(self, lo: _Addr, hi: _Addr) -> _AddrSet:
            return _AddrSet({a for a in self.addrs if lo.getOffset() <= a <= hi.getOffset()})

        def subtract(self, other: _AddrSet) -> _AddrSet:
            return _AddrSet(self.addrs - other.addrs)

        def getAddressRanges(self) -> list[_Range]:
            if not self.addrs:
                return []
            ordered = sorted(self.addrs)
            ranges: list[_Range] = []
            start = prev = ordered[0]
            for val in ordered[1:]:
                if val == prev + 1:
                    prev = val
                else:
                    ranges.append(_Range(start, prev))
                    start = prev = val
            ranges.append(_Range(start, prev))
            return ranges

    class _Block:
        def __init__(self, start: int, data: bytes, *, is_exec: bool) -> None:
            self._start = start
            self._data = data
            self._exec = is_exec

        def isLoaded(self) -> bool:
            return True

        def isOverlay(self) -> bool:
            return False

        def isInitialized(self) -> bool:
            return True

        def isExecute(self) -> bool:
            return self._exec

        def getStart(self) -> _Addr:
            return _Addr(self._start)

        def getSize(self) -> int:
            return len(self._data)

        def getBytes(self, _addr: _Addr, buf: bytearray) -> bytes:
            buf[: len(self._data)] = self._data
            return self._data

    class _Reloc:
        def __init__(self, slot_va: int, rtype: int = 3) -> None:
            self._slot_va = slot_va
            self._rtype = rtype

        def getType(self) -> int:
            return self._rtype

        def getAddress(self) -> _Addr:
            return _Addr(self._slot_va)

    class _DataType:
        def __init__(self, name: str) -> None:
            self._name = name

        def getName(self) -> str:
            return self._name

    class _DataUnit:
        def __init__(self, name: str, start_va: int, end_va: int | None = None) -> None:
            self._dt = _DataType(name)
            self._start = start_va
            self._end = start_va if end_va is None else end_va

        def getDataType(self) -> _DataType:
            return self._dt

        def getMinAddress(self) -> _Addr:
            return _Addr(self._start)

        def getMaxAddress(self) -> _Addr:
            return _Addr(self._end)

    class _InsnUnit:
        def __init__(self, va: int, length: int) -> None:
            self._va = va
            self._len = length

        def getMinAddress(self) -> _Addr:
            return _Addr(self._va)

        def getLength(self) -> int:
            return self._len

    class _Func:
        def __init__(self, entry: int, body_addrs: set[int]) -> None:
            self._entry = entry
            self._body = _AddrSet(body_addrs)

        def isExternal(self) -> bool:
            return False

        def getEntryPoint(self) -> _Addr:
            return _Addr(self._entry)

        def getBody(self) -> _AddrSet:
            return self._body

    text_block = _Block(text_base, bytes(text_bytes), is_exec=True)
    rdata_block = _Block(rdata_base, b"\x00" * 0x20, is_exec=False)
    reloc_targets = {
        rdata_base + 0x00: text_base + 0x00,  # points to reloc slot in .text -> must skip!
        text_base + 0x00: rdata_base + 0x10,  # makes text_base+0x00 itself a reloc slot
        rdata_base + 0x04: text_base + 0x10,  # valid d2e target (needs disasm + fn + xref)
        rdata_base + 0x08: text_base + 0x10,  # duplicate target, already has xref
        text_base + 0x1B: text_base + 0x40,  # e2e IMMEDIATE32 in push -> recover fn + xref!
        text_base + 0x22: text_base + 0x50,  # e2e MEMORY disp32 in jmp [eax*4+disp] -> skip!
    }
    relocs = [_Reloc(slot, 3) for slot in reloc_targets] + [_Reloc(rdata_base + 0x0C, 0)]

    insns: dict[int, _InsnUnit] = {text_base + 0x28: _InsnUnit(text_base + 0x28, 1)}
    defined_data: dict[int, _DataUnit] = {
        text_base + 0x10: _DataUnit("string", text_base + 0x10, text_base + 0x15),
        text_base + 0x30: _DataUnit("undefined1", text_base + 0x30),
    }
    funcs: dict[int, _Func] = {}
    mem_refs: dict[int, list[int]] = {rdata_base + 0x08: [text_base + 0x10]}

    fn_spans = {
        text_base + 0x10: set(range(text_base + 0x10, text_base + 0x26)),
        text_base + 0x28: {text_base + 0x28},
        text_base + 0x30: set(range(text_base + 0x30, text_base + 0x32)),
        text_base + 0x40: {text_base + 0x40},
        text_base + 0x50: {text_base + 0x50},  # must NOT be created!
    }

    class _DisasmCmd:
        def __init__(self, seeds: _AddrSet, _restrict: object, _follow: bool) -> None:
            self._seeds = seeds

        def applyTo(self, _prog: object, _mon: object) -> bool:
            for va in sorted(self._seeds.addrs):
                if va == text_base + 0x10:
                    insns[text_base + 0x10] = _InsnUnit(text_base + 0x10, 5)
                    insns[text_base + 0x15] = _InsnUnit(text_base + 0x15, 5)
                    insns[text_base + 0x1A] = _InsnUnit(text_base + 0x1A, 5)
                    insns[text_base + 0x1F] = _InsnUnit(text_base + 0x1F, 7)
                elif va == text_base + 0x30:
                    insns[text_base + 0x30] = _InsnUnit(text_base + 0x30, 2)
                elif va == text_base + 0x40:
                    insns[text_base + 0x40] = _InsnUnit(text_base + 0x40, 1)
                elif va == text_base + 0x50:
                    insns[text_base + 0x50] = _InsnUnit(text_base + 0x50, 1)
            return True

    class _CreateFnCmd:
        def __init__(self, addr: _Addr) -> None:
            self._va = addr.getOffset()

        def applyTo(self, _prog: object, _mon: object) -> bool:
            if self._va in funcs or self._va not in fn_spans:
                return False
            funcs[self._va] = _Func(self._va, fn_spans[self._va])
            return True

    class _Ref:
        def __init__(self, to_va: int) -> None:
            self._to = _Addr(to_va)

        def getToAddress(self) -> _Addr:
            return self._to

    class _Prog:
        def __init__(self) -> None:
            self.committed: bool | None = None

        def startTransaction(self, _label: str) -> int:
            return 99

        def endTransaction(self, tx_id: int, committed: bool) -> None:
            assert tx_id == 99
            self.committed = committed

        def getRelocationTable(self) -> object:
            return MagicMock(getRelocations=MagicMock(return_value=relocs))

        def getMemory(self) -> object:
            mem = MagicMock()
            mem.getBlocks.return_value = [text_block, rdata_block]
            mem.getBlock.side_effect = lambda a: (
                text_block
                if text_base <= a.getOffset() < text_base + 0x60
                else rdata_block
                if rdata_base <= a.getOffset() < rdata_base + 0x20
                else None
            )
            mem.getInt.side_effect = lambda a: reloc_targets[a.getOffset()]
            mem.getLoadedAndInitializedAddressSet.return_value = _AddrSet(
                set(range(text_base, text_base + 0x60))
            )
            return mem

        def getAddressFactory(self) -> object:
            space = MagicMock()
            space.getAddress.side_effect = _Addr
            af = MagicMock()
            af.getDefaultAddressSpace.return_value = space
            af.getAddressSet.side_effect = lambda _lo, _hi: _AddrSet()
            return af

        def getListing(self) -> object:
            listing = MagicMock()
            listing.getInstructionAt.side_effect = lambda a: insns.get(a.getOffset())
            listing.getDefinedDataAt.side_effect = lambda a: defined_data.get(a.getOffset())
            listing.getDefinedDataContaining.side_effect = lambda a: next(
                (
                    unit
                    for unit in defined_data.values()
                    if unit.getMinAddress().getOffset()
                    <= a.getOffset()
                    <= unit.getMaxAddress().getOffset()
                ),
                None,
            )
            listing.clearCodeUnits.side_effect = lambda lo, hi, _clear: [
                defined_data.pop(k)
                for k, unit in list(defined_data.items())
                if lo.getOffset() <= unit.getMinAddress().getOffset() <= hi.getOffset()
            ]
            listing.getInstructions.side_effect = lambda aset, _fwd: [
                insns[va] for va in sorted(aset.addrs) if va in insns
            ]
            return listing

        def getFunctionManager(self) -> object:
            fm = MagicMock()
            fm.getFunctions.side_effect = lambda _fwd: list(funcs.values())
            fm.getFunctionAt.side_effect = lambda a: funcs.get(a.getOffset())
            fm.getFunctionContaining.side_effect = lambda a: next(
                (fn for fn in funcs.values() if a.getOffset() in fn.getBody().addrs), None
            )
            return fm

        def getReferenceManager(self) -> object:
            rm = MagicMock()
            rm.getReferencesFrom.side_effect = lambda a: [
                _Ref(t) for t in mem_refs.get(a.getOffset(), [])
            ]
            rm.addMemoryReference.side_effect = lambda s, t, _rt, _st, _op: mem_refs.setdefault(
                s.getOffset(), []
            ).append(t.getOffset())
            return rm

    fake_classes: dict[str, object] = {
        "ghidra.program.model.address.AddressSet": _AddrSet,
        "ghidra.app.cmd.disassemble.DisassembleCommand": _DisasmCmd,
        "ghidra.app.cmd.function.CreateFunctionCmd": _CreateFnCmd,
        "ghidra.util.task.TaskMonitor": MagicMock(DUMMY="dummy"),
        "ghidra.program.model.symbol.RefType": MagicMock(DATA="DATA"),
        "ghidra.program.model.symbol.SourceType": MagicMock(ANALYSIS="ANALYSIS"),
    }
    monkeypatch.setattr("twdll._ghidra.runtime.jclass", lambda name: fake_classes[name])

    prog = _Prog()
    stats = run_pe32_reloc_recovery(prog)
    counts = dict(stats.counts)

    assert prog.committed is True
    assert stats.pass_name == AnalyzePassName.PE32_RELOC_RECOVERY
    # text_base+0x00 (reloc slot in .text) and +0x50 (memory disp32 switch table) skipped;
    # +0x10 (string cleared), +0x30 (undefined1 cleared), +0x28 (jmp), +0x40 (imm32) recovered.
    assert set(funcs) == {text_base + 0x10, text_base + 0x28, text_base + 0x30, text_base + 0x40}
    assert counts["cleared_data"] == 2
    assert counts["d2e_functions_created"] == 1
    assert counts["e2e_imm_functions_created"] == 1
    assert counts["branch_functions_created"] == 2
    assert counts["xrefs_added"] == 2
    assert mem_refs[rdata_base + 0x04] == [text_base + 0x10]
    assert mem_refs[rdata_base + 0x08] == [text_base + 0x10]
    assert mem_refs[text_base + 0x1A] == [text_base + 0x40]

    # Pointer types like "undefined *" must never be treated as clearable blocking data.
    from twdll._ghidra.analyze_passes.pe32_reloc_recovery import _is_clearable_blocking_data

    assert _is_clearable_blocking_data(_DataUnit("undefined *", text_base)) is False
    assert _is_clearable_blocking_data(_DataUnit("undefined1", text_base)) is True
    assert _is_clearable_blocking_data(_DataUnit("string", text_base)) is True


def test_analyze_records_provenance_warns_on_rev_change_and_invalidates_on_ghidra_upgrade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import twdll.analyze as analyze_mod

    ctx = _make_ctx(tmp_path)
    _stage_binary(ctx, BinaryName.ATTILA_LINUX_64)
    start_mock, _calls, _programs, _loader = _install_fake_pyghidra(monkeypatch)
    assert ctx.config.toolchain.ghidra_dir is not None
    props = ctx.config.toolchain.ghidra_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True)
    props.write_text(
        "application.version=12.2\napplication.release.name=PUBLIC\n", encoding="utf-8"
    )

    monkeypatch.setattr(analyze_mod, "read_twdll_rev", lambda _root: "aaaaaaaaaaaa1111")
    first = analyze(ctx)
    assert first.targets[0].skipped is False
    meta_payload = json.loads(
        ctx.paths.analyze_meta_path(BinaryName.ATTILA_LINUX_64).read_text(encoding="utf-8")
    )
    assert meta_payload["ghidra_version"] == "12.2_PUBLIC"
    assert meta_payload["twdll_rev"] == "aaaaaaaaaaaa1111"

    # Changing twdll_rev still skips, but surfaces a provenance warning.
    monkeypatch.setattr(analyze_mod, "read_twdll_rev", lambda _root: "bbbbbbbbbbbb2222")
    messages: list[str] = []
    second = analyze(ctx, on_progress=lambda e: messages.append(e.label))
    assert second.targets[0].skipped is True
    assert start_mock.call_count == 1
    assert any("twdll_rev changed" in msg and "--force" in msg for msg in messages)

    # Upgrading Ghidra invalidates the skip and re-runs analysis.
    props.write_text(
        "application.version=12.3\napplication.release.name=PUBLIC\n", encoding="utf-8"
    )
    third = analyze(ctx)
    assert third.targets[0].skipped is False
    meta_after = json.loads(
        ctx.paths.analyze_meta_path(BinaryName.ATTILA_LINUX_64).read_text(encoding="utf-8")
    )
    assert meta_after["ghidra_version"] == "12.3_PUBLIC"
    assert meta_after["twdll_rev"] == "bbbbbbbbbbbb2222"
