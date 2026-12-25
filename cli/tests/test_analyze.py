"""Unit tests for `twdll.analyze`."""

from __future__ import annotations

import json
import sys
from collections.abc import Generator, Iterable
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from unittest.mock import MagicMock, call

import pytest
from iced_x86 import Decoder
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
from twdll._ghidra.analyze_passes.pe32_call_sites import (
    IndirectCall,
    KnownCode,
    ProvenFunction,
    ResultUse,
    prove_function,
)
from twdll._ghidra.analyze_passes.pe32_float_registers import (
    FloatSignature,
    RegisterValue,
    find_float_signatures,
)
from twdll._ghidra.analyze_passes.pe32_reloc_recovery import run_pe32_reloc_recovery
from twdll._ghidra.analyze_passes.pe32_signatures import (
    CodeEvidence,
    DecompiledParameter,
    StoredSignature,
    _describe_indirect_calls,
    _high_function,
    _indirect_calls,
    _prove_functions,
    _settle_known_targets,
    choose_result_size,
    choose_signature,
    decode_exits,
    packed_stack_offsets,
    proven_argument_sizes,
    resolve_callee_pops,
    result_sizes,
    run_pe32_signatures,
)
from twdll._ghidra.runtime import StatsCollector
from twdll.analyze import analyze
from twdll.cli import app
from twdll.domain import (
    AnalyzePassName,
    BinaryName,
    FileSuffix,
    HostOS,
    PassStats,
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
    programs[0].getOptions.return_value.setInt.assert_called_once_with(
        "Decompiler Switch Analysis.Analysis Decompiler Timeout (sec)", 600
    )
    programs[0].endTransaction.assert_called_once_with(7, True)

    second = analyze(ctx)
    assert len(second.targets) == 1
    assert second.targets[0].analyzed is True
    assert second.targets[0].skipped is True
    assert start_mock.call_count == 1
    assert len(calls) == 1


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_analyze_pe32_turns_off_two_analyzers_and_raises_the_time_limits(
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
    # The passes open their own transactions; only the analyzer profile is under test here.
    monkeypatch.setitem(ANALYZE_PASSES, BinaryName.ATTILA_WINDOWS_32, ())

    result = analyze(ctx, binaries=(BinaryName.ATTILA_WINDOWS_32,))
    assert len(result.targets) == 1
    assert result.targets[0].binary == BinaryName.ATTILA_WINDOWS_32
    assert len(programs) == 1
    loader_builder.addLoaderArg.assert_not_called()
    options = programs[0].getOptions.return_value
    assert options.setBoolean.call_args_list == [
        call("Variadic Function Signature Override", False),
        call("Decompiler Parameter ID", False),
    ]
    assert options.setInt.call_args_list == [
        call("Decompiler Switch Analysis.Analysis Decompiler Timeout (sec)", 1800),
        call("Call Convention ID.Analysis Decompiler Timeout (sec)", 1800),
    ]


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


@pytest.mark.parametrize(("errors", "is_saved"), [(1, True), (2, False)])
def test_analyze_shows_errors_of_a_pass_and_refuses_too_many(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, errors: int, is_saved: bool
) -> None:
    ctx = _make_ctx(tmp_path)
    _stage_binary(ctx, BinaryName.ATTILA_LINUX_64)
    _install_fake_pyghidra(monkeypatch, analyzed_state=True)

    def _pass(_program: object) -> PassStats:
        stats = StatsCollector(AnalyzePassName.PE32_SIGNATURES)
        stats.inc("thiscall", 1000 - errors)
        for _ in range(errors):
            stats.record_error("store_signature", "10424c30", ValueError("no such type"))
        return stats.freeze()

    monkeypatch.setitem(ANALYZE_PASSES, BinaryName.ATTILA_LINUX_64, (_pass,))
    monkeypatch.chdir(tmp_path)
    toolchain = ctx.config.toolchain
    res = CliRunner().invoke(
        app,
        [
            "--ghidra-dir",
            str(toolchain.ghidra_dir),
            "--java-home",
            str(toolchain.java_home),
            "analyze",
        ],
    )
    assert (res.exit_code == 0) == is_saved
    assert ctx.paths.analyze_meta_path(BinaryName.ATTILA_LINUX_64).is_file() == is_saved
    assert "10424c30: ValueError: no such type" in res.output
    if is_saved:
        assert "pe32_signatures: 1 errors (thiscall 999)" in res.output
    else:
        assert "pe32_signatures: 2 of 1000 steps failed" in res.output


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


def test_analyze_passes_recover_functions_before_storing_signatures_on_windows_only() -> None:
    assert ANALYZE_PASSES[BinaryName.ATTILA_LINUX_64] == ()
    for binary in (
        BinaryName.ATTILA_WINDOWS_32,
        BinaryName.ROME2_WINDOWS_32,
        BinaryName.TOB_WINDOWS_32,
    ):
        assert ANALYZE_PASSES[binary] == (run_pe32_reloc_recovery, run_pe32_signatures)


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

        def equals(self, other: _AddrSet) -> bool:
            return self.addrs == other.addrs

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

        @staticmethod
        def getFunctionBody(_prog: object, entry: _Addr, _others: bool, _mon: object) -> _AddrSet:
            return _AddrSet(fn_spans[entry.getOffset()])

        @staticmethod
        def fixupFunctionBody(_prog: object, fn: _Func, _mon: object) -> bool:
            fn.getBody().addrs = set(fn_spans[fn.getEntryPoint().getOffset()])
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

    # The analysis after the recovery leaves the end of the first function in no function.
    lost_code = set(range(text_base + 0x1F, text_base + 0x26))
    analyzed: list[set[int]] = []

    def _analyze(_mon: object, _print: bool) -> None:
        analyzed.append(set(analysis_manager.reAnalyzeAll.call_args.args[0].addrs))
        funcs[text_base + 0x10].getBody().addrs -= lost_code

    analysis_manager = MagicMock()
    analysis_manager.startAnalysis.side_effect = _analyze
    fake_classes: dict[str, object] = {
        "ghidra.app.plugin.core.analysis.AutoAnalysisManager": MagicMock(
            getAnalysisManager=MagicMock(return_value=analysis_manager)
        ),
        "ghidra.app.script.GhidraScriptUtil": MagicMock(),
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
    # Auto-analysis already ran, so exactly the recovered bodies are handed back to it.
    assert analyzed == [set().union(*(fn_spans[va] for va in funcs))]
    assert counts["bodies_repaired"] == 1
    assert funcs[text_base + 0x10].getBody().addrs == fn_spans[text_base + 0x10]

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


def _ecx() -> DecompiledParameter:
    return DecompiledParameter("ECX", None, 4, "int *")


def _stack(offset: int, size: int = 4) -> DecompiledParameter:
    return DecompiledParameter(None, offset, size, f"stack{offset}")


@pytest.mark.parametrize(
    ("parameters", "callee_pop_bytes", "expected"),
    [
        # A method without stack arguments, and one that never reads its second argument.
        ((_ecx(),), 0, StoredSignature("__fastcall", ("int *",))),
        ((_ecx(), _stack(4)), 8, StoredSignature("__thiscall", ("stack4", None))),
        # RET N wins over what the decompiler thinks lies beyond it.
        ((_ecx(), _stack(4), _stack(8)), 4, StoredSignature("__thiscall", ("stack4",))),
        ((_stack(4, size=8),), 8, StoredSignature("__stdcall", ("stack4",))),
        (
            (DecompiledParameter("EDX", None, 4, "uint"),),
            0,
            StoredSignature("__fastcall", (None, "uint")),
        ),
        # Unknown exits: only a register argument is worth storing.
        ((_ecx(), _stack(8)), None, StoredSignature("__thiscall", (None, "stack8"))),
        ((_stack(4),), None, None),
        # No proof of any argument, and register conventions Ghidra has no name for.
        ((), 0, None),
        ((_ecx(), DecompiledParameter("EAX", None, 4, "int")), 0, None),
    ],
)
def test_choose_signature(
    parameters: tuple[DecompiledParameter, ...],
    callee_pop_bytes: int | None,
    expected: StoredSignature | None,
) -> None:
    assert choose_signature(parameters, callee_pop_bytes) == expected


@pytest.mark.parametrize(
    ("parameters", "pushed_bytes", "expected"),
    [
        ((), {4}, StoredSignature("__cdecl", (None,))),  # an argument it never reads
        ((), {0}, StoredSignature("__cdecl", ())),
        ((_stack(4),), set(), StoredSignature("__cdecl", ("stack4",))),
        ((_stack(4),), {8, 12}, None),  # variadic
        ((_stack(4), _stack(8)), {4}, None),  # contradiction
        ((), set(), None),
    ],
)
def test_choose_signature_of_cdecl_uses_sizes_proven_by_callers(
    parameters: tuple[DecompiledParameter, ...],
    pushed_bytes: set[int],
    expected: StoredSignature | None,
) -> None:
    assert choose_signature(parameters, 0, frozenset(pushed_bytes)) == expected


def test_packed_stack_offsets_leave_no_padding_before_eight_bytes() -> None:
    # f(char*, long long, bool, int): Ghidra puts the second parameter at offset 12.
    assert packed_stack_offsets([4, 8, 1, 4]) == [4, 8, 16, 20]
    assert packed_stack_offsets([]) == []


@pytest.mark.parametrize(
    ("code", "sizes"),
    [
        ("6a016a02e80000000083c408", [8]),  # push; push; call; add esp,8
        ("51e80000000059", [4]),  # push ecx; call; pop ecx
        ("e80000000090", [0]),  # no arguments, no cleanup
        ("6a01e8000000006a02e80000000083c408", []),  # one cleanup for two calls
    ],
)
def test_proven_argument_sizes(code: str, sizes: list[int]) -> None:
    assert [size for _, size in proven_argument_sizes([(0x1000, bytes.fromhex(code))])] == sizes


_UNDEFINED_BYTE = DecompiledParameter(None, 4, 1, "undefined1")


def _proven(
    *, reads_ecx: bool = False, argument_bytes: int = 0, only_pointed_at: Iterable[int] = ()
) -> ProvenFunction:
    pointed_at = frozenset(only_pointed_at)
    return ProvenFunction({}, {}, frozenset(), reads_ecx, argument_bytes, pointed_at, {}, 0)


@pytest.mark.parametrize(
    ("parameters", "callee_pop_bytes", "pushed_bytes", "proven", "expected"),
    [
        # The decompiler dropped a `this` that the code only stores.
        (
            [_stack(4)],
            4,
            set(),
            _proven(reads_ecx=True, argument_bytes=4),
            StoredSignature("__thiscall", ("stack4",)),
        ),
        ([], 0, set(), _proven(reads_ecx=True), StoredSignature("__fastcall", (None,))),
        # ECX plus arguments that the caller removes fits no convention.
        (
            [_stack(4)],
            0,
            set(),
            _proven(reads_ecx=True, argument_bytes=4),
            StoredSignature("__cdecl", ("stack4",)),
        ),
        # A structure by value reaches beyond what the decompiler shows.
        (
            [_stack(4)],
            0,
            set(),
            _proven(argument_bytes=12, only_pointed_at={4}),
            StoredSignature("__cdecl", ("stack4", None, None)),
        ),
        # Ghidra cannot declare this many arguments.
        (
            [_stack(4)],
            0,
            set(),
            _proven(argument_bytes=504),
            StoredSignature("__cdecl", ("stack4",)),
        ),
        # A call without cleanup proves nothing, and a larger cleanup covers a later call.
        (
            [_stack(4)],
            0,
            {0, 4},
            _proven(argument_bytes=4),
            StoredSignature("__cdecl", ("stack4",)),
        ),
        (
            [_stack(4)],
            0,
            {4, 8},
            _proven(argument_bytes=4),
            StoredSignature("__cdecl", ("stack4",)),
        ),
        # `printf(format, ...)` points behind its format; some callers pass the format alone.
        (
            [_stack(4)],
            0,
            {4, 12},
            _proven(argument_bytes=8, only_pointed_at={8}),
            StoredSignature("__cdecl", ("stack4",), has_varargs=True),
        ),
        # `sprintf(buffer, format, ...)` where every caller passes something to format.
        (
            [_stack(4), _stack(8)],
            0,
            {12, 16},
            _proven(argument_bytes=12, only_pointed_at={12}),
            StoredSignature("__cdecl", ("stack4", "stack8"), has_varargs=True),
        ),
        # `fwrite(buffer, ...)` hands on the address of its parameter; the decompiler sees one byte.
        (
            [_UNDEFINED_BYTE],
            0,
            set(),
            _proven(argument_bytes=4, only_pointed_at={4}),
            StoredSignature("__cdecl", (None,)),
        ),
        # `sscanf(text, format, ...)` that is called once, so its size looks fixed.
        (
            [_stack(4), _stack(8), DecompiledParameter(None, 12, 1, "char")],
            0,
            {16},
            _proven(argument_bytes=12, only_pointed_at={12}),
            StoredSignature("__cdecl", ("stack4", "stack8", None, None)),
        ),
        # The code reads one byte itself.
        (
            [_UNDEFINED_BYTE],
            0,
            set(),
            _proven(argument_bytes=4),
            StoredSignature("__cdecl", ("undefined1",)),
        ),
        # An empty function shared by several, a variadic one that reads its first optional argument
        # itself, and callers that contradict the code.
        ([], 0, {0, 8}, _proven(), None),
        ([_stack(4)], 0, {12, 28}, _proven(argument_bytes=8), None),
        ([_stack(4)], 0, {4}, _proven(argument_bytes=8), None),
    ],
)
def test_choose_signature_uses_what_machine_code_proves(
    parameters: list[DecompiledParameter],
    callee_pop_bytes: int,
    pushed_bytes: set[int],
    proven: ProvenFunction,
    expected: StoredSignature | None,
) -> None:
    signature = choose_signature(parameters, callee_pop_bytes, frozenset(pushed_bytes), proven)
    assert signature == expected


def test_callee_pops_follow_tail_jumps_and_skip_disagreeing_exits() -> None:
    entries = frozenset({0x1000, 0x2000, 0x3000, 0x4000})
    exits = {
        0x1000: decode_exits([(0x1000, bytes.fromhex("c20800"))], entries),  # ret 8
        0x2000: decode_exits([(0x2000, bytes.fromhex("e9fbefffff"))], entries),  # jmp 0x1000
        0x3000: decode_exits([(0x3000, bytes.fromhex("7401c3c20400"))], entries),  # ret / ret 4
        0x4000: decode_exits([(0x4000, bytes.fromhex("ebfe"))], entries),  # jmp to itself
    }
    assert exits[0x2000].tail_targets == {0x1000}
    assert resolve_callee_pops(exits, {}) == {0x1000: 8, 0x2000: 8}


def test_callee_pops_come_from_callers_only_where_no_ret_states_them() -> None:
    entries = frozenset({0x1000, 0x2000, 0x3000})
    exits = {
        0x1000: decode_exits([(0x1000, bytes.fromhex("ff6008"))], entries),  # jmp [eax+8]
        0x2000: decode_exits([(0x2000, bytes.fromhex("e9fbefffff"))], entries),  # jmp 0x1000
        0x3000: decode_exits([(0x3000, bytes.fromhex("c20800"))], entries),  # ret 8
    }
    shown_by_callers = {0x1000: 4, 0x3000: 12}
    assert resolve_callee_pops(exits, shown_by_callers) == {0x1000: 4, 0x2000: 4, 0x3000: 8}


_IMPORT_SLOT = 0x2000
_IMPORT_WITHOUT_ARGUMENTS = 0x2004
_IMPORT_WITH_ONE_ARGUMENT = 0x2008
_CONSTANT_POINTER = 0x3000
_POPS_NOTHING = 0x5000
_POPS_EIGHT = 0x10000
_STACK_PROBE = 0x4000


def _prove(code: str) -> ProvenFunction | None:
    """Walk a function at 0x1000."""
    insns = {int(insn.ip32): insn for insn in Decoder(32, bytes.fromhex(code), ip=0x1000)}
    known = KnownCode(
        entries=frozenset({0x1000, _POPS_NOTHING, _POPS_EIGHT}),
        callee_pops={_POPS_NOTHING: 0, _POPS_EIGHT: 8},
        noreturn=frozenset(),
        stack_probes=frozenset({_STACK_PROBE}),
        import_pops={
            _IMPORT_SLOT: None,
            _IMPORT_WITHOUT_ARGUMENTS: 0,
            _IMPORT_WITH_ONE_ARGUMENT: 4,
        },
        function_pointers={_CONSTANT_POINTER: _POPS_NOTHING},
    )
    return prove_function(0x1000, insns, {}, known)


def _prove_calls(code: str) -> list[IndirectCall]:
    """Return the indirect calls of a function at 0x1000 in address order."""
    facts = _prove(code)
    assert facts is not None
    return [call for _, call in sorted(facts.indirect_calls.items())]


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        # push esi; mov esi,ecx; push 1; mov eax,[esi]; mov ecx,esi; call [eax+8]; pop esi; ret
        ("568bf16a018b068bceff50085ec3", IndirectCall(True, 4)),
        # A null check reads ECX: mov ecx,[esp+4]; test ecx,ecx; je; mov eax,[ecx]; call [eax+8]
        ("8b4c240485c974058b01ff5008c3", IndirectCall(True, 0)),
        # COM: mov ecx,[esp+4]; mov eax,[ecx]; push ecx; call [eax+8]
        ("8b4c24048b0151ff5008c3", IndirectCall(False, 4)),
        # COM through ECX: mov eax,[esp+4]; mov ecx,[eax]; push eax; call [ecx+8]
        ("8b4424048b0850ff5108c3", IndirectCall(False, 4)),
        # A float argument and result: push ecx; movss [esp],xmm0; call [eax+8]; fstp [esp+4]
        ("8b4c24048b0151f30f110424ff5008d95c2404c3", IndirectCall(True, 4, returns_float=True)),
        # `this` saved next to a local whose address is passed: push esi; sub esp,8; mov esi,ecx;
        # mov [esp+4],ecx; mov eax,[esi]; lea edx,[esp]; push edx; mov ecx,[esp+8];
        # cmp [ecx+4],0; call [eax+8]; add esp,8; pop esi; ret
        (
            "5683ec088bf1894c24048b068d1424528b4c240883790400ff500883c4085ec3",
            IndirectCall(True, 4),
        ),
        # push 1; call eax; add esp,4: the caller cleans up
        ("6a01ffd083c404c3", IndirectCall(False, 4, caller_cleans_up=True)),
        # push 1; call eax; pop ecx: the short form of the same
        ("6a01ffd059c3", IndirectCall(False, 4, caller_cleans_up=True)),
        # push 1; push 2; call eax; pop ecx; pop ecx
        ("6a016a02ffd05959c3", IndirectCall(False, 8, caller_cleans_up=True)),
        # push ecx; push 1; call eax; pop ecx: here `pop ecx` removes a local variable
        ("516a01ffd059c3", IndirectCall(False, 4)),
        # A local object whose method table was stored just before: sub esp,8; mov [esp],0x3000;
        # push 1; lea ecx,[esp+4]; mov eax,[esp+4]; call [eax]; add esp,8; ret
        (
            "83ec08c70424003000006a018d4c24048b442404ff1083c408c3",
            IndirectCall(True, 4, has_known_table=True),
        ),
        # A frame pointer: push ebp; mov ebp,esp; push 1; ...; mov esp,ebp; pop ebp; ret
        ("558bec6a018b4d088b01ff50088be55dc3", IndirectCall(True, 4)),
        # `push 1` is for the direct call that follows and pops 8, not for the virtual one.
        ("6a018b4c24088b01ff500850e8efef0000c3", IndirectCall(True, 0)),
        # push 1; call [GetCurrentProcess]; push eax; call esi: both pushes are for `call esi`.
        ("6a01ff150420000050ffd6c3", IndirectCall(False, 8)),
        # `call [constant pointer]` is a known function, so `push 1` is for `call eax`.
        ("6a01ff1500300000ffd0c3", IndirectCall(False, 4)),
        # A function pointer in a global variable; ECX is left over: xor ecx,ecx; push 1; call [..]
        ("33c96a01ff1500600000c3", IndirectCall(False, 4)),
    ],
)
def test_prove_function_describes_indirect_calls(code: str, expected: IndirectCall) -> None:
    assert _prove_calls(code) == [expected]


def test_prove_function_leaves_out_imports() -> None:
    assert _prove_calls("6a01ff1500200000c3") == []  # push 1; call [import]; ret


def test_prove_function_names_the_import_called_through_a_register() -> None:
    # push esi; mov esi,[import]; push 1; call esi; pop esi; ret
    call = IndirectCall(takes_this=False, stack_bytes=4, import_slot=_IMPORT_WITH_ONE_ARGUMENT)
    assert _prove_calls("568b35082000006a01ffd65ec3") == [call]


@pytest.mark.parametrize(
    "code",
    [
        "6a01ffd058c3",  # push 1; call eax; pop eax; ret: the stack does not add up
        "565fffd0c3",  # push esi; pop edi; call eax; ret: EDI is not restored
        "ffd0ebfc",  # call eax in an endless loop: no exit to check
    ],
)
def test_prove_function_needs_a_balanced_exit(code: str) -> None:
    assert _prove(code) is None


def test_prove_function_shares_a_float_result_where_paths_meet() -> None:
    # je; call [eax+8]; jmp; call [eax+12]; fstp [esp+4]; ret
    calls = _prove_calls("7405ff5008eb03ff500cd95c2404c3")
    assert calls == [IndirectCall(False, 0, returns_float=True)] * 2


@pytest.mark.parametrize(
    "code",
    [
        # je; call [eax+12]; ret; call [eax+8]; je; jmp to that ret; fstp st0; ret
        "7404ff500cc3ff50087402ebf8ddd8c3",
        # The same with the first branch reversed, so the paths are followed in the other order.
        "7508ff50087406ddd8c3ff500cc3",
    ],
)
def test_prove_function_shares_a_float_result_in_any_order(code: str) -> None:
    calls = _prove_calls(code)
    assert calls == [IndirectCall(False, 0, returns_float=True)] * 2


@pytest.mark.parametrize(
    ("code", "reads_ecx", "argument_bytes", "only_pointed_at"),
    [
        # `this` is only stored: sub esp,4; mov [esp],ecx; add esp,4; ret
        ("83ec04890c2483c404c3", True, 0, set()),
        # `push ecx` only reserves a slot, and `or ecx,-1` ignores the old value.
        ("51f30f11042483c404c3", False, 0, set()),
        ("83c9ffc3", False, 0, set()),
        # A result comes back in the slot that `push ecx` reserved: push ecx; lea eax,[esp];
        # push eax; call 0x5000; add esp,4; mov ecx,[esp]; test ecx,ecx; pop ecx; ret
        ("518d042450e8f63f000083c4048b0c2485c959c3", False, 0, set()),
        # The second argument, before and after a push: mov eax,[esp+8]; push [esp+8]; pop eax; ret
        ("8b442408c3", False, 8, set()),
        ("ff74240858c3", False, 8, set()),
        # Eight bytes at the second argument: movsd xmm0,[esp+8]; ret
        ("f20f10442408c3", False, 12, set()),
        # The end of a structure passed by value: lea eax,[esp+0Ch]; ret
        ("8d44240cc3", False, 12, {12}),
        # A one-byte local in the last byte of an argument: lea eax,[esp+7]; ret
        ("8d442407c3", False, 4, set()),
        # A pointer to a structure passed by value: lea eax,[esp+4]; mov eax,[eax+8]; ret
        ("8d4424048b4008c3", False, 12, {4}),
        # Its address and its value: lea eax,[esp+4]; push eax; mov eax,[esp+8]; pop ecx; ret
        ("8d442404508b44240859c3", False, 4, set()),
        # A pointer to a local: sub esp,4; lea eax,[esp]; mov eax,[eax+8]; add esp,4; ret
        ("83ec048d04248b400883c404c3", False, 0, set()),
        # The frame in EBX: push ebx; mov ebx,esp; mov eax,[ebx+8]; pop ebx; ret
        ("538bdc8b43085bc3", False, 4, set()),
        # A callback: call [esp+4]; ret
        ("ff542404c3", False, 4, set()),
        # mov eax,2000h; call __alloca_probe; mov eax,[esp+10h]; add esp,2000h; ret: a local
        ("b800200000e8f62f00008b44241081c400200000c3", False, 0, set()),
    ],
)
def test_prove_function_reports_what_it_receives(
    code: str, reads_ecx: bool, argument_bytes: int, only_pointed_at: set[int]
) -> None:
    facts = _prove(code)
    assert facts is not None
    assert (facts.reads_ecx, facts.argument_bytes, facts.only_pointed_at) == (
        reads_ecx,
        argument_bytes,
        only_pointed_at,
    )


@pytest.mark.parametrize(
    ("after_call", "expected"),
    [
        ("84c0c3", ResultUse(1, True, True)),  # test al,al; ret: also returned, if the caller does
        ("894424048bc1c3", ResultUse(4, False, True)),  # mov [esp+4],eax; mov eax,ecx; ret
        ("894424048954240833c0c3", ResultUse(8, False, True)),  # ...; mov [esp+8],edx; xor eax,eax
        ("d95c2404c3", ResultUse(10, True, False)),  # fstp [esp+4]; ret
        ("d9442404c3", ResultUse(0, True, False)),  # fld [esp+4]; ret: ST0 holds another number
        ("83c8ffc3", ResultUse(0, False, True)),  # or eax,-1; ret
        ("7402eb0184c0c3", ResultUse(1, True, True)),  # je; jmp; test al,al; ret: read on one path
        ("e8f63f000084c0c3", ResultUse(1, True, True)),  # call 0x5000 again; test al,al; ret
    ],
)
def test_prove_function_reports_what_happens_to_a_result(
    after_call: str, expected: ResultUse
) -> None:
    facts = _prove("e8fb3f0000" + after_call)  # call 0x5000
    assert facts is not None
    assert facts.results == {_POPS_NOTHING: expected}


def test_a_function_returns_the_result_of_the_function_it_jumps_to() -> None:
    facts = _prove("e9fb3f0000")  # jmp 0x5000
    assert facts is not None
    assert facts.results == {_POPS_NOTHING: ResultUse(0, True, True)}


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("b800020000c3", 4),  # mov eax,200h; ret
        ("b001c3", 1),  # mov al,1; ret
        ("66b80100c3", 2),  # mov ax,1; ret
        # mov eax,[ecx+4]; test eax,eax; je; mov al,1; ret; ret: AL is 0 already on the other path
        ("8b410485c07403b001c3c3", 1),
        ("33c085c90f95c0c3", 4),  # xor eax,eax; test ecx,ecx; setne al; ret: no garbage in EAX
        ("32c085c90f95c0c3", 1),  # xor al,al; test ecx,ecx; setne al; ret
        # test ecx,ecx; je; xor eax,eax; ret; test dl,dl; setne al; ret: zero on the other path
        ("85c9740333c0c384d20f95c0c3", 1),
        ("e8fb3f0000c3", 0),  # call 0x5000; ret: the result of another function
        ("b001e8f93f0000c3", 0),  # mov al,1; call 0x5000; ret
        ("b001e9f93f0000", 0),  # mov al,1; jmp 0x5000
    ],
)
def test_prove_function_reports_how_much_of_eax_it_returns(code: str, expected: int) -> None:
    facts = _prove(code)
    assert facts is not None
    assert facts.returned_bytes == expected


def test_result_sizes_follow_functions_that_hand_on_a_result() -> None:
    def calls(results: dict[int, ResultUse]) -> ProvenFunction:
        return replace(_proven(), results=results)

    handed_on = ResultUse(0, eax_is_returned=True, st0_is_returned=False)
    proven = {
        # The callers read one byte of 0x2000 and ST0 of 0x3000. Nobody reads 0x6000.
        0x1000: calls({0x2000: ResultUse(1), 0x3000: ResultUse(10), 0x6000: ResultUse()}),
        # 0x2000 ends with the result of 0x4000. 0x3000 returns another number than 0x5000 did.
        0x2000: calls({0x4000: handed_on}),
        0x3000: calls({0x5000: handed_on}),
    }
    assert result_sizes(proven) == {0x2000: 1, 0x3000: 10, 0x4000: 1}


@pytest.mark.parametrize(
    ("decompiled_bytes", "read_bytes", "returned_bytes", "expected"),
    [
        (0, 0, 1, None),  # void, and no caller reads a result: AL holds a leftover
        (0, 1, 0, 1),
        (0, 1, 4, 4),
        (0, 4, 0, 4),
        (0, 10, 4, 10),
        (4, 1, 0, 1),  # a bool shown as 4 bytes
        (4, 0, 1, 1),  # the same, but only called through a pointer
        (4, 0, 2, None),  # copying 16-bit numbers leaves one in AX
        (4, 1, 4, None),  # `_fpclass` returns 200h, and its callers test one byte
        (4, 4, 1, None),
        (4, 0, 0, None),
        (1, 1, 1, 1),  # right now, but the decompiler can change its mind
        (4, 4, 4, None),
        (4, 8, 4, None),
        (10, 1, 1, None),  # a float result: EAX holds a leftover
    ],
)
def test_choose_result_size_needs_a_proof_in_machine_code(
    decompiled_bytes: int, read_bytes: int, returned_bytes: int, expected: int | None
) -> None:
    assert choose_result_size(decompiled_bytes, read_bytes, returned_bytes) == expected


def test_a_single_reader_among_very_many_callers_is_a_mistake() -> None:
    ignores = replace(_proven(), results={0x2000: ResultUse()})
    reads = replace(_proven(), results={0x2000: ResultUse(4)})
    assert result_sizes({0: reads} | dict.fromkeys(range(1, 100), ignores)) == {0x2000: 4}
    assert result_sizes({0: reads} | dict.fromkeys(range(1, 101), ignores)) == {}


def test_prove_function_shows_what_a_callee_without_ret_pops() -> None:
    # push 1; call 0x6000; ret
    facts = _prove("6a01e8f94f0000c3")
    assert facts is not None
    assert facts.callee_pops == {(0x6000, 4)}


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        # mov ecx,[ecx+14h]; mov eax,[ecx]; jmp [eax+40h]: a method of a member
        ("8b49148b01ff6040", {0x1005: True}),
        # mov eax,[esp+4]; jmp [eax+8]: a callback
        ("8b442404ff6008", {0x1004: False}),
        # xor ecx,ecx; inc ecx; jmp [global variable]: ECX was a loop counter
        ("33c941ff2500600000", {0x1003: False}),
        # jmp [import], jmp [constant pointer]
        ("ff2500200000", {}),
        ("ff2500300000", {}),
    ],
)
def test_prove_function_reports_jumps_to_a_method(code: str, expected: dict[int, bool]) -> None:
    facts = _prove(code)
    assert facts is not None
    assert facts.tail_calls == expected


def test_a_jump_to_a_method_passes_the_arguments_of_the_function() -> None:
    facts = replace(_proven(), tail_calls={0x1005: True, 0x1015: False})
    program, function = MagicMock(), MagicMock()
    function.getEntryPoint().getOffset.return_value = 0x1000
    program.getFunctionManager().getFunctions.return_value = [function]
    evidence = CodeEvidence({0x1000: 8}, {}, {0x1000: facts}, {}, {})
    assert list(_indirect_calls(program, evidence)) == [
        (function, {0x1005: IndirectCall(True, 8), 0x1015: IndirectCall(False, 8)})
    ]


def test_a_jump_to_an_imported_function_leaves_the_function() -> None:
    # A lock guard: push ebx; mov ebx,[ecx]; push 1; call [ebx]; pop ebx; jmp [LeaveCriticalSection]
    code = bytes.fromhex("538b196a01ff135bff2500200000")
    imported = MagicMock(isMemoryAddress=MagicMock(return_value=False), getOffset=lambda: 0x1F)
    program = MagicMock()
    program.getListing().getInstructionAt().getFlows.return_value = [imported]
    known = KnownCode(
        entries=frozenset({0x1000}),
        callee_pops={},
        noreturn=frozenset(),
        stack_probes=frozenset(),
        import_pops={},
        function_pointers={},
    )
    stats = StatsCollector(AnalyzePassName.PE32_SIGNATURES)
    proven = _prove_functions(program, {0x1000: [(0x1000, code)]}, known, stats)
    assert proven[0x1000].indirect_calls == {0x1005: IndirectCall(takes_this=True, stack_bytes=4)}


def test_calls_become_direct_only_if_ghidra_still_finds_their_target_at_the_end() -> None:
    unknown = IndirectCall(takes_this=True, stack_bytes=4)
    through_table = replace(unknown, has_known_table=True)
    calls = {0x1000: unknown, 0x1010: through_table, 0x1020: through_table}
    store = MagicMock()
    stats = StatsCollector(AnalyzePassName.PE32_SIGNATURES)

    store.resolved_by_ghidra.return_value = {0x1010: "first", 0x1020: "second"}
    left_alone = _describe_indirect_calls(store, [("function", calls)], stats)
    assert left_alone == [("function", {0x1010: through_table, 0x1020: through_table})]
    assert [call.args[1] for call in store.write.call_args_list] == [0x1000]

    # The stored signatures made Ghidra lose one of the two targets.
    store.resolved_by_ghidra.return_value = {0x1020: "second"}
    _settle_known_targets(store, left_alone, stats)
    store.make_direct.assert_called_once_with(0x1020, "second")
    assert [call.args[1] for call in store.write.call_args_list] == [0x1000, 0x1010]


_FLOAT_XMM0 = RegisterValue("XMM0_Da", "float")
_DOUBLE_XMM0 = RegisterValue("XMM0_Qa", "double")


@pytest.mark.parametrize(
    ("callee", "after_call", "expected"),
    [
        # cvttss2si eax,xmm0: `float` to `int`, and the caller goes on with EAX
        ("f30f2cc0c3", "50", FloatSignature((_FLOAT_XMM0,), None)),
        # mulss xmm0,xmm1; the caller stores a `float`: movss [esp],xmm0
        (
            "f30f59c1c3",
            "f30f110424",
            FloatSignature((_FLOAT_XMM0, RegisterValue("XMM1_Da", "float")), _FLOAT_XMM0),
        ),
        # andps xmm0,[2000h] does not tell the type; the caller does: movsd [esp],xmm0
        ("0f540500200000c3", "f20f110424", FloatSignature((_DOUBLE_XMM0,), _DOUBLE_XMM0)),
        # cvtsi2sd xmm0,ecx; cvtsi2sd xmm1,edx; addsd xmm0,xmm1: a 64-bit integer to `double`
        (
            "f20f2ac1f20f2acaf20f58c1c3",
            "f20f110424",
            FloatSignature(
                (RegisterValue("ECX", "undefined4"), RegisterValue("EDX", "undefined4")),
                _DOUBLE_XMM0,
            ),
        ),
        # mulss xmm0,xmm0; unpcklps xmm0,xmm0; the caller copies both numbers: movaps xmm1,xmm0
        (
            "f30f59c00f14c0c3",
            "0f28c8",
            FloatSignature((_FLOAT_XMM0,), RegisterValue("XMM0_Qa", "undefined8")),
        ),
        # mov eax,[esp+4]: XMM0 still holds what the caller had there, which it then stores
        ("8b442404c3", "f30f110424", None),
        # xorps xmm0,xmm0; addss xmm0,[esp+4]: XMM0 is written first, and the caller replaces it
        ("0f57c0f30f58442404c3", "0f57c0", None),
        # movups [esp-20h],xmm2; mulss xmm0,xmm0: hand-written code with registers of its own
        ("0f115424e0f30f59c0c3", "f30f110424", None),
    ],
)
def test_find_float_signatures(
    callee: str, after_call: str, expected: FloatSignature | None
) -> None:
    code = bytes.fromhex(callee)
    call = b"\xe8" + (0x1000 - 0x1105).to_bytes(4, "little", signed=True)
    caller = call + bytes.fromhex(after_call) + b"\xc3"
    found = find_float_signatures({0x1000: [(0x1000, code)], 0x1100: [(0x1100, caller)]})
    assert found == ({} if expected is None else {0x1000: expected})


@pytest.mark.parametrize(
    ("outcomes", "expected"),
    [
        (["function"], "function"),
        (["error", "function"], "function"),
        (["error", "error"], None),
        # Another half hour would end the same way.
        (["timeout"], None),
    ],
)
def test_high_function_tries_an_error_once_more_but_not_a_timeout(
    outcomes: list[str], expected: str | None
) -> None:
    decompiler = MagicMock()
    decompiler.decompileFunction.side_effect = [
        MagicMock(
            getHighFunction=MagicMock(return_value=outcome if outcome == "function" else None),
            isTimedOut=MagicMock(return_value=outcome == "timeout"),
        )
        for outcome in outcomes
    ]

    assert _high_function(decompiler, "FUN_101af790", "monitor") == expected
    assert decompiler.decompileFunction.call_args_list == [
        call("FUN_101af790", 1800, "monitor")
    ] * len(outcomes)
