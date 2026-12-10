"""Parametrized cross-platform tests (Linux & Windows) for Slice 1: init, status, clean."""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import tarfile
import zipfile
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest
from typer.testing import CliRunner

import twdll.init as init_mod
from twdll.cli import app, parse_target_selection
from twdll.database import (
    finalize_extract_staging_db,
    init_extract_staging_db,
    list_sqlite_tables,
)
from twdll.domain import (
    BINARY_SPECS,
    SELECTABLE_TARGETS,
    STEAM_CONSOLE_URL,
    Address,
    ArtifactState,
    BinaryArch,
    BinaryName,
    BinarySource,
    CleanTarget,
    ExtractMeta,
    HostOS,
    ProgressCallback,
    ProgressEvent,
    ProgressKind,
    StepName,
    ToolchainConfig,
    ToolName,
    ToolSource,
    WorkspaceConfig,
    WorkspaceContext,
    active_binaries,
    compute_file_sha256,
    normalize_targets,
    resolve_toolchain,
    verify_binary_header,
)
from twdll.init import clean, init, status

runner = CliRunner()


def make_fake_elf64(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    struct.pack_into("<H", header, 18, 0x3E)  # EM_X86_64
    path.write_bytes(bytes(header))
    return path


def make_fake_pe32(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = bytearray(128)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 64)
    header[64:68] = b"PE\x00\x00"
    struct.pack_into("<H", header, 68, 0x014C)  # IMAGE_FILE_MACHINE_I386
    path.write_bytes(bytes(header))
    return path


def _populate_fake_steam_libraries(steam_root: Path, second_library: Path) -> None:
    steamapps = steam_root / "steamapps"
    steamapps.mkdir(parents=True)
    (second_library / "steamapps").mkdir(parents=True)

    vdf_text = (
        '"libraryfolders"\n{\n'
        f'  "0"\n  {{\n    "path" "{steam_root.as_posix()}"\n  }}\n'
        f'  "1"\n  {{\n    "path" "{second_library.as_posix()}"\n  }}\n'
        "}\n"
    )
    (steamapps / "libraryfolders.vdf").write_text(vdf_text, encoding="utf-8")

    make_fake_elf64(steamapps / "common" / "Total War Attila" / "Attila")
    make_fake_pe32(steamapps / "content" / "app_325610" / "depot_325612" / "empire.retail.dll")

    acf_text = '"AppState"\n{\n  "appid" "214950"\n  "installdir" "Custom Rome II Folder"\n}\n'
    (second_library / "steamapps" / "appmanifest_214950.acf").write_text(acf_text, encoding="utf-8")
    make_fake_pe32(
        second_library / "steamapps" / "common" / "Custom Rome II Folder" / "empire.retail.dll"
    )


def test_verify_binary_header(tmp_path: Path) -> None:
    elf_file = make_fake_elf64(tmp_path / "Attila")
    pe_file = make_fake_pe32(tmp_path / "empire.retail.dll")
    bad_file = tmp_path / "corrupt.bin"
    bad_file.write_bytes(b"not a binary")

    assert verify_binary_header(elf_file, BinaryArch.ELF64) is True
    assert verify_binary_header(elf_file, BinaryArch.PE32) is False
    assert verify_binary_header(pe_file, BinaryArch.PE32) is True
    assert verify_binary_header(pe_file, BinaryArch.ELF64) is False
    assert verify_binary_header(bad_file, BinaryArch.ELF64) is False
    assert verify_binary_header(bad_file, BinaryArch.PE32) is False


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_steam_discovery_and_staging_across_os(
    tmp_path: Path, host_os: HostOS, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(init_mod, "_windows_registry_steam_roots", lambda: ())
    if host_os is HostOS.WINDOWS:
        monkeypatch.setattr(init_mod, "default_steam_roots", lambda *_: ())
    workspace_root = tmp_path / "workspace"
    workspace_root.mkdir()
    home_dir = tmp_path / "home"
    home_dir.mkdir()

    steam_root = (
        home_dir / ".local" / "share" / "Steam"
        if host_os is HostOS.LINUX
        else tmp_path / "ProgramFilesSteam"
    )
    _populate_fake_steam_libraries(steam_root, tmp_path / "steam_lib_2")

    extra = (steam_root,) if host_os is HostOS.WINDOWS else None
    roots = init_mod.candidate_steam_roots(host_os, home_dir=home_dir, extra_roots=extra)
    steamapps_dirs = init_mod.discover_steamapps_dirs(roots)

    ctx = replace(WorkspaceContext.from_root(workspace_root), host_os=host_os)
    paths = ctx.paths
    binaries = init_mod.resolve_all_binaries(ctx, steamapps_dirs, stage=True)
    by_name = {b.name: b for b in binaries}

    for found in (
        BinaryName.ATTILA_LINUX_64,
        BinaryName.ATTILA_WINDOWS_32,
        BinaryName.ROME2_WINDOWS_32,
    ):
        assert by_name[found].staged is True
        assert by_name[found].source is BinarySource.STEAM

    assert by_name[BinaryName.TOB_WINDOWS_32].staged is False
    assert by_name[BinaryName.TOB_WINDOWS_32].source is BinarySource.MISSING
    assert verify_binary_header(
        paths.staged_binary_path(BinaryName.ATTILA_LINUX_64),
        BinaryArch.ELF64,
    )
    assert verify_binary_header(
        paths.staged_binary_path(BinaryName.ATTILA_WINDOWS_32),
        BinaryArch.PE32,
    )
    assert verify_binary_header(
        paths.staged_binary_path(BinaryName.ROME2_WINDOWS_32),
        BinaryArch.PE32,
    )
    assert paths.staged_binary_path(BinaryName.ATTILA_LINUX_64).parent == paths.binaries_dir
    assert paths.staged_binary_path(BinaryName.ATTILA_WINDOWS_32).parent == paths.binaries_dir


def _write_fake_rust_tar_gz(destination: Path, host_os: HostOS, scratch_dir: Path) -> None:
    cargo_exe = "cargo.exe" if host_os is HostOS.WINDOWS else "cargo"
    rustc_exe = "rustc.exe" if host_os is HostOS.WINDOWS else "rustc"
    triple = "x86_64-pc-windows-gnu" if host_os is HostOS.WINDOWS else "x86_64-unknown-linux-gnu"
    top = f"rust-1.95.0-{triple}"
    rust_scratch = scratch_dir / f"rust_fake_{host_os.value}"
    rust_scratch.mkdir(parents=True, exist_ok=True)
    cargo_file = rust_scratch / cargo_exe
    rustc_file = rust_scratch / rustc_exe
    manifest_file = rust_scratch / "manifest.in"
    cargo_file.write_text("echo cargo", encoding="utf-8")
    rustc_file.write_text("echo rustc", encoding="utf-8")
    manifest_file.write_text("file:bin/cargo\n", encoding="utf-8")
    with tarfile.open(destination, "w:gz") as tar:
        tar.add(cargo_file, arcname=f"{top}/cargo/bin/{cargo_exe}")
        tar.add(rustc_file, arcname=f"{top}/rustc/bin/{rustc_exe}")
        tar.add(manifest_file, arcname=f"{top}/cargo/manifest.in")
        hardlink = tarfile.TarInfo(name=f"{top}/rustc/bin/rustc-link")
        hardlink.type = tarfile.LNKTYPE
        hardlink.linkname = f"{top}/rustc/bin/{rustc_exe}"
        tar.addfile(hardlink)
        if host_os is HostOS.WINDOWS:
            gcc_file = rust_scratch / "gcc.exe"
            gcc_file.write_text("echo gcc", encoding="utf-8")
            tar.add(gcc_file, arcname=f"{top}/rust-mingw/bin/gcc.exe")


def _write_fake_tool_archive(
    url: str,
    destination: Path,
    host_os: HostOS,
    scratch_dir: Path,
) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if "rust" in url.lower():
        _write_fake_rust_tar_gz(destination, host_os, scratch_dir)
        return
    if destination.name.endswith(".tar.gz"):
        exe = "java.exe" if host_os is HostOS.WINDOWS else "java"
        inner_file = scratch_dir / exe
        inner_file.write_text("echo java", encoding="utf-8")
        with tarfile.open(destination, "w:gz") as tar:
            tar.add(inner_file, arcname=f"jdk-25.0.5.1+2/bin/{exe}")
        return

    if "zig" in url.lower():
        inner_file = scratch_dir / "zig"
        inner_file.write_text("echo zig", encoding="utf-8")
        inner_file.chmod(0o755)
        with tarfile.open(destination, "w:xz") as tar:
            tar.add(inner_file, arcname="zig-linux-x86_64-0.14.0/zig")
        return

    with zipfile.ZipFile(destination, "w") as archive:
        if "ghidra" in url.lower():
            script = "analyzeHeadless.bat" if host_os is HostOS.WINDOWS else "analyzeHeadless"
            archive.writestr(f"ghidra_12.2_PUBLIC/support/{script}", "echo ghidra")
        elif "llvm-mingw" in url.lower():
            archive.writestr("llvm-mingw-20261117-msvcrt-x86_64/bin/gcc.exe", "echo gcc")
        else:
            exe = "java.exe" if host_os is HostOS.WINDOWS else "java"
            archive.writestr(f"jdk-25.0.5.1+2/bin/{exe}", "echo java")


def _assert_provisioned_c_toolchain(tools_dir: Path, host_os: HostOS) -> None:
    if host_os is HostOS.WINDOWS:
        assert (tools_dir / "llvm-mingw-20261117-msvcrt-x86_64" / "bin" / "gcc.exe").is_file()
        return
    zig_root = tools_dir / "zig-linux-x86_64-0.14.0"
    assert (zig_root / "zig").is_file()
    assert (zig_root / "bin" / "cc").is_file()
    assert (zig_root / "bin" / "ar").is_file()


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_toolchain_provisioning_and_resolution_without_path(
    tmp_path: Path, host_os: HostOS
) -> None:
    ghidra_ctx = replace(
        WorkspaceContext.from_root(tmp_path / "workspace"),
        config=WorkspaceConfig(),
        host_os=host_os,
    )
    events: list[ProgressEvent] = []

    def downloader(url: str, destination: Path, on_progress: ProgressCallback) -> None:
        on_progress(
            ProgressEvent(
                kind=ProgressKind.DOWNLOAD,
                task_key=f"download:{destination.name}",
                label=f"Downloading {destination.name}",
                completed=1024,
                total=1024,
            )
        )
        _write_fake_tool_archive(url, destination, host_os, tmp_path)

    ghidra_status = init_mod.provision_toolchain(
        ctx=ghidra_ctx,
        downloader=downloader,
        on_progress=events.append,
    )
    assert ghidra_status.ready is True
    assert any(e.kind is ProgressKind.DOWNLOAD for e in events)
    assert any(e.kind is ProgressKind.EXTRACT_ARCHIVE for e in events)
    for tool in ghidra_status.tools:
        assert tool.ready is True
        assert tool.source is ToolSource.PORTABLE
    rust_root = ghidra_ctx.paths.tools_dir / "rust-1.95.0"
    rustc_exe = "rustc.exe" if host_os is HostOS.WINDOWS else "rustc"
    assert (rust_root / "bin" / rustc_exe).is_file()
    assert (rust_root / "bin" / "rustc-link").is_file()
    assert not (rust_root / "manifest.in").exists()
    if host_os is HostOS.WINDOWS:
        assert (rust_root / "bin" / "gcc.exe").is_file()
    _assert_provisioned_c_toolchain(ghidra_ctx.paths.tools_dir, host_os)

    ws_status = status(ghidra_ctx, steam_roots=())
    assert ws_status.host_os is host_os


def test_step_directory_clean_mapping(tmp_path: Path) -> None:
    ctx = WorkspaceContext.from_root(tmp_path)
    paths = ctx.paths
    init_mod.save_config(ctx)

    (paths.uv_dir / "bin").mkdir(parents=True)
    for step in StepName:
        step_dir = paths.step_dir(step)
        step_dir.mkdir(parents=True)
        (step_dir / "marker.txt").write_text(step.value, encoding="utf-8")

    res_analyze = clean(ctx, CleanTarget.ANALYZE)
    assert res_analyze.removed_directories == (paths.analyze_dir,)
    assert not paths.analyze_dir.exists()
    assert paths.init_dir.exists()
    assert paths.extract_dir.exists()
    assert paths.uv_dir.exists()

    res_all = clean(ctx, CleanTarget.ALL)
    assert len(res_all.removed_directories) == len(StepName) - 1
    for step in StepName:
        assert not paths.step_dir(step).exists()
    assert paths.uv_dir.exists()
    assert paths.config_file.is_file()


def test_workspace_context_from_root_and_cli_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_steam_roots(_host_os: HostOS) -> tuple[Path, ...]:
        return ()

    monkeypatch.setattr(init_mod, "candidate_steam_roots", fake_steam_roots)
    ctx = WorkspaceContext.from_root(tmp_path)
    assert ctx.root == tmp_path

    custom_ghidra = tmp_path / "custom_ghidra"
    monkeypatch.chdir(tmp_path)
    override_out = runner.invoke(
        app,
        ["--ghidra-dir", str(custom_ghidra), "status", "--json"],
    )
    assert override_out.exit_code == 0
    payload = cast("dict[str, object]", json.loads(override_out.stdout))
    toolchain = cast("dict[str, object]", payload["toolchain"])
    tools = cast("list[dict[str, object]]", toolchain["tools"])
    assert tools[0]["path"] == str(custom_ghidra)
    assert tools[0]["source"] == ToolSource.TOML.value


def test_cli_init_status_clean_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_steam_roots(_host_os: HostOS) -> tuple[Path, ...]:
        return ()

    monkeypatch.setattr(init_mod, "candidate_steam_roots", fake_steam_roots)
    monkeypatch.chdir(tmp_path)
    init_out = runner.invoke(
        app,
        [
            "init",
            "--no-toolchain",
            "--no-binaries",
            "--json",
        ],
    )
    assert init_out.exit_code == 0
    init_payload = cast("dict[str, object]", json.loads(init_out.stdout))
    assert init_payload["config_created"] is True
    assert "decompiler" not in init_payload

    status_out = runner.invoke(
        app,
        ["status", "--json"],
    )
    assert status_out.exit_code == 0
    status_payload = cast("dict[str, object]", json.loads(status_out.stdout))
    assert status_payload["config_exists"] is True
    assert "decompiler" not in status_payload

    clean_out = runner.invoke(
        app,
        ["clean", CleanTarget.INIT.value, "--json"],
    )
    assert clean_out.exit_code == 0
    clean_payload = cast("dict[str, object]", json.loads(clean_out.stdout))
    assert clean_payload["target"] == CleanTarget.INIT.value
    removed = cast("list[str]", clean_payload["removed_directories"])
    assert len(removed) == 1
    nonexistent_db = WorkspaceContext.from_root(tmp_path).paths.extract_db_path(
        BinaryName.ATTILA_LINUX_64,
    )
    assert list_sqlite_tables(nonexistent_db) == ()


def test_init_launches_steam_console_and_copies_depot_command_when_attila_linux_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    launched: list[tuple[str, HostOS]] = []

    def fake_open_depot_console(depot_command: str, host_os: HostOS) -> tuple[bool, bool]:
        launched.append((depot_command, host_os))
        return True, True

    def fake_steam_roots(_host_os: HostOS) -> tuple[Path, ...]:
        return ()

    monkeypatch.setattr(init_mod, "open_depot_console", fake_open_depot_console)
    monkeypatch.setattr(init_mod, "candidate_steam_roots", fake_steam_roots)

    ctx = WorkspaceContext.from_root(tmp_path)
    res = init(ctx, skip_toolchain=True, skip_binaries=False)
    expected_cmd = BINARY_SPECS[BinaryName.ATTILA_LINUX_64].depot_command
    assert expected_cmd is not None
    assert launched == [(expected_cmd, ctx.host_os)]

    by_name = {b.name: b for b in res.binaries}
    attila_linux = by_name[BinaryName.ATTILA_LINUX_64]
    assert attila_linux.staged is False
    assert attila_linux.depot_command == expected_cmd
    assert attila_linux.instruction is not None
    assert STEAM_CONSOLE_URL in attila_linux.instruction
    assert expected_cmd in attila_linux.instruction
    assert "copied" in attila_linux.instruction
    assert by_name[BinaryName.TOB_WINDOWS_32].depot_command is not None
    assert by_name[BinaryName.TOB_WINDOWS_32].instruction is not None


def test_init_stages_binaries_before_provisioning_toolchain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order: list[str] = []

    def fake_steam_roots(_host_os: HostOS) -> tuple[Path, ...]:
        return ()

    def fake_open_depot_console(_cmd: str, _host_os: HostOS) -> tuple[bool, bool]:
        order.append("binaries")
        return True, True

    def fake_provision_toolchain(
        ctx: WorkspaceContext,
        on_progress: ProgressCallback = init_mod.noop_progress,
    ) -> object:
        _ = on_progress
        order.append("toolchain")
        return resolve_toolchain(ctx)

    monkeypatch.setattr(init_mod, "candidate_steam_roots", fake_steam_roots)
    monkeypatch.setattr(init_mod, "open_depot_console", fake_open_depot_console)
    monkeypatch.setattr(init_mod, "provision_toolchain", fake_provision_toolchain)

    init(WorkspaceContext.from_root(tmp_path), skip_toolchain=False, skip_binaries=False)
    assert order == ["binaries", "toolchain"]


def test_open_steam_console_linux_uses_systemd_run(monkeypatch: pytest.MonkeyPatch) -> None:
    ran: list[tuple[str, ...]] = []

    def fake_which(name: str) -> str | None:
        mapping = {"steam": "/usr/bin/steam", "systemd-run": "/usr/bin/systemd-run"}
        return mapping.get(name)

    def fake_run(cmd: tuple[str, ...], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        ran.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(shutil, "which", fake_which)
    monkeypatch.setattr(subprocess, "run", fake_run)

    assert init_mod.open_steam_console(HostOS.LINUX) is True
    assert ran == [
        (
            "/usr/bin/systemd-run",
            "--user",
            "--collect",
            "--no-block",
            "--",
            "/usr/bin/steam",
            "-console",
            STEAM_CONSOLE_URL,
        )
    ]


def test_open_steam_console_windows_uses_startfile(monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[str] = []

    def fake_startfile(url: str) -> None:
        started.append(url)

    monkeypatch.setattr(os, "startfile", fake_startfile, raising=False)

    assert init_mod.open_steam_console(HostOS.WINDOWS) is True
    assert started == [STEAM_CONSOLE_URL]


@pytest.mark.parametrize(
    ("host_os", "expected_cmd"),
    [
        (HostOS.LINUX, ("xclip", "-selection", "clipboard")),
        (HostOS.WINDOWS, ("clip.exe",)),
    ],
)
def test_copy_to_clipboard_across_os(
    monkeypatch: pytest.MonkeyPatch,
    host_os: HostOS,
    expected_cmd: tuple[str, ...],
) -> None:
    calls: list[tuple[tuple[str, ...], object, object, object]] = []

    def fake_which(name: str) -> str | None:
        return "/usr/bin/xclip" if name == "xclip" else None

    def fake_run(
        cmd: tuple[str, ...],
        *,
        input: str,
        stdout: object,
        stderr: object,
        **_kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        calls.append((cmd, input, stdout, stderr))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(shutil, "which", fake_which)
    monkeypatch.setattr(subprocess, "run", fake_run)

    assert (
        init_mod.copy_to_clipboard("download_depot 325610 325624 3804137149572368482", host_os)
        is True
    )
    assert calls == [
        (
            expected_cmd,
            "download_depot 325610 325624 3804137149572368482",
            subprocess.DEVNULL,
            subprocess.DEVNULL,
        )
    ]


def test_targets_config_roundtrip_and_active_binaries(tmp_path: Path) -> None:
    ctx = replace(
        WorkspaceContext.from_root(tmp_path),
        config=WorkspaceConfig(targets=(BinaryName.ROME2_WINDOWS_32,)),
    )
    init_mod.save_config(ctx)

    reloaded = WorkspaceContext.from_root(tmp_path)
    assert reloaded.config.targets == (BinaryName.ROME2_WINDOWS_32,)
    assert active_binaries(reloaded.config) == (
        BinaryName.ATTILA_LINUX_64,
        BinaryName.ROME2_WINDOWS_32,
    )
    resolved = init_mod.resolve_all_binaries(reloaded, (), stage=False)
    assert tuple(b.name for b in resolved) == (
        BinaryName.ATTILA_LINUX_64,
        BinaryName.ROME2_WINDOWS_32,
    )

    with pytest.raises(ValueError, match="Select at least one target"):
        normalize_targets((BinaryName.ATTILA_LINUX_64,))


def test_linux_steamrt64_depot_auto_discovery(tmp_path: Path) -> None:
    steam_root = tmp_path / "Steam"
    depot_bin = (
        steam_root
        / "steamrt64"
        / "steamapps"
        / "content"
        / "app_325610"
        / "depot_325624"
        / "Attila"
    )
    make_fake_elf64(depot_bin)

    steamapps_dirs = init_mod.discover_steamapps_dirs((steam_root,), host_os=HostOS.LINUX)
    ctx = replace(
        WorkspaceContext.from_root(tmp_path / "ws"),
        config=WorkspaceConfig(targets=(BinaryName.ROME2_WINDOWS_32,)),
        host_os=HostOS.LINUX,
    )
    ctx.root.mkdir()
    resolved = init_mod.resolve_all_binaries(ctx, steamapps_dirs, stage=True)
    by_name = {b.name: b for b in resolved}
    assert by_name[BinaryName.ATTILA_LINUX_64].staged is True
    assert by_name[BinaryName.ATTILA_LINUX_64].source is BinarySource.STEAM
    assert by_name[BinaryName.ATTILA_LINUX_64].discovered_path == depot_bin


def test_wizard_parse_target_selection() -> None:
    defaults = (BinaryName.ATTILA_WINDOWS_32,)
    assert parse_target_selection("", defaults) == defaults
    assert parse_target_selection("all", defaults) == SELECTABLE_TARGETS
    assert parse_target_selection("2", defaults) == (BinaryName.ROME2_WINDOWS_32,)
    assert parse_target_selection("1, 3", defaults) == (
        BinaryName.ATTILA_WINDOWS_32,
        BinaryName.TOB_WINDOWS_32,
    )
    assert parse_target_selection(BinaryName.ROME2_WINDOWS_32.value, defaults) == (
        BinaryName.ROME2_WINDOWS_32,
    )
    assert parse_target_selection(BinaryName.ATTILA_LINUX_64.value, defaults) is None
    assert parse_target_selection("99", defaults) is None


def test_binary_sha256_verification_and_mismatch_warning(tmp_path: Path) -> None:
    elf_file = make_fake_elf64(tmp_path / "Attila")
    actual_sha = compute_file_sha256(elf_file)
    assert actual_sha is not None

    base_spec = BINARY_SPECS[BinaryName.ATTILA_LINUX_64]
    matched_spec = replace(base_spec, expected_sha256=actual_sha)
    staged_path = tmp_path / "staged_attila"
    staged_path.write_bytes(elf_file.read_bytes())

    ok_status = init_mod.resolve_binary(matched_spec, None, staged_path, ())
    assert ok_status.staged is True
    assert ok_status.sha256 == actual_sha
    assert ok_status.sha256_match is True
    assert ok_status.instruction is None

    mismatch_spec = replace(base_spec, expected_sha256="0" * 64)
    bad_status = init_mod.resolve_binary(mismatch_spec, None, staged_path, ())
    assert bad_status.staged is True
    assert bad_status.sha256 == actual_sha
    assert bad_status.sha256_match is False
    assert bad_status.instruction is not None
    assert "SHA-256 mismatch" in bad_status.instruction
    assert "updated" in bad_status.instruction


def test_stage_binary_skips_copy_when_unchanged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = make_fake_pe32(tmp_path / "src" / "empire.retail.dll")
    dst = WorkspaceContext.from_root(tmp_path).paths.staged_binary_path(BinaryName.ROME2_WINDOWS_32)
    spec = BINARY_SPECS[BinaryName.ROME2_WINDOWS_32]

    first_status = init_mod.resolve_binary(spec, src, dst, ())
    staged = init_mod.stage_binary(first_status, dst, spec.arch)
    assert staged.staged is True

    copy_calls: list[tuple[Path, Path]] = []

    def fail_copy2(s: Path, d: Path) -> None:
        copy_calls.append((s, d))

    monkeypatch.setattr(shutil, "copy2", fail_copy2)
    second_status = init_mod.resolve_binary(spec, src, dst, ())
    res = init_mod.stage_binary(second_status, dst, spec.arch)
    assert res.staged is True
    assert copy_calls == []


def test_discovered_unstaged_binary_instruction_prompts_staging(tmp_path: Path) -> None:
    src = make_fake_pe32(tmp_path / "src" / "empire.retail.dll")
    actual_sha = compute_file_sha256(src)
    assert actual_sha is not None
    spec = replace(BINARY_SPECS[BinaryName.ROME2_WINDOWS_32], expected_sha256=actual_sha)
    unstaged_status = init_mod.resolve_binary(spec, src, tmp_path / "missing_staged.dll", ())
    assert unstaged_status.staged is False
    assert unstaged_status.discovered_path == src
    assert unstaged_status.instruction == "Discovered via twdll.toml; run 'twdll init' to stage."


def _setup_fake_rust(rust_dir: Path, host_os: HostOS) -> tuple[str, str]:
    cargo_exe = "cargo.exe" if host_os is HostOS.WINDOWS else "cargo"
    rustc_exe = "rustc.exe" if host_os is HostOS.WINDOWS else "rustc"
    (rust_dir / "bin").mkdir(parents=True)
    (rust_dir / "bin" / cargo_exe).write_text("cargo", encoding="utf-8")
    (rust_dir / "bin" / rustc_exe).write_text("rustc", encoding="utf-8")
    if host_os is HostOS.WINDOWS:
        (rust_dir / "lib" / "rustlib" / "x86_64-pc-windows-gnu" / "bin").mkdir(parents=True)
    return cargo_exe, rustc_exe


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_rust_dir_toml_roundtrip_and_skip_paths(tmp_path: Path, host_os: HostOS) -> None:
    rust_dir = tmp_path / "custom_rust"
    _setup_fake_rust(rust_dir, host_os)
    ws_root = tmp_path / "workspace"
    ws_root.mkdir()
    ctx = replace(
        WorkspaceContext.from_root(ws_root),
        config=WorkspaceConfig(toolchain=ToolchainConfig(rust_dir=rust_dir)),
        host_os=host_os,
    )
    init_mod.save_config(ctx)
    reloaded = replace(WorkspaceContext.from_root(ws_root), host_os=host_os)
    assert reloaded.config.toolchain.rust_dir == rust_dir
    tc = resolve_toolchain(reloaded)
    rust_loc = next(t for t in tc.tools if t.name is ToolName.RUST)
    assert rust_loc.ready is True
    assert rust_loc.source is ToolSource.TOML
    assert init_mod.ensure_dwarf_exporter_built(reloaded, tc) is None

    src_dir = ws_root / "tools" / "twdll-dwarf"
    src_dir.mkdir(parents=True)
    (src_dir / "Cargo.toml").write_text('[package]\nname = "twdll-dwarf"\n', encoding="utf-8")
    bad_ctx = replace(
        reloaded,
        config=WorkspaceConfig(toolchain=ToolchainConfig(rust_dir=tmp_path / "missing_rust")),
    )
    assert init_mod.ensure_dwarf_exporter_built(bad_ctx, resolve_toolchain(bad_ctx)) is None


def _setup_fake_dwarf_source(root: Path) -> tuple[Path, Path]:
    src_dir = root / "tools" / "twdll-dwarf"
    (src_dir / "src").mkdir(parents=True)
    (src_dir / "Cargo.toml").write_text('[package]\nname = "twdll-dwarf"\n', encoding="utf-8")
    main_rs = src_dir / "src" / "main.rs"
    main_rs.write_text("fn main() {}\n", encoding="utf-8")
    return src_dir, main_rs


def _assert_cargo_env(
    env: dict[str, str],
    rust_dir: Path,
    tools_dir: Path,
    host_os: HostOS,
) -> None:
    rustc_exe = "rustc.exe" if host_os is HostOS.WINDOWS else "rustc"
    assert env["RUSTC"] == str(rust_dir / "bin" / rustc_exe)
    assert env["CARGO_HOME"] == str(tools_dir / "cargo-home")
    assert "CARGO_TARGET_DIR" not in env
    assert env["PATH"].startswith(str(rust_dir / "bin"))
    if host_os is HostOS.WINDOWS:
        mingw_bin = str(rust_dir / "lib" / "rustlib" / "x86_64-pc-windows-gnu" / "bin")
        assert mingw_bin in env["PATH"].split(os.pathsep)
        portable_mingw_bin = tools_dir / "llvm-mingw-20261117-msvcrt-x86_64" / "bin"
        assert env["CC"] == str(portable_mingw_bin / "gcc.exe")
        assert env["AR"] == str(portable_mingw_bin / "ar.exe")
        assert str(portable_mingw_bin) not in env["PATH"].split(os.pathsep)
    else:
        portable_zig_bin = tools_dir / "zig-linux-x86_64-0.14.0" / "bin"
        assert env["CC"] == str(portable_zig_bin / "cc")
        assert env["AR"] == str(portable_zig_bin / "ar")
        assert str(portable_zig_bin) in env["PATH"].split(os.pathsep)


def _setup_fake_portable_c_toolchain(tools_dir: Path, host_os: HostOS) -> None:
    if host_os is HostOS.WINDOWS:
        portable_mingw = tools_dir / "llvm-mingw-20261117-msvcrt-x86_64" / "bin"
        portable_mingw.mkdir(parents=True)
        (portable_mingw / "gcc.exe").write_text("gcc", encoding="utf-8")
        (portable_mingw / "ar.exe").write_text("ar", encoding="utf-8")
    else:
        zig_dir = tools_dir / "zig-linux-x86_64-0.14.0"
        zig_dir.mkdir(parents=True)
        zig_bin = zig_dir / "zig"
        zig_bin.write_text("zig", encoding="utf-8")
        zig_bin.chmod(0o755)


@pytest.mark.parametrize("host_os", [HostOS.LINUX, HostOS.WINDOWS])
def test_dwarf_exporter_build_and_stale_rebuild(
    tmp_path: Path,
    host_os: HostOS,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rust_dir = tmp_path / "custom_rust"
    cargo_exe, _ = _setup_fake_rust(rust_dir, host_os)
    dwarf_exe = "twdll-dwarf.exe" if host_os is HostOS.WINDOWS else "twdll-dwarf"
    src_dir, main_rs = _setup_fake_dwarf_source(tmp_path)

    ctx = replace(
        WorkspaceContext.from_root(tmp_path),
        config=WorkspaceConfig(toolchain=ToolchainConfig(rust_dir=rust_dir)),
        host_os=host_os,
    )
    _setup_fake_portable_c_toolchain(ctx.paths.tools_dir, host_os)
    tc = resolve_toolchain(ctx)
    calls: list[tuple[list[str], dict[str, str]]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        env = cast("dict[str, str]", kwargs["env"])
        calls.append((cmd, env))
        built = src_dir / "target" / "release" / dwarf_exe
        built.parent.mkdir(parents=True, exist_ok=True)
        built.write_text("binary", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setenv("CARGO_TARGET_DIR", str(tmp_path / "external_target"))
    monkeypatch.setattr(subprocess, "run", fake_run)
    staged = init_mod.ensure_dwarf_exporter_built(ctx, tc)
    assert staged is not None
    assert staged.is_file()
    assert len(calls) == 1
    cmd, env = calls[0]
    assert cmd[0] == str(rust_dir / "bin" / cargo_exe)
    _assert_cargo_env(env, rust_dir, ctx.paths.tools_dir, host_os)

    assert init_mod.ensure_dwarf_exporter_built(ctx, tc) == staged
    assert len(calls) == 1

    newer_ns = staged.stat().st_mtime_ns + 5_000_000_000
    os.utime(main_rs, ns=(newer_ns, newer_ns))
    assert init_mod.ensure_dwarf_exporter_built(ctx, tc) == staged
    assert len(calls) == 2


def test_dwarf_exporter_build_error_and_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rust_dir = tmp_path / "rust"
    (rust_dir / "bin").mkdir(parents=True)
    (rust_dir / "bin" / "cargo").write_text("cargo", encoding="utf-8")
    (rust_dir / "bin" / "rustc").write_text("rustc", encoding="utf-8")
    src_dir = tmp_path / "tools" / "twdll-dwarf"
    src_dir.mkdir(parents=True)
    (src_dir / "Cargo.toml").write_text('[package]\nname = "twdll-dwarf"\n', encoding="utf-8")

    ctx = replace(
        WorkspaceContext.from_root(tmp_path),
        config=WorkspaceConfig(toolchain=ToolchainConfig(rust_dir=rust_dir)),
        host_os=HostOS.LINUX,
    )
    tc = resolve_toolchain(ctx)

    def fail_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(["cargo"], 101, stdout="", stderr="error: boom\n")

    monkeypatch.setattr(subprocess, "run", fail_run)
    with pytest.raises(RuntimeError, match="exit 101"):
        init_mod.ensure_dwarf_exporter_built(ctx, tc)

    def timeout_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=["cargo"], timeout=600)

    monkeypatch.setattr(subprocess, "run", timeout_run)
    with pytest.raises(RuntimeError, match="timed out"):
        init_mod.ensure_dwarf_exporter_built(ctx, tc)


def test_provision_toolchain_respects_toml_overrides(tmp_path: Path) -> None:
    downloaded: list[str] = []

    def downloader(url: str, destination: Path, _on_progress: ProgressCallback) -> None:
        downloaded.append(url)
        _write_fake_tool_archive(url, destination, HostOS.LINUX, tmp_path)

    override_ctx = replace(
        WorkspaceContext.from_root(tmp_path / "ws_override"),
        config=WorkspaceConfig(
            toolchain=ToolchainConfig(
                ghidra_dir=tmp_path / "nonexistent_ghidra",
                java_home=tmp_path / "nonexistent_jdk",
                rust_dir=tmp_path / "nonexistent_rust",
            ),
        ),
        host_os=HostOS.LINUX,
    )
    init_mod.provision_toolchain(override_ctx, downloader=downloader)
    assert downloaded == []


def test_create_ssl_context_falls_back_to_certifi_when_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loaded: list[str] = []

    class FakeContext:
        def cert_store_stats(self) -> dict[str, int]:
            return {"x509": 0, "crl": 0, "x509_ca": 0}

        def load_verify_locations(self, *, cafile: str | None = None) -> None:
            assert cafile is not None
            loaded.append(cafile)

    fake_ctx = FakeContext()
    monkeypatch.setattr(init_mod.ssl, "create_default_context", lambda: fake_ctx)
    monkeypatch.setattr(init_mod.certifi, "where", lambda: "/fake/cacert.pem")

    result = init_mod._create_ssl_context()
    assert result is fake_ctx
    assert loaded == ["/fake/cacert.pem"]


def test_create_ssl_context_keeps_system_certs_when_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loaded: list[str] = []

    class FakeContext:
        def cert_store_stats(self) -> dict[str, int]:
            return {"x509": 42, "crl": 0, "x509_ca": 42}

        def load_verify_locations(self, *, cafile: str | None = None) -> None:
            if cafile is not None:
                loaded.append(cafile)

    fake_ctx = FakeContext()
    monkeypatch.setattr(init_mod.ssl, "create_default_context", lambda: fake_ctx)

    result = init_mod._create_ssl_context()
    assert result is fake_ctx
    assert loaded == []


def test_status_reports_analyzed_and_extracted_states(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(init_mod, "candidate_steam_roots", lambda _host_os: ())
    ctx = WorkspaceContext.from_root(tmp_path)
    init_mod.save_config(ctx)

    linux_bin = make_fake_elf64(ctx.paths.staged_binary_path(BinaryName.ATTILA_LINUX_64))
    linux_sha = compute_file_sha256(linux_bin)
    assert linux_sha is not None

    win_bin = make_fake_pe32(ctx.paths.staged_binary_path(BinaryName.ATTILA_WINDOWS_32))
    win_sha = compute_file_sha256(win_bin)
    assert win_sha is not None

    rome2_bin = make_fake_pe32(ctx.paths.staged_binary_path(BinaryName.ROME2_WINDOWS_32))
    rome2_sha = compute_file_sha256(rome2_bin)
    assert rome2_sha is not None

    # Ready analyze + ready extract for attila_linux_64.
    ctx.paths.ghidra_gpr_path(BinaryName.ATTILA_LINUX_64).parent.mkdir(parents=True, exist_ok=True)
    ctx.paths.ghidra_gpr_path(BinaryName.ATTILA_LINUX_64).write_text("gpr", encoding="utf-8")
    ctx.paths.ghidra_rep_dir(BinaryName.ATTILA_LINUX_64).mkdir()
    ctx.paths.analyze_meta_path(BinaryName.ATTILA_LINUX_64).write_text(
        json.dumps(
            {
                "binary": BinaryName.ATTILA_LINUX_64.value,
                "binary_sha256": linux_sha,
                "analyzed_at": "2026-12-09T10:00:00+00:00",
                "ghidra_version": "12.2_PUBLIC",
            }
        ),
        encoding="utf-8",
    )
    linux_staging = ctx.paths.extract_staging_db_path(BinaryName.ATTILA_LINUX_64)
    init_extract_staging_db(linux_staging, spec=BINARY_SPECS[BinaryName.ATTILA_LINUX_64])
    finalize_extract_staging_db(
        linux_staging,
        ctx.paths.extract_db_path(BinaryName.ATTILA_LINUX_64),
        meta=ExtractMeta(
            binary=BinaryName.ATTILA_LINUX_64,
            arch=BinaryArch.ELF64,
            pointer_size=8,
            binary_sha256=linux_sha,
            image_base=Address(0x400000),
            extracted_at="2026-12-09T11:00:00+00:00",
            ghidra_version="12.2_PUBLIC",
        ),
    )

    # Stale analyze (sha mismatch) + stale extract (older than analyze) for attila_windows_32.
    ctx.paths.ghidra_gpr_path(BinaryName.ATTILA_WINDOWS_32).write_text("gpr", encoding="utf-8")
    ctx.paths.ghidra_rep_dir(BinaryName.ATTILA_WINDOWS_32).mkdir()
    ctx.paths.analyze_meta_path(BinaryName.ATTILA_WINDOWS_32).write_text(
        json.dumps(
            {
                "binary": BinaryName.ATTILA_WINDOWS_32.value,
                "binary_sha256": "deadbeef",
                "analyzed_at": "2026-12-09T12:00:00+00:00",
                "ghidra_version": "12.2_PUBLIC",
            }
        ),
        encoding="utf-8",
    )
    win_staging = ctx.paths.extract_staging_db_path(BinaryName.ATTILA_WINDOWS_32)
    init_extract_staging_db(win_staging, spec=BINARY_SPECS[BinaryName.ATTILA_WINDOWS_32])
    finalize_extract_staging_db(
        win_staging,
        ctx.paths.extract_db_path(BinaryName.ATTILA_WINDOWS_32),
        meta=ExtractMeta(
            binary=BinaryName.ATTILA_WINDOWS_32,
            arch=BinaryArch.PE32,
            pointer_size=4,
            binary_sha256=win_sha,
            image_base=Address(0x10000000),
            extracted_at="2026-12-09T11:00:00+00:00",
            ghidra_version="12.2_PUBLIC",
        ),
    )

    # Incomplete analyze (missing .rep/) + incomplete extract (staging DB left as final) for rome2.
    ctx.paths.ghidra_gpr_path(BinaryName.ROME2_WINDOWS_32).write_text("gpr", encoding="utf-8")
    rome2_db = ctx.paths.extract_db_path(BinaryName.ROME2_WINDOWS_32)
    init_extract_staging_db(rome2_db, spec=BINARY_SPECS[BinaryName.ROME2_WINDOWS_32])
    assert rome2_sha is not None

    ws_status = status(ctx, steam_roots=())
    analyzed_by_name = {item.binary: item for item in ws_status.analyzed}
    extracted_by_name = {item.binary: item for item in ws_status.extracted}

    assert analyzed_by_name[BinaryName.ATTILA_LINUX_64].state is ArtifactState.READY
    assert analyzed_by_name[BinaryName.ATTILA_LINUX_64].ready is True
    assert analyzed_by_name[BinaryName.ATTILA_WINDOWS_32].state is ArtifactState.STALE
    assert analyzed_by_name[BinaryName.ATTILA_WINDOWS_32].reason == "binary SHA-256 mismatch"
    assert analyzed_by_name[BinaryName.ROME2_WINDOWS_32].state is ArtifactState.INCOMPLETE
    assert analyzed_by_name[BinaryName.TOB_WINDOWS_32].state is ArtifactState.MISSING

    assert extracted_by_name[BinaryName.ATTILA_LINUX_64].state is ArtifactState.READY
    assert extracted_by_name[BinaryName.ATTILA_LINUX_64].ready is True
    assert extracted_by_name[BinaryName.ATTILA_WINDOWS_32].state is ArtifactState.STALE
    assert extracted_by_name[BinaryName.ATTILA_WINDOWS_32].reason == "older than latest analyze"
    assert extracted_by_name[BinaryName.ROME2_WINDOWS_32].state is ArtifactState.INCOMPLETE
    assert extracted_by_name[BinaryName.TOB_WINDOWS_32].state is ArtifactState.MISSING

    monkeypatch.chdir(tmp_path)
    json_out = runner.invoke(app, ["status", "--json"])
    assert json_out.exit_code == 0
    payload = cast("dict[str, object]", json.loads(json_out.stdout))
    analyzed_json = cast("list[dict[str, object]]", payload["analyzed"])
    extracted_json = cast("list[dict[str, object]]", payload["extracted"])
    assert [row["state"] for row in analyzed_json] == ["ready", "stale", "incomplete", "missing"]
    assert [row["state"] for row in extracted_json] == ["ready", "stale", "incomplete", "missing"]

    text_out = runner.invoke(app, ["status"])
    assert text_out.exit_code == 0
    assert "Analyzed (1/4 ready)" in text_out.stdout
    assert "Extracted (1/4 ready)" in text_out.stdout
    assert "older than latest analyze" in text_out.stdout
