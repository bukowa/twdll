"""Tests for generic `./tools/remote.py` configuration and CLI parsing."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_REMOTE_PATH = _REPO_ROOT / "tools" / "remote.py"


def _load_remote_module() -> Any:
    spec = importlib.util.spec_from_file_location("twdll_tools_remote", _REMOTE_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_resolve_config_merges_user_repo_env_and_cli_without_hardcoded_host(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    remote = _load_remote_module()
    xdg = tmp_path / "xdg"
    user_cfg = xdg / "twdll" / "remote.toml"
    user_cfg.parent.mkdir(parents=True)
    user_cfg.write_text(
        'host = "user-box"\nremote_dir = "src/twdll"\nwake_cmd = ["wol", "00:11:22:33:44:55"]\n',
        encoding="utf-8",
    )

    repo = tmp_path / "repo"
    (repo / ".twdll").mkdir(parents=True)
    (repo / ".twdll" / "remote.toml").write_text(
        '[remote]\nremote_dir = "work/twdll"\nremote_os = "windows"\n',
        encoding="utf-8",
    )

    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    monkeypatch.delenv("TWDLL_REMOTE_HOST", raising=False)
    monkeypatch.delenv("TWDLL_REMOTE_DIR", raising=False)
    monkeypatch.delenv("TWDLL_REMOTE_OS", raising=False)
    monkeypatch.delenv("TWDLL_REMOTE_WAKE_CMD", raising=False)

    cfg = remote.resolve_config(root=repo)
    assert cfg.host == "user-box"
    assert cfg.remote_dir == "work/twdll"
    assert cfg.remote_os == "windows"
    assert cfg.wake_cmd == ("wol", "00:11:22:33:44:55")

    monkeypatch.setenv("TWDLL_REMOTE_HOST", "env-box")
    monkeypatch.setenv("TWDLL_REMOTE_OS", "linux")
    cfg_env = remote.resolve_config(root=repo)
    assert cfg_env.host == "env-box"
    assert cfg_env.remote_os == "linux"

    cfg_cli = remote.resolve_config(root=repo, host="cli-box", wake_cmd="my-wol arg1")
    assert cfg_cli.host == "cli-box"
    assert cfg_cli.wake_cmd == ("my-wol", "arg1")


def test_resolve_config_requires_explicit_host(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    remote = _load_remote_module()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "empty-xdg"))
    for var in (
        "TWDLL_REMOTE_HOST",
        "TWDLL_REMOTE_DIR",
        "TWDLL_REMOTE_OS",
        "TWDLL_REMOTE_WAKE_CMD",
    ):
        monkeypatch.delenv(var, raising=False)

    with pytest.raises(SystemExit, match="No remote host configured"):
        remote.resolve_config(root=tmp_path)


def test_normalize_binary_target_and_parser_aliases() -> None:
    remote = _load_remote_module()
    assert remote.normalize_binary_target("attila_linux_64.sqlite") == "attila_linux_64"
    assert remote.normalize_binary_target("attila_linux_64.gpr") == "attila_linux_64"
    assert remote.normalize_binary_target("rome2_windows_32") == "rome2_windows_32"

    parser = remote.build_parser()
    parsed = parser.parse_args(["--host", "box", "ps", "Get-Date"])
    assert parsed.host == "box"
    assert parsed.cmd == "ps"
    assert parsed.script == "Get-Date"

    push_parsed = parser.parse_args(["--host", "box", "push", "--force", "--branch", "feature-x"])
    assert push_parsed.cmd == "push"
    assert push_parsed.force is True
    assert push_parsed.branch == "feature-x"
    assert push_parsed.no_stash is False


def test_pull_db_parser_and_target_resolution() -> None:
    remote = _load_remote_module()
    parser = remote.build_parser()

    # Default targets should be ["all"] when omitted
    parsed_default = parser.parse_args(["--host", "box", "pull-db"])
    assert parsed_default.cmd == "pull-db"
    assert parsed_default.only == "all"
    assert parsed_default.targets == ["all"]

    # Explicit "all"
    parsed_all = parser.parse_args(["--host", "box", "pull-db", "--only", "extract", "all"])
    assert parsed_all.only == "extract"
    assert parsed_all.targets == ["all"]

    # Explicit single target
    parsed_target = parser.parse_args(["--host", "box", "pull-db", "attila_windows_32"])
    assert parsed_target.targets == ["attila_windows_32"]

    # Target resolution: "all" expands to active binaries with is_all=True
    binaries, is_all = remote.resolve_target_binaries(_REPO_ROOT, ["all"])
    assert is_all is True
    assert "attila_linux_64" in binaries
    assert "attila_windows_32" in binaries
    assert "rome2_windows_32" in binaries
    assert "tob_windows_32" in binaries

    # Target resolution: empty targets expands to active binaries with is_all=True
    binaries_empty, is_all_empty = remote.resolve_target_binaries(_REPO_ROOT, [])
    assert is_all_empty is True
    assert binaries_empty == binaries

    # Target resolution: explicit target
    single_binaries, is_all_single = remote.resolve_target_binaries(
        _REPO_ROOT, ["attila_windows_32.sqlite"]
    )
    assert is_all_single is False
    assert single_binaries == ["attila_windows_32"]

    # Target resolution: invalid target raises SystemExit
    with pytest.raises(SystemExit, match="Unknown binary target"):
        remote.resolve_target_binaries(_REPO_ROOT, ["nonexistent_binary"])


def test_build_pack_script_prints_packed_artifacts() -> None:
    remote = _load_remote_module()

    # Windows script includes file iteration output
    win_pack, win_clean = remote.build_pack_script(
        "windows",
        ["attila_windows_32"],
        is_all=True,
        only="all",
        remote_archive=".twdll-pull.tar.zst",
    )
    assert '[Console]::WriteLine("  + $f")' in win_pack
    assert ".twdll/extract/attila_windows_32.meta.json" in win_pack
    assert "Packing $($files.Count) artifact(s) with zstd:" in win_pack
    assert "Remove-Item" in win_clean

    win_pack_single, _ = remote.build_pack_script(
        "windows",
        ["attila_windows_32"],
        is_all=False,
        only="extract",
        remote_archive=".twdll-pull.tar.zst",
    )
    assert '[Console]::WriteLine("  + $f")' in win_pack_single
    assert ".twdll/extract/attila_windows_32.meta.json" in win_pack_single

    # Linux script includes file iteration output
    linux_pack, linux_clean = remote.build_pack_script(
        "linux",
        ["attila_linux_64"],
        is_all=True,
        only="all",
        remote_archive=".twdll-pull.tar.zst",
    )
    assert 'echo "  + $f"' in linux_pack
    assert ".twdll/extract/attila_linux_64.meta.json" in linux_pack
    assert "Packing $# artifact(s) with zstd:" in linux_pack
    assert 'rm -f "$HOME/.twdll-pull.tar.zst"' in linux_clean

    linux_pack_single, _ = remote.build_pack_script(
        "linux",
        ["attila_linux_64"],
        is_all=False,
        only="extract",
        remote_archive=".twdll-pull.tar.zst",
    )
    assert 'echo "  + $f"' in linux_pack_single
    assert ".twdll/extract/attila_linux_64.meta.json" in linux_pack_single


@pytest.mark.parametrize("remote_os", ["windows", "linux"])
def test_run_remote_py_routes_banners_to_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    remote_os: str,
) -> None:
    remote = _load_remote_module()
    captured: list[str] = []

    monkeypatch.setattr(remote, "detect_remote_os", lambda _cfg: remote_os)

    def _fake_shell(
        _cfg: object,
        os_name: str,
        body: str,
        *,
        keep_awake: bool = False,
    ) -> int:
        assert os_name == remote_os
        assert keep_awake is True
        captured.append(body)
        return 0

    monkeypatch.setattr(remote, "run_remote_shell", _fake_shell)
    cfg = remote.RemoteConfig(
        host="box",
        remote_dir="work/twdll",
        remote_os=remote_os,
        wake_cmd=(),
    )
    rc = remote.run_remote_py(
        tmp_path,
        cfg,
        ["-m", "twdll.cli", "sql", "--json", "SELECT 1"],
        sync=False,
    )
    assert rc == 0
    assert len(captured) == 1
    body = captured[0]
    if remote_os == "windows":
        assert '[Console]::Error.WriteLine("[twdll-remote] Bootstrapping' in body
        assert '[Console]::Error.WriteLine("[twdll-remote] Completed in' in body
        assert "[Console]::WriteLine(" not in body
    else:
        assert 'echo "[twdll-remote] Bootstrapping .twdll/uv via ./twdll..." >&2' in body
        assert 'echo "[twdll-remote] Completed in ${elapsed}s (exit $rc)" >&2' in body
