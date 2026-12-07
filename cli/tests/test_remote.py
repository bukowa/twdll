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
