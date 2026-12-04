"""Tests for CLI `--progress` resolution and `plain` / `json` stderr streams."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from twdll.cli import ProgressMode, _cli_progress, _resolve_progress_mode
from twdll.domain import ProgressEvent, ProgressKind


def _fake_cli_ctx(mode: ProgressMode) -> Any:
    return cast(Any, SimpleNamespace(meta={"twdll_progress_mode": mode}))


def test_resolve_progress_mode_handles_auto_tty_and_json_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("sys.stderr", SimpleNamespace(isatty=lambda: False))
    assert (
        _resolve_progress_mode(_fake_cli_ctx(ProgressMode.AUTO), json_output=False)
        is ProgressMode.PLAIN
    )
    assert (
        _resolve_progress_mode(_fake_cli_ctx(ProgressMode.AUTO), json_output=True)
        is ProgressMode.NONE
    )
    assert (
        _resolve_progress_mode(_fake_cli_ctx(ProgressMode.JSON), json_output=True)
        is ProgressMode.JSON
    )

    monkeypatch.setattr("sys.stderr", SimpleNamespace(isatty=lambda: True))
    assert (
        _resolve_progress_mode(_fake_cli_ctx(ProgressMode.AUTO), json_output=False)
        is ProgressMode.RICH
    )


def test_cli_progress_plain_and_json_write_only_to_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with _cli_progress(ProgressMode.PLAIN) as report:
        report(ProgressEvent(ProgressKind.STEP, "k1", "Importing binary", 0, 10))
        report(ProgressEvent(ProgressKind.STEP, "k1", "Importing binary", 1, 10))
        report(ProgressEvent(ProgressKind.STEP, "k1", "Importing binary", 10, 10))

    cap_plain = capsys.readouterr()
    assert cap_plain.out == ""
    plain_lines = cap_plain.err.strip().splitlines()
    assert len(plain_lines) == 2
    assert "Importing binary" in plain_lines[0]
    assert "100.0%" in plain_lines[1]

    with _cli_progress(ProgressMode.JSON) as report:
        report(ProgressEvent(ProgressKind.DOWNLOAD, "dl", "Downloading JDK", 512, 1024))

    cap_json = capsys.readouterr()
    assert cap_json.out == ""
    payload = json.loads(cap_json.err.strip())
    assert payload == {
        "kind": "download",
        "task_key": "dl",
        "label": "Downloading JDK",
        "completed": 512,
        "total": 1024,
    }
