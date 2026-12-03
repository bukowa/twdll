"""Tests for the twdll MCP server adapter (`cli/src/twdll/mcp.py`)."""

from __future__ import annotations

import asyncio
import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

import pytest
from mcp.server import MCPServer
from mcp.types import CallToolResult

import twdll.init as init_mod
import twdll.mcp as mcp_mod
from twdll.domain import BinaryName, CleanTarget, HostOS, WorkspaceContext
from twdll.mcp import build_mcp_server


def _call_tool(server: MCPServer, name: str, arguments: dict[str, object]) -> dict[str, object]:
    res = asyncio.run(server.call_tool(name, arguments))
    assert isinstance(res, CallToolResult)
    assert res.structured_content is not None
    return cast("dict[str, object]", res.structured_content)


def test_mcp_lists_slice1_tools_with_enum_schemas(tmp_path: Path) -> None:
    server = build_mcp_server(WorkspaceContext.from_root(tmp_path))
    tools = asyncio.run(server.list_tools())
    by_name = {tool.name: tool for tool in tools}

    assert set(by_name) == {
        "twdll_init",
        "twdll_status",
        "twdll_clean",
        "twdll_analyze",
        "twdll_extract",
    }

    extract_out = by_name["twdll_extract"].output_schema
    assert extract_out is not None
    assert "targets" in extract_out["properties"]

    clean_schema = by_name["twdll_clean"].input_schema
    assert "properties" in clean_schema
    assert "target" in clean_schema["properties"]
    assert clean_schema.get("required") == ["target"]

    clean_out = by_name["twdll_clean"].output_schema
    assert clean_out is not None
    assert "properties" in clean_out
    assert "removed_directories" in clean_out["properties"]

    status_out = by_name["twdll_status"].output_schema
    assert status_out is not None
    assert "binaries" in status_out["properties"]


def test_mcp_calls_init_status_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_steam_roots(_host_os: HostOS) -> tuple[Path, ...]:
        return ()

    monkeypatch.setattr(init_mod, "candidate_steam_roots", fake_steam_roots)
    server = build_mcp_server(WorkspaceContext.from_root(tmp_path))

    init_payload = _call_tool(
        server,
        "twdll_init",
        {
            "targets": [BinaryName.ROME2_WINDOWS_32.value],
            "skip_toolchain": True,
            "skip_binaries": True,
        },
    )
    assert init_payload["config_created"] is True
    assert "decompiler" not in init_payload
    init_bins = cast("list[dict[str, object]]", init_payload["binaries"])
    assert [b["name"] for b in init_bins] == [
        BinaryName.ATTILA_LINUX_64.value,
        BinaryName.ROME2_WINDOWS_32.value,
    ]

    status_payload = _call_tool(server, "twdll_status", {})
    assert status_payload["config_exists"] is True
    status_bins = cast("list[dict[str, object]]", status_payload["binaries"])
    assert [b["name"] for b in status_bins] == [
        BinaryName.ATTILA_LINUX_64.value,
        BinaryName.ROME2_WINDOWS_32.value,
    ]

    config_file = WorkspaceContext.from_root(tmp_path).paths.config_file
    config_file.write_text(
        config_file.read_text(encoding="utf-8").replace(
            f'targets = ["{BinaryName.ROME2_WINDOWS_32.value}"]',
            f'targets = ["{BinaryName.TOB_WINDOWS_32.value}"]',
        ),
        encoding="utf-8",
    )
    reloaded_payload = _call_tool(server, "twdll_status", {})
    reloaded_bins = cast("list[dict[str, object]]", reloaded_payload["binaries"])
    assert [b["name"] for b in reloaded_bins] == [
        BinaryName.ATTILA_LINUX_64.value,
        BinaryName.TOB_WINDOWS_32.value,
    ]

    clean_payload = _call_tool(server, "twdll_clean", {"target": CleanTarget.INIT.value})
    assert clean_payload["target"] == CleanTarget.INIT.value
    removed = cast("list[str]", clean_payload["removed_directories"])
    assert len(removed) == 1


def test_mcp_analyze_runs_worker_subprocess_with_cwd_and_explicit_overrides(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}
    expected_gpr = WorkspaceContext.from_root(tmp_path).paths.ghidra_gpr_path(
        BinaryName.ATTILA_LINUX_64,
    )
    worker_payload = {
        "targets": [
            {
                "binary": BinaryName.ATTILA_LINUX_64.value,
                "project_path": str(expected_gpr),
                "analyzed": True,
                "skipped": True,
                "duration_seconds": 0.0,
            }
        ],
    }

    class _FakePopen:
        def __init__(self, cmd: list[str], **kwargs: Any) -> None:
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            self.pid = 12345
            self.returncode = 0
            self.stdout = None
            self.stderr = None

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            captured["timeout"] = timeout
            return json.dumps(worker_payload), ""

    monkeypatch.setattr(mcp_mod.subprocess, "Popen", _FakePopen)
    server = build_mcp_server(
        WorkspaceContext.from_root(tmp_path),
        cli_overrides=("--ghidra-dir", "/opt/ghidra"),
    )

    result = _call_tool(server, "twdll_analyze", {"binaries": [BinaryName.ATTILA_LINUX_64.value]})
    assert "decompiler" not in result
    assert captured["cmd"] == [
        sys.executable,
        "-m",
        "twdll.cli",
        "--ghidra-dir",
        "/opt/ghidra",
        "--progress",
        "json",
        "analyze",
        BinaryName.ATTILA_LINUX_64.value,
        "--json",
    ]
    assert captured["kwargs"]["cwd"] == tmp_path
    assert captured["kwargs"]["stdin"] is subprocess.DEVNULL


def test_mcp_extract_runs_worker_subprocess_with_force_and_7200s_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}
    expected_db = WorkspaceContext.from_root(tmp_path).paths.extract_db_path(
        BinaryName.ATTILA_LINUX_64,
    )
    worker_payload = {
        "targets": [
            {
                "binary": BinaryName.ATTILA_LINUX_64.value,
                "db_path": str(expected_db),
                "skipped": False,
                "duration_seconds": 12.5,
                "functions_total": 100,
                "pseudocode_ok": 99,
                "pseudocode_timeout": 1,
                "pseudocode_error": 0,
                "pseudocode_skipped": 0,
            }
        ],
    }

    class _FakePopen:
        def __init__(self, cmd: list[str], **kwargs: Any) -> None:
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            self.pid = 23456
            self.returncode = 0
            self.stdout = None
            self.stderr = None

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            captured["timeout"] = timeout
            return json.dumps(worker_payload), ""

    monkeypatch.setattr(mcp_mod.subprocess, "Popen", _FakePopen)
    server = build_mcp_server(WorkspaceContext.from_root(tmp_path))

    result = _call_tool(
        server,
        "twdll_extract",
        {"binaries": [BinaryName.ATTILA_LINUX_64.value], "force": True},
    )
    assert "decompiler" not in result
    assert captured["timeout"] == 7200.0
    assert captured["cmd"] == [
        sys.executable,
        "-m",
        "twdll.cli",
        "--progress",
        "json",
        "extract",
        BinaryName.ATTILA_LINUX_64.value,
        "--force",
        "--json",
    ]


def test_mcp_analyze_surfaces_non_json_stderr_and_timeout_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FailingPopen:
        def __init__(self, _cmd: list[str], **_kwargs: Any) -> None:
            self.pid = 12345
            self.returncode = 1
            self.stdout = None
            self.stderr = None

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            return "", "fatal: boom"

    monkeypatch.setattr(mcp_mod.subprocess, "Popen", _FailingPopen)
    server = build_mcp_server(WorkspaceContext.from_root(tmp_path))

    with pytest.raises(Exception, match="Error executing tool twdll_analyze") as fail_exc:
        _call_tool(server, "twdll_analyze", {})
    assert "fatal: boom" in str(fail_exc.value.__cause__)

    killed: list[int] = []

    class _TimeoutPopen:
        def __init__(self, _cmd: list[str], **_kwargs: Any) -> None:
            self.pid = 99999
            self.returncode = -15
            self._calls = 0
            self.stdout = None
            self.stderr = None

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            self._calls += 1
            if self._calls == 1:
                raise subprocess.TimeoutExpired(cmd="twdll", timeout=timeout or 1.0)
            return "", ""

    def _fake_terminate(proc: subprocess.Popen[str]) -> None:
        killed.append(proc.pid)

    monkeypatch.setattr(mcp_mod.subprocess, "Popen", _TimeoutPopen)
    monkeypatch.setattr(mcp_mod, "_terminate_process_tree", _fake_terminate)

    with pytest.raises(Exception, match="Error executing tool twdll_analyze") as timeout_exc:
        _call_tool(server, "twdll_analyze", {})
    assert "timed out" in str(timeout_exc.value.__cause__)
    assert killed == [99999]


def test_mcp_streams_stderr_progress_and_excludes_context_from_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = build_mcp_server(WorkspaceContext.from_root(tmp_path))
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    analyze_props = tools["twdll_analyze"].input_schema.get("properties", {})
    assert "mcp_ctx" not in analyze_props
    assert "Attila" not in (tools["twdll_analyze"].description or "")
    assert "attila_linux_64" in (tools["twdll_analyze"].description or "")

    reported: list[tuple[float, float | None, str]] = []

    class _FakeContext:
        async def report_progress(
            self,
            progress: float,
            total: float | None = None,
            message: str | None = None,
        ) -> None:
            reported.append((progress, total, message or ""))

    progress_ndjson = "\n".join(
        [
            json.dumps(
                {
                    "kind": "step",
                    "task_key": "analyze",
                    "label": "attila_linux_64: Importing",
                    "completed": 1,
                    "total": 4,
                }
            ),
            "ordinary non-json stderr diagnostic",
            json.dumps(
                {
                    "kind": "step",
                    "task_key": "analyze",
                    "label": "attila_linux_64: Done",
                    "completed": 4,
                    "total": 4,
                }
            ),
        ]
    )

    class _StreamingPopen:
        def __init__(self, _cmd: list[str], **_kwargs: Any) -> None:
            self.pid = 777
            self.returncode = 0
            self.stdout = io.StringIO(json.dumps({"targets": []}))
            self.stderr = io.StringIO(progress_ndjson + "\n")

        def wait(self, timeout: float | None = None) -> int:
            return self.returncode

    monkeypatch.setattr(mcp_mod.subprocess, "Popen", _StreamingPopen)
    payload = asyncio.run(
        mcp_mod._run_worker_json(  # pyright: ignore[reportPrivateUsage]
            WorkspaceContext.from_root(tmp_path),
            ["twdll"],
            mcp_ctx=cast(Any, _FakeContext()),
        )
    )
    assert payload == {"targets": []}
    assert reported == [
        (1.0, 4.0, "attila_linux_64: Importing"),
        (4.0, 4.0, "attila_linux_64: Done"),
    ]
