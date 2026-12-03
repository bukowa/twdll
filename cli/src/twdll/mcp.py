"""MCP (Model Context Protocol) stdio server adapter for twdll (`cli/src/twdll/mcp.py`).

By architectural contract (enforced via import-linter), this is the ONLY module
in twdll allowed to import `mcp`. Every tool delegates to typed step entrypoints
(`twdll.init` in-process; JVM-bound steps via isolated worker subprocesses) and
returns frozen `domain.py` dataclasses so `mcp` 2.x generates full schemas.
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import IO, cast

from mcp.server import MCPServer
from mcp.server.mcpserver import Context

from twdll.domain import (
    AnalyzeResult,
    AnalyzeTargetResult,
    BinaryName,
    CleanResult,
    CleanTarget,
    ExtractResult,
    ExtractTargetResult,
    InitResult,
    WorkspaceContext,
    WorkspaceStatus,
    normalize_targets,
)
from twdll.init import clean, init, status

_WORKER_TIMEOUT_SECONDS = 1800.0
_EXTRACT_WORKER_TIMEOUT_SECONDS = 7200.0


def _refresh_context(base_ctx: WorkspaceContext) -> WorkspaceContext:
    if not base_ctx.paths.config_file.is_file():
        return base_ctx
    return replace(WorkspaceContext.from_root(base_ctx.root), host_os=base_ctx.host_os)


def _apply_init_overrides(
    ctx: WorkspaceContext,
    targets: list[BinaryName] | None,
) -> tuple[WorkspaceContext, bool]:
    if targets is None:
        return ctx, False
    updated_config = replace(ctx.config, targets=normalize_targets(targets))
    return replace(ctx, config=updated_config), True


def _build_worker_cmd(
    cli_overrides: tuple[str, ...],
    subcommand: str,
    args: tuple[str, ...],
) -> list[str]:
    return [
        sys.executable,
        "-m",
        "twdll.cli",
        *cli_overrides,
        "--progress",
        "json",
        subcommand,
        *args,
        "--json",
    ]


def _terminate_process_tree(proc: subprocess.Popen[str]) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            check=False,
            capture_output=True,
        )
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return


def _parse_progress_line(line: str) -> tuple[float, float | None, str] | None:
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    label = parsed.get("label")
    completed = parsed.get("completed")
    total = parsed.get("total")
    if (
        not isinstance(label, str)
        or not isinstance(completed, (int, float))
        or isinstance(completed, bool)
    ):
        return None
    total_val: float | None = None
    if isinstance(total, (int, float)) and not isinstance(total, bool):
        total_val = float(total)
    return float(completed), total_val, label


def _pump_stdout(pipe: IO[str], chunks: list[str]) -> None:
    try:
        chunks.append(pipe.read())
    finally:
        pipe.close()


def _pump_stderr(
    pipe: IO[str],
    loop: asyncio.AbstractEventLoop,
    events: asyncio.Queue[tuple[float, float | None, str] | None],
    error_lines: list[str],
) -> None:
    try:
        for line in pipe:
            parsed = _parse_progress_line(line)
            if parsed is not None:
                loop.call_soon_threadsafe(events.put_nowait, parsed)
            elif line.strip():
                error_lines.append(line.rstrip("\r\n"))
    finally:
        pipe.close()
        loop.call_soon_threadsafe(events.put_nowait, None)


async def _report_mcp_progress(
    mcp_ctx: Context[object, object] | None,
    completed: float,
    total: float | None,
    label: str,
) -> None:
    if mcp_ctx is None:
        return
    try:
        await mcp_ctx.report_progress(completed, total, label)
    except ValueError:
        # Outside an active MCP request session (e.g., direct server.call_tool in unit tests).
        return


async def _run_worker_json(
    ctx: WorkspaceContext,
    cmd: list[str],
    timeout_seconds: float = _WORKER_TIMEOUT_SECONDS,
    mcp_ctx: Context[object, object] | None = None,
) -> dict[str, object]:
    proc = subprocess.Popen(
        cmd,
        cwd=ctx.root,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        start_new_session=(os.name != "nt"),
    )
    loop = asyncio.get_running_loop()
    events: asyncio.Queue[tuple[float, float | None, str] | None] = asyncio.Queue()
    stdout_chunks: list[str] = []
    error_lines: list[str] = []

    if proc.stdout is None or proc.stderr is None:
        try:
            stdout, stderr = await asyncio.to_thread(proc.communicate, timeout=timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            _terminate_process_tree(proc)
            proc.communicate()
            raise RuntimeError(
                f"Worker command timed out after {timeout_seconds:.0f}s: {' '.join(cmd)}"
            ) from exc
        except asyncio.CancelledError:
            _terminate_process_tree(proc)
            raise
    else:
        stdout_thread = threading.Thread(
            target=_pump_stdout,
            args=(proc.stdout, stdout_chunks),
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=_pump_stderr,
            args=(proc.stderr, loop, events, error_lines),
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()
        deadline = time.monotonic() + timeout_seconds
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                event = await asyncio.wait_for(events.get(), timeout=remaining)
                if event is None:
                    break
                await _report_mcp_progress(mcp_ctx, *event)

            remaining = max(0.1, deadline - time.monotonic())
            await asyncio.wait_for(asyncio.to_thread(proc.wait), timeout=remaining)
        except TimeoutError as exc:
            _terminate_process_tree(proc)
            stdout_thread.join(timeout=2.0)
            stderr_thread.join(timeout=2.0)
            raise RuntimeError(
                f"Worker command timed out after {timeout_seconds:.0f}s: {' '.join(cmd)}"
            ) from exc
        except asyncio.CancelledError:
            _terminate_process_tree(proc)
            stdout_thread.join(timeout=2.0)
            stderr_thread.join(timeout=2.0)
            raise
        stdout_thread.join(timeout=2.0)
        stderr_thread.join(timeout=2.0)
        stdout = "".join(stdout_chunks)
        stderr = "\n".join(error_lines)

    if proc.returncode != 0:
        detail = stderr.strip() or stdout.strip() or f"exit code {proc.returncode}"
        raise RuntimeError(f"Worker command failed (exit {proc.returncode}): {detail}")

    try:
        parsed: object = json.loads(stdout)
    except json.JSONDecodeError as exc:
        detail = stderr.strip() or stdout.strip()
        raise RuntimeError(f"Worker command returned invalid JSON: {detail}") from exc

    if not isinstance(parsed, dict):
        raise RuntimeError("Worker command returned non-object JSON payload.")
    return cast(dict[str, object], parsed)


def _parse_analyze_result(payload: dict[str, object]) -> AnalyzeResult:
    raw_targets = payload.get("targets")
    if not isinstance(raw_targets, list):
        raise RuntimeError("Worker analyze payload missing 'targets' list.")
    targets: list[AnalyzeTargetResult] = []
    for item in cast(list[object], raw_targets):
        if not isinstance(item, dict):
            raise RuntimeError("Worker analyze target entry is not an object.")
        entry = cast(dict[str, object], item)
        raw_duration = entry.get("duration_seconds", 0.0)
        duration = float(raw_duration) if isinstance(raw_duration, (int, float)) else 0.0
        targets.append(
            AnalyzeTargetResult(
                binary=BinaryName(str(entry["binary"])),
                project_path=Path(str(entry["project_path"])),
                analyzed=bool(entry["analyzed"]),
                skipped=bool(entry["skipped"]),
                duration_seconds=duration,
            )
        )
    return AnalyzeResult(targets=tuple(targets))


def _as_int(value: object) -> int:
    return int(value) if isinstance(value, (int, float)) else 0


def _parse_extract_result(payload: dict[str, object]) -> ExtractResult:
    raw_targets = payload.get("targets")
    if not isinstance(raw_targets, list):
        raise RuntimeError("Worker extract payload missing 'targets' list.")
    targets: list[ExtractTargetResult] = []
    for item in cast(list[object], raw_targets):
        if not isinstance(item, dict):
            raise RuntimeError("Worker extract target entry is not an object.")
        entry = cast(dict[str, object], item)
        raw_duration = entry.get("duration_seconds", 0.0)
        duration = float(raw_duration) if isinstance(raw_duration, (int, float)) else 0.0
        targets.append(
            ExtractTargetResult(
                binary=BinaryName(str(entry["binary"])),
                db_path=Path(str(entry["db_path"])),
                skipped=bool(entry.get("skipped", False)),
                duration_seconds=duration,
                functions_total=_as_int(entry.get("functions_total", 0)),
                pseudocode_ok=_as_int(entry.get("pseudocode_ok", 0)),
                pseudocode_timeout=_as_int(entry.get("pseudocode_timeout", 0)),
                pseudocode_error=_as_int(entry.get("pseudocode_error", 0)),
                pseudocode_skipped=_as_int(entry.get("pseudocode_skipped", 0)),
            )
        )
    return ExtractResult(targets=tuple(targets))


def build_mcp_server(
    ctx: WorkspaceContext,
    cli_overrides: tuple[str, ...] = (),
) -> MCPServer:
    """Create an `MCPServer` exposing twdll domain entrypoints bound to `ctx`."""
    server = MCPServer("twdll")

    @server.tool(structured_output=True)
    def twdll_init(
        targets: list[BinaryName] | None = None,
        skip_toolchain: bool = False,
        skip_binaries: bool = False,
    ) -> InitResult:
        """Initialize twdll.toml, stage active binaries, and provision .twdll/init/tools/.

        Reloads twdll.toml before running so external edits to [binaries] or [toolchain] apply.
        `attila_linux_64` (reference binary) is always included alongside `targets` (1+ 32-bit
        targets). When `skip_binaries=False`, missing binaries trigger Steam Console + clipboard
        copy for the first missing depot command. When `skip_toolchain=False`, missing portable
        Ghidra 12.2 + JDK 25 are downloaded into `.twdll/init/tools/`.
        """
        current_ctx = _refresh_context(ctx)
        updated_ctx, persist = _apply_init_overrides(current_ctx, targets)
        return init(
            ctx=updated_ctx,
            persist_config=persist,
            skip_toolchain=skip_toolchain,
            skip_binaries=skip_binaries,
        )

    @server.tool(structured_output=True)
    def twdll_status() -> WorkspaceStatus:
        """Show read-only status of workspace, toolchain, active binaries, and pipeline steps."""
        return status(ctx=_refresh_context(ctx))

    @server.tool(structured_output=True)
    def twdll_clean(target: CleanTarget) -> CleanResult:
        """Delete .twdll/<step>/ artifacts for a pipeline step (or all steps)."""
        return clean(ctx=_refresh_context(ctx), target=target)

    @server.tool(structured_output=True)
    async def twdll_analyze(
        binaries: list[BinaryName] | None = None,
        mcp_ctx: Context[object, object] | None = None,
    ) -> AnalyzeResult:
        """Run headless decompiler analysis in an isolated worker subprocess.

        Timing & client timeout warning: Full auto-analysis of `attila_linux_64` (~169k
        functions) typically takes 15-25+ minutes (32-bit targets take several minutes each),
        exceeding the ~60s call timeout of many MCP clients unless timeouts reset on
        `notifications/progress`. When shell access is available, prefer running
        `./twdll analyze` (or `./tools/remote run analyze`) in a background terminal session.
        """
        args = tuple(binary.value for binary in binaries) if binaries else ()
        cmd = _build_worker_cmd(cli_overrides, "analyze", args)
        payload = await _run_worker_json(ctx, cmd, mcp_ctx=mcp_ctx)
        return _parse_analyze_result(payload)

    @server.tool(structured_output=True)
    async def twdll_extract(
        binaries: list[BinaryName] | None = None,
        force: bool = False,
        mcp_ctx: Context[object, object] | None = None,
    ) -> ExtractResult:
        """Extract facts and decompiled pseudocode into `.twdll/extract/*.sqlite`.

        Timing & client timeout warning: Full extraction of `attila_linux_64` (~169k functions)
        typically takes 15-25+ minutes (32-bit targets also take several minutes each). Even with
        `notifications/progress` updates, many MCP clients enforce a hard call timeout below 20
        minutes. When shell access is available, prefer running `./twdll extract` (or
        `./tools/remote run extract`) in a background terminal session.
        """
        args: list[str] = [binary.value for binary in binaries] if binaries else []
        if force:
            args.append("--force")
        cmd = _build_worker_cmd(cli_overrides, "extract", tuple(args))
        payload = await _run_worker_json(
            ctx,
            cmd,
            timeout_seconds=_EXTRACT_WORKER_TIMEOUT_SECONDS,
            mcp_ctx=mcp_ctx,
        )
        return _parse_extract_result(payload)

    return server


def serve_mcp(
    ctx: WorkspaceContext,
    cli_overrides: tuple[str, ...] = (),
) -> None:
    """Run the twdll MCP server over stdio transport."""
    build_mcp_server(ctx, cli_overrides=cli_overrides).run(transport="stdio")
