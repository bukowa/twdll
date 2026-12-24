"""Typer CLI entrypoint for twdll (`cli/src/twdll/cli.py`).

By architectural contract (enforced via import-linter), this is the ONLY module
in twdll allowed to import `typer` or `rich`.
"""

from __future__ import annotations

import json
import queue
import sys
import threading
import time
from collections.abc import Generator, Sequence
from contextlib import contextmanager
from dataclasses import replace
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.prompt import Confirm, Prompt
from rich.table import Column, Table
from rich.text import Text

from twdll.analyze import analyze
from twdll.domain import (
    BINARY_SPECS,
    REFERENCE_BINARIES,
    SELECTABLE_TARGETS,
    STEAM_CONSOLE_URL,
    AnalyzeStatus,
    ArtifactState,
    BinaryName,
    BinarySpec,
    BinaryStatus,
    CleanTarget,
    ExtractStatus,
    HostOS,
    ProgressCallback,
    ProgressEvent,
    ProgressKind,
    QueryError,
    SqlQueryResult,
    SqlScalar,
    SqlSchemaObject,
    SqlSchemaResult,
    StepSummary,
    ToolchainStatus,
    WorkspaceContext,
    noop_progress,
    normalize_targets,
    parse_utc_timestamp,
    verify_binary_header,
)
from twdll.extract import extract, open_ghidra
from twdll.init import (
    clean,
    discover_steam_binaries,
    init,
    open_depot_console,
    status,
)
from twdll.mcp_server import serve_mcp
from twdll.sql import SqlPreset, load_sql_presets, run_schema, run_sql, run_sql_preset

_console = Console()

app = typer.Typer(
    name="twdll",
    help="Cross-platform reverse-engineering CLI for Warscape Total War.",
    no_args_is_help=True,
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)


class ProgressMode(StrEnum):
    """Progress reporting strategy for stderr output."""

    AUTO = "auto"
    RICH = "rich"
    PLAIN = "plain"
    JSON = "json"
    NONE = "none"


def _resolve_root() -> Path:
    return Path.cwd().resolve()


def _get_context(cli_ctx: typer.Context) -> WorkspaceContext:
    if isinstance(cli_ctx.obj, WorkspaceContext):
        return cli_ctx.obj
    return WorkspaceContext.from_root(_resolve_root())


@app.callback()
def main_callback(
    cli_ctx: typer.Context,
    ghidra_dir: Annotated[
        Path | None,
        typer.Option("--ghidra-dir", help="Override Ghidra installation directory."),
    ] = None,
    java_home: Annotated[
        Path | None,
        typer.Option("--java-home", help="Override JDK installation directory (JAVA_HOME)."),
    ] = None,
    progress: Annotated[
        ProgressMode,
        typer.Option(
            "--progress",
            help="Progress output mode on stderr (auto: rich on TTY, plain lines otherwise).",
        ),
    ] = ProgressMode.AUTO,
) -> None:
    """Build WorkspaceContext from twdll.toml and root CLI overrides."""
    ctx = WorkspaceContext.from_root(_resolve_root())
    toolchain = replace(
        ctx.config.toolchain,
        ghidra_dir=ghidra_dir if ghidra_dir is not None else ctx.config.toolchain.ghidra_dir,
        java_home=java_home if java_home is not None else ctx.config.toolchain.java_home,
    )
    cli_ctx.obj = replace(ctx, config=replace(ctx.config, toolchain=toolchain))

    overrides: list[str] = []
    if ghidra_dir is not None:
        overrides.extend(["--ghidra-dir", str(ghidra_dir)])
    if java_home is not None:
        overrides.extend(["--java-home", str(java_home)])
    cli_ctx.meta["twdll_cli_overrides"] = tuple(overrides)
    cli_ctx.meta["twdll_progress_mode"] = progress


def _format_count(value: int) -> str:
    if value >= 1_000_000:
        return f"{value / 1_000_000:.1f}M"
    if value >= 100_000:
        return f"{value / 1_000:.1f}k"
    return str(value)


def _format_progress_units(event: ProgressEvent) -> str:
    if event.kind is ProgressKind.DOWNLOAD:
        done_mb = event.completed / (1024 * 1024)
        if event.total is not None and event.total > 0:
            total_mb = event.total / (1024 * 1024)
            return f"{done_mb:6.1f}/{total_mb:.1f} MB"
        return f"{done_mb:6.1f} MB"
    if event.total is not None:
        return f"{_format_count(event.completed)}/{_format_count(event.total)}"
    return ""


def _resolve_progress_mode(cli_ctx: typer.Context, *, json_output: bool) -> ProgressMode:
    configured = cli_ctx.meta.get("twdll_progress_mode", ProgressMode.AUTO)
    mode = configured if isinstance(configured, ProgressMode) else ProgressMode.AUTO
    if mode is not ProgressMode.AUTO:
        return mode
    if json_output:
        return ProgressMode.NONE
    return ProgressMode.RICH if sys.stderr.isatty() else ProgressMode.PLAIN


def _format_elapsed(seconds: float) -> str:
    whole = max(0, int(seconds))
    hours, rem = divmod(whole, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def _format_plain_progress(event: ProgressEvent, elapsed_seconds: float) -> str:
    elapsed = _format_elapsed(elapsed_seconds)
    units = _format_progress_units(event)
    if event.total is not None and event.total > 0:
        pct = min(100.0, (event.completed / event.total) * 100.0)
        detail = f"{pct:5.1f}%, {units}" if units else f"{pct:5.1f}%"
        return f"[{elapsed}] {event.label} ({detail})"
    if units:
        return f"[{elapsed}] {event.label} ({units})"
    return f"[{elapsed}] {event.label}"


def _should_emit_throttled(
    state: dict[str, tuple[float, str, int, int | None]],
    event: ProgressEvent,
    now: float,
    interval_seconds: float,
) -> bool:
    prev = state.get(event.task_key)
    if prev is None:
        state[event.task_key] = (now, event.label, event.completed, event.total)
        return True
    last_time, last_label, last_completed, last_total = prev
    is_finished = (
        event.total is not None
        and event.total > 0
        and event.completed >= event.total
        and last_completed < event.total
    )
    label_changed = event.label != last_label
    subpass_reset = event.completed < last_completed or event.total != last_total
    due = (now - last_time) >= interval_seconds
    if is_finished or label_changed or subpass_reset or due:
        state[event.task_key] = (now, event.label, event.completed, event.total)
        return True
    return False


@contextmanager
def _cli_progress(mode: ProgressMode) -> Generator[ProgressCallback]:
    if mode is ProgressMode.NONE:
        yield noop_progress
        return

    if mode in (ProgressMode.PLAIN, ProgressMode.JSON):
        started = time.monotonic()
        state: dict[str, tuple[float, str, int, int | None]] = {}
        interval = 5.0 if mode is ProgressMode.PLAIN else 0.5
        lock = threading.Lock()

        def emit_stream(event: ProgressEvent) -> None:
            now = time.monotonic()
            with lock:
                if not _should_emit_throttled(state, event, now, interval):
                    return
            if mode is ProgressMode.PLAIN:
                line = _format_plain_progress(event, now - started)
            else:
                line = json.dumps(
                    {
                        "kind": event.kind.value,
                        "task_key": event.task_key,
                        "label": event.label,
                        "completed": event.completed,
                        "total": event.total,
                    },
                    separators=(",", ":"),
                )
            print(line, file=sys.stderr, flush=True)

        yield emit_stream
        return

    progress = Progress(
        SpinnerColumn(),
        TextColumn(
            "[bold blue]{task.description}",
            table_column=Column(min_width=40, max_width=72, no_wrap=True, overflow="ellipsis"),
        ),
        BarColumn(bar_width=20),
        TaskProgressColumn(),
        TextColumn("[cyan]{task.fields[units]}"),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
        console=Console(stderr=True),
        speed_estimate_period=300.0,
    )
    tasks: dict[str, TaskID] = {}
    task_bounds: dict[str, tuple[int, int | None]] = {}

    def report(event: ProgressEvent) -> None:
        units = _format_progress_units(event)
        task_id = tasks.get(event.task_key)
        if task_id is None:
            tasks[event.task_key] = progress.add_task(
                event.label,
                total=event.total,
                completed=event.completed,
                units=units,
            )
            task_bounds[event.task_key] = (event.completed, event.total)
            return
        prev_completed, prev_total = task_bounds.get(event.task_key, (0, None))
        is_new_subpass = (prev_completed > 0 and event.completed < prev_completed) or (
            prev_total is not None and event.total != prev_total
        )
        if is_new_subpass:
            progress.reset(
                task_id,
                total=event.total,
                completed=event.completed,
                description=event.label,
                units=units,
            )
        else:
            progress.update(
                task_id,
                description=event.label,
                total=event.total,
                completed=event.completed,
                units=units,
            )
        task_bounds[event.task_key] = (event.completed, event.total)

    with progress:
        yield report


def _binary_state_badge(binary: BinaryStatus) -> str:
    if binary.staged:
        if binary.sha256_match is False:
            return "[bold yellow]staged (sha256 mismatch)[/]"
        return "[bold green]staged[/]"
    if binary.discovered_path is not None:
        return "[bold yellow]discovered[/]"
    return "[bold red]missing[/]"


def _print_toolchain(toolchain: ToolchainStatus) -> None:
    badge = "[bold green]READY[/]" if toolchain.ready else "[bold red]MISSING[/]"
    table = Table(
        title=f"Toolchain: {badge}",
        title_justify="left",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Tool", style="bold")
    table.add_column("Status")
    table.add_column("Source", style="dim")
    table.add_column("Location")
    for tool in toolchain.tools:
        tool_state = "[green]ready[/]" if tool.ready else "[red]missing[/]"
        loc = str(tool.path) if tool.path is not None else "-"
        table.add_row(tool.name.value, tool_state, tool.source.value, loc)
    _console.print(table)


def _print_binaries(binaries: Sequence[BinaryStatus]) -> None:
    staged_count = sum(1 for b in binaries if b.staged)
    count_style = "green" if staged_count == len(binaries) else "yellow"
    table = Table(
        title=f"Binaries ([bold {count_style}]{staged_count}/{len(binaries)} staged[/])",
        title_justify="left",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Binary", style="bold")
    table.add_column("Arch", style="dim")
    table.add_column("Status")
    table.add_column("Source", style="dim")
    table.add_column("Location")
    for binary in binaries:
        loc_path = binary.staged_path or binary.discovered_path
        loc = str(loc_path) if loc_path is not None else "-"
        table.add_row(
            binary.name.value,
            binary.arch.value,
            _binary_state_badge(binary),
            binary.source.value,
            loc,
        )
    _console.print(table)
    for binary in binaries:
        if binary.instruction is not None:
            color = "yellow" if binary.staged and binary.sha256_match is False else "cyan"
            _console.print(f"  [{color}]-> {binary.name.value}:[/] {binary.instruction}")


def _artifact_state_badge(state: ArtifactState) -> str:
    match state:
        case ArtifactState.READY:
            return "[bold green]ready[/]"
        case ArtifactState.STALE:
            return "[bold yellow]stale[/]"
        case ArtifactState.INCOMPLETE:
            return "[bold yellow]incomplete[/]"
        case ArtifactState.MISSING:
            return "[bold red]missing[/]"


def _format_utc_timestamp(raw: str | None) -> str:
    if raw is None:
        return "-"
    parsed = parse_utc_timestamp(raw)
    if parsed is None:
        return raw
    return parsed.strftime("%Y-%m-%d %H:%M:%S UTC")


def _print_artifact_table(
    title_prefix: str,
    timestamp_column: str,
    items: Sequence[AnalyzeStatus | ExtractStatus],
) -> None:
    ready_count = sum(1 for item in items if item.ready)
    if items and ready_count == len(items):
        count_style = "green"
    elif ready_count > 0:
        count_style = "yellow"
    else:
        count_style = "red"
    table = Table(
        title=f"{title_prefix} ([bold {count_style}]{ready_count}/{len(items)} ready[/])",
        title_justify="left",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Binary", style="bold", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Ghidra", style="dim", no_wrap=True)
    table.add_column(timestamp_column, style="dim", no_wrap=True)
    table.add_column("Location")
    for item in items:
        if isinstance(item, AnalyzeStatus):
            timestamp = item.analyzed_at
            loc_path = item.project_path
        else:
            timestamp = item.extracted_at
            loc_path = item.db_path
        table.add_row(
            item.binary.value,
            _artifact_state_badge(item.state),
            item.ghidra_version or "-",
            _format_utc_timestamp(timestamp),
            str(loc_path) if loc_path is not None else "-",
        )
    _console.print(table)
    for item in items:
        if item.reason is not None:
            _console.print(f"  [yellow]-> {item.binary.value}:[/] {item.reason}")


def _print_steps(steps: Sequence[StepSummary]) -> None:
    table = Table(
        title="Step Directories",
        title_justify="left",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Step", style="bold")
    table.add_column("State")
    table.add_column("Directory")
    for item in steps:
        state = "[green]exists[/]" if item.exists else "[dim]empty[/]"
        table.add_row(item.step.value, state, str(item.directory))
    _console.print(table)


def _is_interactive_tty() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def parse_target_selection(
    raw: str,
    default_targets: tuple[BinaryName, ...],
) -> tuple[BinaryName, ...] | None:
    cleaned = raw.strip()
    if not cleaned:
        return default_targets
    if cleaned.lower() == "all":
        return SELECTABLE_TARGETS
    tokens = [tok for tok in cleaned.replace(",", " ").split() if tok]
    chosen: list[BinaryName] = []
    for tok in tokens:
        if tok.isdigit():
            idx = int(tok) - 1
            if not (0 <= idx < len(SELECTABLE_TARGETS)):
                return None
            chosen.append(SELECTABLE_TARGETS[idx])
            continue
        try:
            chosen.append(BinaryName(tok))
        except ValueError:
            return None
    try:
        return normalize_targets(chosen)
    except ValueError:
        return None


def _default_wizard_targets(
    ctx: WorkspaceContext,
    steam_binaries: dict[BinaryName, Path],
) -> tuple[BinaryName, ...]:
    if ctx.paths.config_file.is_file():
        return ctx.config.targets
    found = tuple(name for name in SELECTABLE_TARGETS if name in steam_binaries)
    return found if found else SELECTABLE_TARGETS


def _prompt_targets(
    ctx: WorkspaceContext,
    steam_binaries: dict[BinaryName, Path],
) -> tuple[BinaryName, ...]:
    ref_names = ", ".join(name.value for name in REFERENCE_BINARIES)
    _console.print(f"[dim]Reference binary (always included):[/] [green]{ref_names}[/]")
    _console.print("[bold]Select 32-bit target(s) to reverse-engineer:[/]")
    for idx, name in enumerate(SELECTABLE_TARGETS, start=1):
        spec = BINARY_SPECS[name]
        found = name in steam_binaries
        tag = "[green](found in Steam)[/]" if found else "[dim](not found in Steam)[/]"
        _console.print(f"  [cyan]{idx}[/]. {name.value} ({spec.default_install_dir}) {tag}")

    defaults = _default_wizard_targets(ctx, steam_binaries)
    default_indices = ",".join(str(SELECTABLE_TARGETS.index(t) + 1) for t in defaults)
    while True:
        raw = Prompt.ask(
            "[bold]Targets[/] (comma-separated numbers, names, or 'all')",
            default=default_indices,
            console=_console,
        )
        parsed = parse_target_selection(raw, defaults)
        if parsed is not None:
            return parsed
        _console.print("[red]Invalid selection. Choose at least one valid 32-bit target.[/]")


def _poll_stable_depot_binary(
    spec: BinarySpec,
    host_os: HostOS,
    prev_size: int | None,
) -> tuple[Path | None, int | None]:
    found = discover_steam_binaries(host_os).get(spec.name)
    if found is None:
        return None, None
    try:
        size = found.stat().st_size
    except OSError:
        return None, None
    if prev_size is not None and size > 0 and size == prev_size:
        return found, size
    return None, size


def _handle_depot_user_input(
    line: str,
    spec: BinarySpec,
    host_os: HostOS,
) -> tuple[bool, Path | None]:
    cleaned = line.strip()
    if cleaned.lower() == "skip":
        return True, None
    if not cleaned:
        if spec.name in discover_steam_binaries(host_os):
            return True, None
        _console.print("[yellow]Not found in Steam depot yet—still watching...[/]")
        return False, None
    candidate = Path(cleaned).expanduser()
    if verify_binary_header(candidate, spec.arch):
        _console.print(f"[green]Verified {spec.arch.value} binary:[/] {candidate}")
        return True, candidate
    _console.print(f"[red]Invalid {spec.arch.value} binary:[/] {candidate}")
    return False, None


def _start_stdin_reader() -> queue.Queue[str]:
    input_queue: queue.Queue[str] = queue.Queue()

    def _read_lines() -> None:
        for line in sys.stdin:
            input_queue.put(line)

    threading.Thread(target=_read_lines, daemon=True).start()
    return input_queue


def _prompt_local_binary_path(spec: BinarySpec) -> Path | None:
    _console.print(
        f"[yellow]Steam client not detected for {spec.name.value} ({spec.file_name}).[/]"
    )
    while True:
        raw = Prompt.ask(
            f"[bold]Local path to {spec.file_name}[/] (Enter to skip)",
            default="",
            console=_console,
        ).strip()
        if not raw:
            return None
        candidate = Path(raw).expanduser()
        if verify_binary_header(candidate, spec.arch):
            _console.print(f"[green]Verified {spec.arch.value} binary:[/] {candidate}")
            return candidate
        _console.print(f"[red]Invalid {spec.arch.value} binary:[/] {candidate}")


def _watch_steam_depot(
    spec: BinarySpec,
    depot_command: str,
    host_os: HostOS,
    input_queue: queue.Queue[str],
    *,
    clipboard_copied: bool,
) -> Path | None:
    status_line = (
        "[green]Steam Console opened & command copied to clipboard.[/]"
        if clipboard_copied
        else f"[yellow]Steam Console opened ({STEAM_CONSOLE_URL}). Paste the command below.[/]"
    )
    _console.print(
        Panel(
            f"{status_line}\n\n"
            f"[bold cyan]{depot_command}[/]\n\n"
            "[dim]Waiting for Steam depot download (auto-checking every 1s). "
            "Press Enter to check now, paste a custom path, or type 'skip'.[/]",
            title=f"Binary Required: {spec.name.value} ({spec.default_install_dir})",
            border_style="cyan",
        )
    )
    prev_size: int | None = None
    try:
        with _console.status(f"[cyan]Waiting for {spec.name.value} download...[/]"):
            while True:
                found, prev_size = _poll_stable_depot_binary(spec, host_os, prev_size)
                if found is not None:
                    _console.print(f"[bold green]Detected completed depot binary:[/] {found}")
                    return None
                try:
                    line = input_queue.get(timeout=1.0)
                except queue.Empty:
                    continue
                done, custom_path = _handle_depot_user_input(line, spec, host_os)
                if done:
                    return custom_path
    except KeyboardInterrupt:
        _console.print(f"[yellow]Skipping wait for {spec.name.value}.[/]")
        return None


def _find_missing_active_specs(ctx: WorkspaceContext) -> list[BinarySpec]:
    return [
        BINARY_SPECS[item.name]
        for item in status(ctx).binaries
        if not item.staged and item.discovered_path is None
    ]


def _resolve_missing_binaries(ctx: WorkspaceContext) -> dict[BinaryName, Path | None]:
    updated = dict(ctx.config.binaries)
    missing = _find_missing_active_specs(ctx)
    input_queue: queue.Queue[str] | None = None
    for spec in missing:
        if spec.depot_command is None:
            continue
        opened, copied = open_depot_console(spec.depot_command, ctx.host_os)
        if not opened and input_queue is None:
            custom_path = _prompt_local_binary_path(spec)
        else:
            input_queue = input_queue if input_queue is not None else _start_stdin_reader()
            custom_path = _watch_steam_depot(
                spec,
                spec.depot_command,
                ctx.host_os,
                input_queue,
                clipboard_copied=copied,
            )
        if custom_path is not None:
            updated[spec.name] = custom_path
    return updated


def _prompt_save_ghidra_projects(ctx: WorkspaceContext) -> bool:
    _console.print(
        "[dim]Optional: save enriched Ghidra projects during extract for manual GUI inspection "
        "(~5 GB for attila_linux_64). If you do not plan to open and browse databases manually "
        "in Ghidra, leave this false.[/]"
    )
    return Confirm.ask(
        "[bold]Save enriched Ghidra projects during extract?[/]",
        default=ctx.config.save_ghidra_projects,
        console=_console,
    )


def _run_init_wizard(ctx: WorkspaceContext, *, skip_binaries: bool) -> WorkspaceContext:
    _console.print(Panel.fit("[bold cyan]twdll init[/] — Workspace Setup", border_style="cyan"))
    steam_binaries = discover_steam_binaries(ctx.host_os)
    targets = _prompt_targets(ctx, steam_binaries)
    save_ghidra_projects = _prompt_save_ghidra_projects(ctx)
    updated_ctx = replace(
        ctx,
        config=replace(ctx.config, targets=targets, save_ghidra_projects=save_ghidra_projects),
    )
    if skip_binaries:
        return updated_ctx
    binaries = _resolve_missing_binaries(updated_ctx)
    return replace(updated_ctx, config=replace(updated_ctx.config, binaries=binaries))


def _cli_cmd(host_os: HostOS) -> str:
    return ".\\twdll.cmd" if host_os is HostOS.WINDOWS else "./twdll"


@app.command("init")
def init_command(
    cli_ctx: typer.Context,
    no_toolchain: Annotated[
        bool,
        typer.Option("--no-toolchain", help="Skip portable toolchain download/provisioning."),
    ] = False,
    no_binaries: Annotated[
        bool,
        typer.Option("--no-binaries", help="Skip Steam binary discovery and staging."),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Initialize twdll.toml, stage active binaries, and provision .twdll/init/tools/."""
    ctx = _get_context(cli_ctx)
    persist_config = False
    if not json_output and _is_interactive_tty():
        ctx = _run_init_wizard(ctx, skip_binaries=no_binaries)
        persist_config = True
    with _cli_progress(_resolve_progress_mode(cli_ctx, json_output=json_output)) as on_progress:
        result = init(
            ctx=ctx,
            persist_config=persist_config,
            skip_toolchain=no_toolchain,
            skip_binaries=no_binaries,
            on_progress=on_progress,
        )
    if json_output:
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return

    action = "Created" if result.config_created else "Updated"
    _console.print(f"[bold green]{action} config:[/] {result.config_file}")
    _print_binaries(result.binaries)
    _print_toolchain(result.toolchain)
    _console.print(
        f"\n[bold cyan]Next step:[/] run [bold]{_cli_cmd(ctx.host_os)} analyze[/] "
        "to analyze staged binaries."
    )


@app.command("status")
def status_command(
    cli_ctx: typer.Context,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Show read-only status of workspace, toolchain, staged/discovered binaries, and steps."""
    result = status(ctx=_get_context(cli_ctx))
    if json_output:
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return

    cfg_state = "[green]present[/]" if result.config_exists else "[yellow]missing (defaults)[/]"
    _console.print(
        Panel(
            f"[bold]Workspace:[/] {result.root}\n"
            f"[bold]Config:[/]    {result.config_file} ({cfg_state})\n"
            f"[bold]Host OS:[/]   {result.host_os.value}",
            title="[bold cyan]twdll status[/]",
            border_style="cyan",
        )
    )
    _print_binaries(result.binaries)
    _print_toolchain(result.toolchain)
    _print_artifact_table("Analyzed", "Analyzed At", result.analyzed)
    _print_artifact_table("Extracted", "Extracted At", result.extracted)
    _print_steps(result.steps)


@app.command("analyze")
def analyze_command(
    cli_ctx: typer.Context,
    binaries: Annotated[
        list[BinaryName] | None,
        typer.Argument(help="Binaries to analyze (defaults to all staged binaries)."),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help="Rebuild Ghidra project even if already analyzed."),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Run headless decompiler analysis on staged binaries into .twdll/analyze/."""
    ctx = _get_context(cli_ctx)
    targets = tuple(binaries) if binaries else ()
    try:
        with _cli_progress(_resolve_progress_mode(cli_ctx, json_output=json_output)) as on_progress:
            result = analyze(ctx=ctx, binaries=targets, force=force, on_progress=on_progress)
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    if json_output:
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return

    for item in result.targets:
        state = (
            "[yellow]skipped[/]"
            if item.skipped
            else f"[green]analyzed[/] ({item.duration_seconds:.2f}s)"
        )
        _console.print(f"{item.binary.value}: {state} -> {item.project_path}")
        for stats in item.passes:
            errors = sum(count for _, count in stats.error_counts)
            counts = ", ".join(f"{name} {count:,}" for name, count in stats.counts)
            _console.print(f"  {stats.pass_name}: {errors} errors ({counts})")
            for sample in stats.sample_errors:
                _console.print(f"    {sample}", markup=False)
    _console.print(
        f"\n[bold cyan]Next step:[/] run [bold]{_cli_cmd(ctx.host_os)} extract[/] "
        "to build the SQLite Knowledge Bases."
    )


@app.command("extract")
def extract_command(
    cli_ctx: typer.Context,
    binaries: Annotated[
        list[BinaryName] | None,
        typer.Argument(help="Binaries to extract (defaults to all staged binaries)."),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help="Re-extract even if a completed SQLite DB already exists."),
    ] = False,
    save_ghidra_project: Annotated[
        bool | None,
        typer.Option(
            "--save-ghidra-project/--skip-ghidra-project",
            help="Save enriched Ghidra project in .twdll/extract/ (defaults to twdll.toml).",
        ),
    ] = None,
    max_payload_mb: Annotated[
        int,
        typer.Option(
            "--max-payload-mb",
            min=1,
            help="Ghidra decompiler max payload size in MB per function.",
        ),
    ] = 512,
    decompile_timeout: Annotated[
        int,
        typer.Option(
            "--decompile-timeout",
            min=1,
            help="Ghidra decompiler timeout in seconds per function.",
        ),
    ] = 30,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Extract facts and decompiled pseudocode from .twdll/analyze/ into .twdll/extract/."""
    ctx = _get_context(cli_ctx)
    targets = tuple(binaries) if binaries else ()
    try:
        with _cli_progress(_resolve_progress_mode(cli_ctx, json_output=json_output)) as on_progress:
            result = extract(
                ctx=ctx,
                binaries=targets,
                force=force,
                save_ghidra_project=save_ghidra_project,
                redirect_java_stdout=json_output,
                on_progress=on_progress,
                max_payload_mb=max_payload_mb,
                decompile_timeout=decompile_timeout,
            )
    except (FileNotFoundError, RuntimeError, ValueError, NotImplementedError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return

    for item in result.targets:
        if item.skipped:
            state = "[yellow]skipped[/]"
        else:
            state = (
                f"[green]extracted[/] ({item.duration_seconds:.2f}s, "
                f"ok={item.pseudocode_ok}/{item.functions_total}, "
                f"err={item.pseudocode_error}, timeout={item.pseudocode_timeout})"
            )
        suffix = f" | ghidra -> {item.ghidra_project_path}" if item.ghidra_project_path else ""
        _console.print(f"{item.binary.value}: {state} -> {item.db_path}{suffix}")
    _console.print(
        f"\n[bold green]Workspace ready.[/] Query the Knowledge Bases with "
        f"[bold]{_cli_cmd(ctx.host_os)} sql --schema[/]."
    )


@app.command("open")
def open_command(
    cli_ctx: typer.Context,
    binary: Annotated[
        BinaryName,
        typer.Argument(help="Binary whose enriched Ghidra project to open in Ghidra GUI."),
    ],
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Open an enriched Ghidra project in Ghidra GUI (building it from analyze if needed)."""
    ctx = _get_context(cli_ctx)
    try:
        with _cli_progress(_resolve_progress_mode(cli_ctx, json_output=json_output)) as on_progress:
            result = open_ghidra(
                ctx=ctx,
                binary=binary,
                redirect_java_stdout=json_output,
                on_progress=on_progress,
            )
    except (FileNotFoundError, RuntimeError, ValueError, NotImplementedError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return

    action = (
        f"[green]built & opened[/] ({result.duration_seconds:.2f}s)"
        if result.built
        else "[green]opened[/]"
    )
    _console.print(f"{result.binary.value}: {action} -> {result.project_path}")


def _format_sql_cell(value: SqlScalar) -> str:
    return "NULL" if value is None else str(value)


def _render_sql_schema_text(result: SqlSchemaResult, *, ddl: bool = False) -> None:
    attached_summary = ", ".join(
        f"{item.alias} ({item.binary.value}, sha256={item.binary_sha256[:12]})"
        for item in result.attached_binaries
    )
    typer.echo(f"Attached: {attached_summary}")
    if result.skipped_binaries:
        skipped_summary = ", ".join(
            f"{item.binary.value} ({item.reason})" for item in result.skipped_binaries
        )
        typer.echo(f"Skipped: {skipped_summary}")

    grouped: list[tuple[list[str], tuple[SqlSchemaObject, ...]]] = []
    index_by_key: dict[tuple[SqlSchemaObject, ...], int] = {}
    for db in result.databases:
        label = (
            f"{db.alias} ({db.binary.value})" if db.alias != db.binary.value else db.binary.value
        )
        existing = index_by_key.get(db.objects)
        if existing is not None:
            grouped[existing][0].append(label)
        else:
            index_by_key[db.objects] = len(grouped)
            grouped.append(([label], db.objects))

    for labels, objects in grouped:
        typer.echo(f"\n=== {', '.join(labels)} ===")
        if ddl:
            for obj in objects:
                typer.echo(f"{obj.sql};")
            continue
        tables = [obj for obj in objects if obj.kind == "table"]
        indexes = [obj for obj in objects if obj.kind == "index"]
        for obj in tables:
            typer.echo(f"  {obj.name} ({', '.join(obj.columns)})")
        if indexes:
            typer.echo("  Indexes:")
            for obj in indexes:
                tbl = obj.table_name or "?"
                typer.echo(f"    {obj.name}: {tbl}({', '.join(obj.columns)})")


def _render_sql_presets_text(presets: Sequence[SqlPreset]) -> None:
    if not presets:
        typer.echo("No SQL presets found.")
        return
    for preset in presets:
        param_sig = " ".join(
            f"<{p.name}>" if p.required else f"[{p.name}={p.default}]" for p in preset.params
        )
        target_note = (
            f"default: {', '.join(b.value for b in preset.binaries)}"
            if preset.binaries
            else (
                f"requires: {', '.join(preset.required_tables)}"
                if preset.required_tables
                else "any binary"
            )
        )
        header = f"@{preset.name} {param_sig}".strip()
        typer.echo(f"{header}  ({target_note})")
        typer.echo(f"  {preset.summary}")
        typer.echo(f"  Example: ./twdll sql {preset.example}")


def _estimate_table_width(result: SqlQueryResult) -> int:
    if not result.columns:
        return 0
    col_widths = [len(col) for col in result.columns]
    for row in result.rows:
        for idx, cell in enumerate(row):
            col_widths[idx] = max(col_widths[idx], len(_format_sql_cell(cell)))
    return sum(col_widths) + (3 * len(col_widths)) + 1


def _render_sql_query_text(result: SqlQueryResult, *, limit: int, each: bool = False) -> None:
    has_multiline = any(
        isinstance(cell, str) and "\n" in cell for row in result.rows for cell in row
    )
    has_tab = any(isinstance(cell, str) and "\t" in cell for row in result.rows for cell in row)
    is_tty = sys.stdout.isatty()
    exceeds_tty_width = is_tty and _estimate_table_width(result) > _console.width

    if has_multiline or exceeds_tty_width or (not is_tty and has_tab):
        for idx, row in enumerate(result.rows, start=1):
            typer.echo(f"--- row {idx} ---")
            for col, cell in zip(result.columns, row, strict=True):
                rendered = _format_sql_cell(cell)
                if "\n" in rendered:
                    typer.echo(f"{col}:\n{rendered}")
                else:
                    typer.echo(f"{col}: {rendered}")
    elif is_tty:
        table = Table(show_header=True)
        for col in result.columns:
            table.add_column(Text(col), overflow="fold")
        for row in result.rows:
            table.add_row(*(Text(_format_sql_cell(cell)) for cell in row))
        _console.print(table)
    else:
        typer.echo("\t".join(result.columns))
        for row in result.rows:
            typer.echo("\t".join(_format_sql_cell(cell) for cell in row))

    attached_label = ", ".join(
        item.binary.value if each else item.alias for item in result.attached_binaries
    )
    trunc_note = f" [truncated at {limit} rows]" if result.truncated else ""
    typer.echo(
        f"({len(result.rows)} rows in {result.elapsed_ms} ms; attached: {attached_label})"
        f"{trunc_note}",
        err=True,
    )


@app.command("sql")
def sql_command(
    cli_ctx: typer.Context,
    args: Annotated[
        list[str] | None,
        typer.Argument(
            metavar="QUERY_OR_PRESET [ARGS...]",
            help=(
                "Read-only SQL query, '@<preset> [ARGS...]' drop-in preset invocation, "
                "or an optional TABLE name when used with --schema or --ddl."
            ),
        ),
    ] = None,
    presets: Annotated[
        bool,
        typer.Option(
            "--presets",
            help="List all drop-in '@<preset>' SQL queries from cli/src/twdll/queries/.",
        ),
    ] = False,
    schema: Annotated[
        bool,
        typer.Option(
            "--schema",
            help=(
                "Show compact table/column/index summaries across attached extract databases "
                "(optionally filtered to a single TABLE)."
            ),
        ),
    ] = False,
    ddl: Annotated[
        bool,
        typer.Option(
            "--ddl",
            help=(
                "Print full CREATE TABLE/INDEX DDL across attached extract databases "
                "(implies --schema; optionally filtered to a single TABLE)."
            ),
        ),
    ] = False,
    binary: Annotated[
        list[BinaryName] | None,
        typer.Option(
            "-b",
            "--binary",
            help=(
                "Target binary (repeatable). A single -b opens that DB as 'main'; "
                "omitting -b or passing multiple -b attaches by binary name."
            ),
        ),
    ] = None,
    each: Annotated[
        bool,
        typer.Option(
            "--each",
            help=(
                "Run the same single-DB query independently against each target binary "
                "and prepend a 'binary' column."
            ),
        ),
    ] = False,
    limit: Annotated[
        int,
        typer.Option("--limit", min=1, help="Maximum number of rows to return."),
    ] = 100,
    timeout: Annotated[
        float,
        typer.Option("--timeout", min=0.1, help="Query timeout in seconds."),
    ] = 10.0,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Run a read-only SQL query, `@<preset>`, or inspect schemas across `.twdll/extract/*.sqlite`.

    Without `-b/--binary`, all completed databases are attached by binary name
    (qualify tables as `<binary>.<table>`, e.g. `attila_linux_64.functions`; use
    `--each` to run one single-DB query across multiple binaries).
    Pass `@<preset> [ARGS...]` to run a parameterized preset from `cli/src/twdll/queries/`
    (list them with `--presets`).
    Read-only SQL functions: `va(int)` (lowercase `0x...` hex),
    `pe_ret_kind(pop_bytes, ret_zero, ret_imm16)` (PE32 machine RET stack cleanup),
    `slice_lines(text, start, end)` (1-based inclusive), and
    `grep_lines(text, needle[, context])` (case-insensitive context grep).
    """
    raw_args = list(args or ())
    inspect_schema = schema or ddl

    if presets:
        if inspect_schema or raw_args or each:
            typer.echo(
                "Error: --presets cannot be combined with QUERY, --schema, --ddl, or --each.",
                err=True,
            )
            raise typer.Exit(code=1)
        try:
            loaded = load_sql_presets()
        except ValueError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1) from exc
        if json_output:
            typer.echo(json.dumps([p.to_dict() for p in loaded], indent=2))
            return
        _render_sql_presets_text(loaded)
        return

    if not inspect_schema and not raw_args:
        typer.echo(
            "Error: Pass a SQL QUERY, '@<preset> [ARGS...]', --presets, "
            "--schema [TABLE], or --ddl [TABLE].",
            err=True,
        )
        raise typer.Exit(code=1)
    if each and inspect_schema:
        typer.echo("Error: --each cannot be combined with --schema or --ddl.", err=True)
        raise typer.Exit(code=1)

    ctx = _get_context(cli_ctx)
    effective_each = each
    try:
        if inspect_schema:
            if len(raw_args) > 1:
                typer.echo(
                    "Error: Pass at most one TABLE name with --schema or --ddl.",
                    err=True,
                )
                raise typer.Exit(code=1)
            table_filter = raw_args[0] if raw_args else None
            schema_result = run_schema(
                ctx=ctx,
                binary=binary,
                table=table_filter,
                timeout_seconds=timeout,
            )
            if json_output:
                typer.echo(json.dumps(schema_result.to_dict(), indent=2))
                return
            _render_sql_schema_text(schema_result, ddl=ddl)
            return

        first = raw_args[0]
        if first.startswith("@"):
            query_result = run_sql_preset(
                ctx=ctx,
                preset_name=first,
                raw_args=raw_args[1:],
                binary=binary,
                each=each,
                limit=limit,
                timeout_seconds=timeout,
            )
            effective_each = each or len(query_result.attached_binaries) > 1
        else:
            if len(raw_args) > 1:
                typer.echo(
                    "Error: Unexpected extra arguments after SQL query. "
                    "Quote your SQL query or prefix a preset name with '@'.",
                    err=True,
                )
                raise typer.Exit(code=1)
            query_result = run_sql(
                ctx=ctx,
                query=first,
                binary=binary,
                each=each,
                limit=limit,
                timeout_seconds=timeout,
            )
    except (FileNotFoundError, ValueError, QueryError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(query_result.to_dict(), indent=2))
        return
    _render_sql_query_text(query_result, limit=limit, each=effective_each)


@app.command("mcp")
def mcp_command(cli_ctx: typer.Context) -> None:
    """Run the read-only stdio MCP server exposing extracted SQLite Knowledge Bases."""
    serve_mcp(ctx=_get_context(cli_ctx))


@app.command("clean")
def clean_command(
    cli_ctx: typer.Context,
    target: Annotated[
        CleanTarget,
        typer.Argument(help="Step directory to clean: init, analyze, extract, or all."),
    ],
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Delete .twdll/<step>/ artifacts created by a pipeline step (or all steps)."""
    result = clean(ctx=_get_context(cli_ctx), target=target)
    if json_output:
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return

    if not result.removed_directories:
        _console.print(f"[yellow]Nothing to clean for target '{result.target.value}'.[/]")
        return

    for removed in result.removed_directories:
        _console.print(f"[green]Removed:[/] {removed}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
