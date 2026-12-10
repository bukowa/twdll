"""Read-only stdio MCP server exposing Warscape RE SQLite Knowledge Bases (`twdll mcp`).

Exposes ad-hoc read-only SQLite queries (`sql`) alongside every drop-in `.sql`
preset in `cli/src/twdll/queries/` as native typed MCP tools with live database
discovery and live schema metadata.

By architectural contract (enforced via import-linter), this is the ONLY module
in twdll allowed to import `mcp`, and it delegates all DB access to `twdll.sql`.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import mcp.types as types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from twdll.domain import (
    BinaryName,
    QueryError,
    SqlQueryResult,
    SqlScalar,
    SqlSchemaObject,
    SqlSchemaResult,
    WorkspaceContext,
)
from twdll.sql import (
    QUERIES_DIR,
    SqlPreset,
    load_sql_presets,
    run_schema,
    run_sql,
    run_sql_preset,
)

_READ_ONLY_ANNOTATIONS = types.ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)

_BINARY_ENUM: list[str] = [b.value for b in BinaryName]

_SQL_UDFS_AND_GOTCHAS = (
    "Built-in read-only SQL UDFs:\n"
    "- va(int): formats integer VA/offset as lowercase 0x... hex (never use SQLite hex()).\n"
    "- pe_ret_kind(callee_pop_bytes, has_ret_zero, has_ret_imm16): classifies PE32 RET cleanup.\n"
    "- slice_lines(text, start_line, end_line): 1-based inclusive numbered line slice.\n"
    "- grep_lines(text, needle[, context]): case-insensitive numbered context grep.\n"
    "Gotchas: meta is key-value (key, value); join callers on indexed "
    "xrefs.from_function_address = functions.address; pseudocode.c_code is NULL unless "
    "status = 'ok'; filter dwarf_functions.is_declaration = 0 and symbols.is_primary = 1; "
    "'_' is a LIKE wildcard (use instr() or ESCAPE '\\'); never filter/group by arch."
)


def _format_sql_cell(value: SqlScalar) -> str:
    return "NULL" if value is None else str(value)


def format_query_result_text(result: SqlQueryResult, *, limit: int, each: bool = False) -> str:
    """Format a query result into compact, LLM-friendly TSV or multiline blocks."""
    has_multiline = any(
        isinstance(cell, str) and ("\n" in cell or "\t" in cell)
        for row in result.rows
        for cell in row
    )
    lines: list[str] = []
    if has_multiline:
        for idx, row in enumerate(result.rows, start=1):
            lines.append(f"--- row {idx} ---")
            for col, cell in zip(result.columns, row, strict=True):
                rendered = _format_sql_cell(cell)
                if "\n" in rendered:
                    lines.append(f"{col}:\n{rendered}")
                else:
                    lines.append(f"{col}: {rendered}")
    else:
        lines.append("\t".join(result.columns))
        for row in result.rows:
            lines.append("\t".join(_format_sql_cell(cell) for cell in row))

    attached_label = ", ".join(
        item.binary.value if each else item.alias for item in result.attached_binaries
    )
    trunc_note = f" [truncated at {limit} rows]" if result.truncated else ""
    lines.append(
        f"({len(result.rows)} rows in {result.elapsed_ms} ms; attached: {attached_label})"
        f"{trunc_note}"
    )
    return "\n".join(lines)


def format_schema_compact(schema: SqlSchemaResult) -> str:
    """Format a live SqlSchemaResult into a grouped, compact text reference."""
    grouped: list[tuple[list[str], tuple[SqlSchemaObject, ...]]] = []
    index_by_key: dict[tuple[SqlSchemaObject, ...], int] = {}
    for db in schema.databases:
        label = db.binary.value
        existing = index_by_key.get(db.objects)
        if existing is not None:
            grouped[existing][0].append(label)
        else:
            index_by_key[db.objects] = len(grouped)
            grouped.append(([label], db.objects))

    lines: list[str] = []
    for labels, objects in grouped:
        lines.append(f"=== {', '.join(labels)} ===")
        tables = [obj for obj in objects if obj.kind == "table"]
        indexes = [obj for obj in objects if obj.kind == "index"]
        for obj in tables:
            lines.append(f"  {obj.name} ({', '.join(obj.columns)})")
        if indexes:
            lines.append("  Indexes:")
            for obj in indexes:
                tbl = obj.table_name or "?"
                lines.append(f"    {obj.name}: {tbl}({', '.join(obj.columns)})")
    return "\n".join(lines)


def _probe_workspace_schema(ctx: WorkspaceContext) -> tuple[tuple[str, ...], str]:
    try:
        schema = run_schema(ctx)
    except (FileNotFoundError, QueryError):
        return (), "No completed extract databases found in .twdll/extract/."
    ready = tuple(item.binary.value for item in schema.attached_binaries)
    return ready, format_schema_compact(schema)


def _parse_binaries_arg(raw: object) -> tuple[BinaryName, ...] | None:
    if raw is None:
        return None
    items: Sequence[object]
    if isinstance(raw, str):
        items = (raw,)
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError("'binaries' must be a list of binary names.")

    parsed: list[BinaryName] = []
    for item in items:
        if not isinstance(item, str):
            raise ValueError(f"Invalid binary name {item!r}; expected one of {_BINARY_ENUM}.")
        try:
            parsed.append(BinaryName(item))
        except ValueError as exc:
            raise ValueError(
                f"Unknown binary {item!r}; expected one of: {', '.join(_BINARY_ENUM)}."
            ) from exc
    return tuple(parsed) if parsed else None


def _parse_int_arg(raw: object, *, name: str, default: int, minimum: int) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"'{name}' must be an integer >= {minimum}.")
    if raw < minimum:
        raise ValueError(f"'{name}' must be >= {minimum}.")
    return raw


def _parse_float_arg(raw: object, *, name: str, default: float, minimum: float) -> float:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"'{name}' must be a number >= {minimum}.")
    val = float(raw)
    if val < minimum:
        raise ValueError(f"'{name}' must be >= {minimum}.")
    return val


def _parse_bool_arg(raw: object, *, name: str, default: bool) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise ValueError(f"'{name}' must be a boolean.")
    return raw


def _build_sql_tool(ready_binaries: tuple[str, ...], schema_text: str) -> types.Tool:
    ready_line = (
        f"Ready databases: {', '.join(ready_binaries)}."
        if ready_binaries
        else "No extracted databases currently ready in .twdll/extract/."
    )
    description = (
        "Run a read-only SQLite query against Warscape Total War RE Knowledge Bases.\n"
        f"{ready_line}\n"
        "Pass one binary in `binaries` to query unqualified tables (`main`); omit `binaries` or "
        "pass multiple to qualify as `<binary>.<table>` (or set `each=true` to fan out one "
        "single-DB query across binaries).\n"
        f"{_SQL_UDFS_AND_GOTCHAS}\n\n"
        f"Live schema:\n{schema_text}"
    )
    return types.Tool(
        name="sql",
        description=description,
        input_schema={
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Read-only SQLite SELECT/WITH query.",
                },
                "binaries": {
                    "type": "array",
                    "items": {"type": "string", "enum": _BINARY_ENUM},
                    "description": (
                        "Target binary DB(s). One binary opens as 'main' (unqualified tables); "
                        "omitted or multiple attaches by binary name."
                    ),
                },
                "each": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Run one single-DB query independently on each target binary and prepend "
                        "a 'binary' column."
                    ),
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 100,
                    "description": "Maximum rows returned.",
                },
                "timeout_seconds": {
                    "type": "number",
                    "minimum": 0.1,
                    "default": 10.0,
                    "description": "Query timeout in seconds.",
                },
            },
            "required": ["query"],
        },
        annotations=_READ_ONLY_ANNOTATIONS,
    )


def _build_preset_tool(preset: SqlPreset) -> types.Tool:
    if preset.binaries:
        target_note = f"Default binary: {', '.join(b.value for b in preset.binaries)}."
    elif preset.required_tables:
        target_note = (
            f"Requires tables: {', '.join(preset.required_tables)} "
            "(runs on `binaries` or all matching DBs)."
        )
    else:
        target_note = "Runs on `binaries` or all ready DBs."

    properties: dict[str, Any] = {}
    required: list[str] = []
    for param in preset.params:
        if param.kind == "int":
            prop: dict[str, Any] = {
                "oneOf": [{"type": "integer"}, {"type": "string"}],
                "description": f"{param.description} (accepts 0x... hex string or integer).",
            }
        else:
            prop = {
                "type": "string",
                "description": param.description,
            }
        if not param.required and param.default is not None:
            prop["default"] = param.default
        properties[param.name] = prop
        if param.required:
            required.append(param.name)

    properties["binaries"] = {
        "type": "array",
        "items": {"type": "string", "enum": _BINARY_ENUM},
        "description": f"Optional target binary DB(s) override. {target_note}",
    }
    properties["limit"] = {
        "type": "integer",
        "minimum": 1,
        "default": 100,
        "description": "Maximum rows returned.",
    }
    properties["timeout_seconds"] = {
        "type": "number",
        "minimum": 0.1,
        "default": 10.0,
        "description": "Query timeout in seconds.",
    }

    return types.Tool(
        name=preset.name,
        description=f"{preset.summary}. {target_note}",
        input_schema={
            "type": "object",
            "properties": properties,
            "required": required,
        },
        annotations=_READ_ONLY_ANNOTATIONS,
    )


def dispatch_tool_call(
    ctx: WorkspaceContext,
    tool_name: str,
    arguments: Mapping[str, object] | None,
    *,
    presets_by_name: Mapping[str, SqlPreset],
    queries_dir: Path = QUERIES_DIR,
) -> types.CallToolResult:
    """Execute a single MCP tool call synchronously and return a CallToolResult."""
    args = dict(arguments or {})
    try:
        binaries = _parse_binaries_arg(args.get("binaries"))
        limit = _parse_int_arg(args.get("limit"), name="limit", default=100, minimum=1)
        timeout = _parse_float_arg(
            args.get("timeout_seconds"),
            name="timeout_seconds",
            default=10.0,
            minimum=0.1,
        )

        if tool_name == "sql":
            raw_query = args.get("query")
            if not isinstance(raw_query, str) or not raw_query.strip():
                raise ValueError("'query' must be a non-empty SQL string.")
            each = _parse_bool_arg(args.get("each"), name="each", default=False)
            result = run_sql(
                ctx=ctx,
                query=raw_query,
                binary=binaries,
                each=each,
                limit=limit,
                timeout_seconds=timeout,
            )
            text = format_query_result_text(result, limit=limit, each=each)
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=text)],
                is_error=False,
            )

        preset = presets_by_name.get(tool_name)
        if preset is None:
            known = ", ".join(["sql", *sorted(presets_by_name)])
            raise ValueError(f"Unknown tool {tool_name!r}. Available tools: {known}.")

        raw_preset_args: list[str] = []
        for param in preset.params:
            if param.name not in args or args[param.name] is None:
                continue
            val = args[param.name]
            if param.kind == "int":
                if isinstance(val, bool) or not isinstance(val, (int, str)):
                    raise ValueError(
                        f"Parameter '{param.name}' expects an integer or 0x... hex string."
                    )
                raw_preset_args.append(f"{param.name}={val}")
            else:
                if not isinstance(val, str):
                    raise ValueError(f"Parameter '{param.name}' expects a string.")
                raw_preset_args.append(f"{param.name}={val}")

        result = run_sql_preset(
            ctx=ctx,
            preset_name=preset.name,
            raw_args=raw_preset_args,
            binary=binaries,
            limit=limit,
            timeout_seconds=timeout,
            queries_dir=queries_dir,
        )
        effective_each = len(result.attached_binaries) > 1
        text = format_query_result_text(result, limit=limit, each=effective_each)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=text)],
            is_error=False,
        )
    except (FileNotFoundError, ValueError, QueryError) as exc:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=f"Error: {exc}")],
            is_error=True,
        )


def build_mcp_server(
    ctx: WorkspaceContext,
    *,
    queries_dir: Path = QUERIES_DIR,
) -> Server[object]:
    """Build the read-only twdll MCP Server instance with live DB metadata and presets."""
    presets = load_sql_presets(queries_dir)
    presets_by_name = {preset.name: preset for preset in presets}
    ready_binaries, schema_text = _probe_workspace_schema(ctx)
    tools: list[types.Tool] = [
        _build_sql_tool(ready_binaries, schema_text),
        *(_build_preset_tool(preset) for preset in presets),
    ]

    ready_summary = ", ".join(ready_binaries) if ready_binaries else "(none extracted yet)"
    instructions = (
        "Read-only reverse-engineering Knowledge Base for Warscape Total War binaries "
        f"(ready DBs: {ready_summary}). "
        "Use these tools directly for engine architecture, performance, C++ structs, vtables, "
        "xrefs, strings, and decompiled pseudocode — do not run `./twdll status` or "
        "`./twdll sql --presets`. For Attila C++ layouts/vtables, start from `attila_linux_64` "
        "(DWARF) and map onto `attila_windows_32`."
    )
    if not ready_binaries:
        instructions += (
            " NO KNOWLEDGE BASE IS SET UP YET: every tool will fail. Do not run the pipeline "
            "yourself. Tell the user to run, in a regular terminal: `./twdll init` (downloads "
            "the portable Ghidra/JDK/Rust toolchain and locates Steam binaries), then "
            "`./twdll analyze <binary>` and `./twdll extract <binary>` (headless Ghidra, can "
            "take hours per binary), or `./tools/remote pull-db <binary>` if a remote host "
            "is configured. Then restart the MCP server."
        )

    async def handle_list_tools(
        _req_ctx: ServerRequestContext[object],
        _params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=tools)

    async def handle_call_tool(
        _req_ctx: ServerRequestContext[object],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        return dispatch_tool_call(
            ctx,
            params.name,
            params.arguments,
            presets_by_name=presets_by_name,
            queries_dir=queries_dir,
        )

    return Server(
        "twdll",
        version="0.1.0",
        instructions=instructions,
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )


def serve_mcp(ctx: WorkspaceContext, *, queries_dir: Path = QUERIES_DIR) -> None:
    """Run the twdll MCP server over stdio until EOF."""
    server = build_mcp_server(ctx, queries_dir=queries_dir)

    async def _run() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(),
            )

    asyncio.run(_run())
