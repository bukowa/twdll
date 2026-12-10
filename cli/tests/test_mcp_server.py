"""Unit tests for the read-only stdio MCP server (`twdll.mcp_server`)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import cast

import mcp.types as types
from mcp import Client

from twdll.database import (
    ExtractStagingWriter,
    finalize_extract_staging_db,
    init_extract_staging_db,
)
from twdll.domain import (
    BINARY_SPECS,
    Address,
    BinaryArch,
    BinaryName,
    DecompileStatus,
    ExtractMeta,
    FunctionRow,
    PseudocodeRow,
    WorkspaceContext,
)
from twdll.mcp_server import build_mcp_server, dispatch_tool_call
from twdll.sql import SQL_HISTORY_FILENAME, load_sql_presets


def _seed_db(ctx: WorkspaceContext, binary: BinaryName) -> Path:
    spec = BINARY_SPECS[binary]
    staging = ctx.paths.extract_staging_db_path(binary)
    final = ctx.paths.extract_db_path(binary)
    init_extract_staging_db(staging, spec=spec)
    with ExtractStagingWriter(staging) as writer:
        writer.insert_functions_batch(
            (
                FunctionRow(
                    address=Address(0x10001000),
                    end_address=Address(0x10001040),
                    byte_size=0x40,
                    name="EMPIREBATTLE::tick_model",
                    namespace="EMPIREBATTLE",
                    signature="void tick_model(void)",
                    calling_convention="__cdecl",
                    is_thunk=False,
                    thunk_target_address=None,
                    is_noreturn=False,
                    is_variadic=False,
                    is_default_name=False,
                ),
            )
        )
        writer.insert_pseudocode_batch(
            (
                PseudocodeRow(
                    function_address=Address(0x10001000),
                    status=DecompileStatus.OK,
                    c_code="void tick_model(void) {\n  update_entities();\n}",
                    error_message=None,
                    line_count=3,
                    decompile_ms=4,
                ),
            )
        )
    finalize_extract_staging_db(
        staging,
        final,
        meta=ExtractMeta(
            binary=binary,
            arch=BinaryArch.ELF64 if binary is BinaryName.ATTILA_LINUX_64 else BinaryArch.PE32,
            pointer_size=8 if binary is BinaryName.ATTILA_LINUX_64 else 4,
            binary_sha256="a" * 64,
            image_base=Address(0x10000000),
            extracted_at="2026-12-10T00:00:00Z",
        ),
    )
    return final


def _text_of(result: types.CallToolResult) -> str:
    first = cast("types.TextContent", result.content[0])
    return first.text


def test_mcp_server_lists_sql_and_all_presets_with_live_schema(tmp_path: Path) -> None:
    ctx = WorkspaceContext.from_root(tmp_path)
    _seed_db(ctx, BinaryName.ATTILA_LINUX_64)

    server = build_mcp_server(ctx)

    async def _list() -> types.ListToolsResult:
        async with Client(server) as client:
            return await client.list_tools()

    list_result = asyncio.run(_list())

    tools_by_name = {tool.name: tool for tool in list_result.tools}
    expected_presets = {preset.name for preset in load_sql_presets()}
    assert "sql" in tools_by_name
    assert expected_presets.issubset(tools_by_name)

    sql_tool = tools_by_name["sql"]
    assert sql_tool.annotations is not None
    assert sql_tool.annotations.read_only_hint is True
    assert sql_tool.description is not None
    assert "attila_linux_64" in sql_tool.description
    assert "dwarf_members" in sql_tool.description
    assert "va(int)" in sql_tool.description

    code_props = tools_by_name["code"].input_schema["properties"]
    assert code_props["va"]["oneOf"] == [{"type": "integer"}, {"type": "string"}]
    layout_props = tools_by_name["layout"].input_schema["properties"]
    assert "class" in layout_props


def test_mcp_server_starts_cleanly_without_extracted_dbs(tmp_path: Path) -> None:
    ctx = WorkspaceContext.from_root(tmp_path)
    server = build_mcp_server(ctx)

    async def _list() -> types.ListToolsResult:
        async with Client(server) as client:
            return await client.list_tools()

    list_result = asyncio.run(_list())
    sql_tool = next(t for t in list_result.tools if t.name == "sql")
    assert sql_tool.description is not None
    assert "No extracted databases currently ready" in sql_tool.description


def test_mcp_dispatch_sql_and_presets_with_hex_va_and_history(tmp_path: Path) -> None:
    ctx = WorkspaceContext.from_root(tmp_path)
    _seed_db(ctx, BinaryName.ATTILA_LINUX_64)
    presets_by_name = {p.name: p for p in load_sql_presets()}

    sql_res = dispatch_tool_call(
        ctx,
        "sql",
        {
            "query": "SELECT va(address) AS va, name FROM functions",
            "binaries": ["attila_linux_64"],
        },
        presets_by_name=presets_by_name,
    )
    assert sql_res.is_error is False
    sql_text = _text_of(sql_res)
    assert "0x10001000\tEMPIREBATTLE::tick_model" in sql_text

    sym_res = dispatch_tool_call(
        ctx,
        "sym",
        {"needle": "tick_model", "binaries": ["attila_linux_64"]},
        presets_by_name=presets_by_name,
    )
    assert sym_res.is_error is False
    assert "EMPIREBATTLE::tick_model" in _text_of(sym_res)

    code_res = dispatch_tool_call(
        ctx,
        "code",
        {"va": "0x10001000", "start": 1, "end": 10, "binaries": ["attila_linux_64"]},
        presets_by_name=presets_by_name,
    )
    assert code_res.is_error is False
    code_text = _text_of(code_res)
    assert "update_entities();" in code_text
    assert "\n" in code_text

    history_path = ctx.paths.data_dir / SQL_HISTORY_FILENAME
    entries = [json.loads(line) for line in history_path.read_text(encoding="utf-8").splitlines()]
    assert [e["kind"] for e in entries] == ["raw", "preset", "preset"]
    assert entries[2]["preset"] == "code"


def test_mcp_dispatch_blocks_mutations_and_handles_errors(tmp_path: Path) -> None:
    ctx = WorkspaceContext.from_root(tmp_path)
    _seed_db(ctx, BinaryName.ATTILA_LINUX_64)
    presets_by_name = {p.name: p for p in load_sql_presets()}

    write_res = dispatch_tool_call(
        ctx,
        "sql",
        {"query": "DROP TABLE functions", "binaries": ["attila_linux_64"]},
        presets_by_name=presets_by_name,
    )
    assert write_res.is_error is True
    assert "Error:" in _text_of(write_res)

    unknown_res = dispatch_tool_call(
        ctx,
        "nonexistent_tool",
        {},
        presets_by_name=presets_by_name,
    )
    assert unknown_res.is_error is True
    assert "Unknown tool" in _text_of(unknown_res)
