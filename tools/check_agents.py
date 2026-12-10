"""Agent customization verifier and mirror sync (source: .agents/ -> Claude mirrors).

Source-of-truth contract:
  - .agents/skills/                       -> .claude/skills/   (byte-for-byte mirror)
  - .agents/plugins/*/mcp_config.json     -> .mcp.json         (merged mcpServers, repo-root cwd)
"""

from __future__ import annotations

import json
import re
import sqlite3
import sys
from collections.abc import Callable, Sequence
from contextlib import closing
from pathlib import Path

from twdll.database import (
    CORE_EXTRACT_DDL,
    CORE_EXTRACT_INDEXES_DDL,
    DWARF_EXTRACT_DDL,
    PE_EXTRACT_DDL,
    grep_lines,
    pe_ret_kind,
    slice_lines,
    va,
)
from twdll.sql import extract_sql_named_params, parse_sql_preset_file

_FRONTMATTER_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")
_QUERIES_REL = Path("cli") / "src" / "twdll" / "queries"

_SKILLS_MIRROR_LABEL = ".agents/skills/ -> .claude/skills/"
_MCP_MIRROR_LABEL = ".agents/plugins/*/mcp_config.json -> .mcp.json"


def _introspect_ddl(
    ddl_scripts: Sequence[str],
) -> set[str]:
    """Execute DDL scripts in-memory and return the set of non-internal table names."""
    with closing(sqlite3.connect(":memory:")) as conn:
        for script in ddl_scripts:
            conn.executescript(script)

        table_rows = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name"
        ).fetchall()
        return {str(row[0]) for row in table_rows}


def _parse_frontmatter(text: str) -> dict[str, str] | None:
    """Parse minimal YAML frontmatter from a SKILL.md document."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None

    fields: dict[str, str] = {}
    current_key: str | None = None
    block_lines: list[str] = []

    def _flush() -> None:
        if current_key is not None and block_lines:
            fields[current_key] = " ".join(
                part.strip() for part in block_lines if part.strip()
            )

    for line in lines[1:end_idx]:
        if current_key is not None and (
            line.startswith((" ", "\t")) or not line.strip()
        ):
            block_lines.append(line)
            continue
        _flush()
        current_key = None
        block_lines = []
        match = _FRONTMATTER_KEY_RE.match(line)
        if not match:
            continue
        key, raw_val = match.group(1), match.group(2).strip()
        if raw_val in (">", ">-", "|", "|-", ""):
            current_key = key
            fields[key] = ""
        else:
            fields[key] = raw_val.strip("\"'")
    _flush()
    return fields


def _check_skill_frontmatter(repo_root: Path) -> list[str]:
    """Verify every .agents/skills/*/SKILL.md has valid frontmatter with name and description."""
    skills_dir = repo_root / ".agents" / "skills"
    if not skills_dir.is_dir():
        return []

    violations: list[str] = []
    for skill_path in sorted(skills_dir.rglob("SKILL.md")):
        rel = skill_path.relative_to(repo_root).as_posix()
        fields = _parse_frontmatter(skill_path.read_text(encoding="utf-8"))
        if fields is None:
            violations.append(f"{rel}: missing or unterminated YAML frontmatter")
            continue
        name = fields.get("name", "").strip()
        description = fields.get("description", "").strip()
        if not name:
            violations.append(f"{rel}: frontmatter missing non-empty 'name'")
        elif name != skill_path.parent.name:
            violations.append(
                f"{rel}: frontmatter name '{name}' does not match directory "
                f"'{skill_path.parent.name}'"
            )
        if not description:
            violations.append(f"{rel}: frontmatter missing non-empty 'description'")
    return violations


def _check_sql_presets_valid(repo_root: Path) -> list[str]:
    """Parse and compile every `cli/src/twdll/queries/*.sql` preset against in-memory DDL + UDFs."""
    queries_dir = repo_root / _QUERIES_REL
    if not queries_dir.is_dir():
        return []

    all_known_tables = (
        _introspect_ddl((CORE_EXTRACT_DDL, CORE_EXTRACT_INDEXES_DDL))
        | _introspect_ddl(
            (CORE_EXTRACT_DDL, CORE_EXTRACT_INDEXES_DDL, DWARF_EXTRACT_DDL)
        )
        | _introspect_ddl((CORE_EXTRACT_DDL, CORE_EXTRACT_INDEXES_DDL, PE_EXTRACT_DDL))
    )

    violations: list[str] = []
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.executescript(CORE_EXTRACT_DDL)
        conn.executescript(CORE_EXTRACT_INDEXES_DDL)
        conn.executescript(DWARF_EXTRACT_DDL)
        conn.executescript(PE_EXTRACT_DDL)
        conn.create_function("va", 1, va, deterministic=True)
        conn.create_function("pe_ret_kind", 3, pe_ret_kind, deterministic=True)
        conn.create_function("slice_lines", 3, slice_lines, deterministic=True)
        conn.create_function("grep_lines", 2, grep_lines, deterministic=True)
        conn.create_function("grep_lines", 3, grep_lines, deterministic=True)

        for sql_path in sorted(queries_dir.glob("*.sql")):
            rel = sql_path.relative_to(repo_root).as_posix()
            try:
                preset = parse_sql_preset_file(sql_path)
            except ValueError as exc:
                violations.append(f"{rel}: {exc}")
                continue

            unknown_req = sorted(set(preset.required_tables) - all_known_tables)
            if unknown_req:
                violations.append(
                    f"{rel}: unknown table(s) in '-- requires': {', '.join(unknown_req)}"
                )

            declared_params = [p.name for p in preset.params]
            used_params = list(extract_sql_named_params(preset.sql))
            missing_decls = sorted(set(used_params) - set(declared_params))
            unused_decls = sorted(set(declared_params) - set(used_params))
            if missing_decls:
                violations.append(
                    f"{rel}: SQL uses undeclared parameter(s): {', '.join(missing_decls)}"
                )
            if unused_decls:
                violations.append(
                    f"{rel}: declared parameter(s) unused in SQL: {', '.join(unused_decls)}"
                )
            if missing_decls:
                continue

            dummy_params: dict[str, str | int] = {
                p.name: (
                    p.default
                    if p.default is not None
                    else (0 if p.kind == "int" else "x")
                )
                for p in preset.params
            }
            try:
                cursor = conn.execute(preset.sql, dummy_params)
                if cursor.description is None:
                    violations.append(f"{rel}: SQL produced no result columns")
                cursor.fetchall()
            except sqlite3.Error as exc:
                violations.append(f"{rel}: SQL failed against live DDL: {exc}")

    return violations


def _check_skills_mirror_sync(repo_root: Path) -> list[str]:
    """Verify .claude/skills/ is an exact byte-for-byte mirror of .agents/skills/."""
    src_dir = repo_root / ".agents" / "skills"
    dst_dir = repo_root / ".claude" / "skills"
    if not src_dir.is_dir() and not dst_dir.is_dir():
        return []

    src_files = (
        {
            p.relative_to(src_dir).as_posix(): p
            for p in sorted(src_dir.rglob("*"))
            if p.is_file()
        }
        if src_dir.is_dir()
        else {}
    )
    dst_files = (
        {
            p.relative_to(dst_dir).as_posix(): p
            for p in sorted(dst_dir.rglob("*"))
            if p.is_file()
        }
        if dst_dir.is_dir()
        else {}
    )

    violations: list[str] = []
    for rel, src_path in src_files.items():
        dst_path = dst_files.get(rel)
        if dst_path is None:
            violations.append(
                f".claude/skills/{rel}: missing mirror of .agents/skills/{rel} "
                "(source is .agents/; run './tools/check agents --sync')"
            )
        elif src_path.read_bytes() != dst_path.read_bytes():
            violations.append(
                f".claude/skills/{rel}: differs from .agents/skills/{rel} "
                "(edit .agents/skills/ and run './tools/check agents --sync')"
            )
    for rel in dst_files:
        if rel not in src_files:
            violations.append(
                f".claude/skills/{rel}: extra file not present in .agents/skills/ "
                "(source is .agents/; run './tools/check agents --sync')"
            )
    return violations


def _build_claude_mcp_mirror(
    repo_root: Path,
) -> tuple[str | None, list[str]]:
    """Render Claude's `.mcp.json` from `.agents/plugins/*/mcp_config.json`.

    Returns ``(expected_json_text_or_none, errors)``.
    """
    plugins_dir = repo_root / ".agents" / "plugins"
    config_paths = (
        sorted(plugins_dir.glob("*/mcp_config.json")) if plugins_dir.is_dir() else []
    )
    if not config_paths:
        return None, []

    root_resolved = repo_root.resolve()
    merged: dict[str, dict[str, object]] = {}
    sources: dict[str, str] = {}
    errors: list[str] = []

    for config_path in config_paths:
        rel = config_path.relative_to(repo_root).as_posix()
        try:
            raw: object = json.loads(config_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON: {exc}")
            continue
        if not isinstance(raw, dict):
            errors.append(f"{rel}: expected JSON object at top level")
            continue
        servers_obj: object = raw.get("mcpServers")
        if not isinstance(servers_obj, dict):
            errors.append(f"{rel}: missing or invalid 'mcpServers' object")
            continue

        for raw_name, raw_cfg in servers_obj.items():
            if not isinstance(raw_name, str) or not isinstance(raw_cfg, dict):
                errors.append(f"{rel}: invalid server entry {raw_name!r}")
                continue
            if raw_name in merged:
                errors.append(
                    f"{rel}: duplicate MCP server '{raw_name}' "
                    f"(already defined in {sources[raw_name]})"
                )
                continue

            entry: dict[str, object] = {
                str(k): v for k, v in raw_cfg.items() if isinstance(k, str)
            }
            raw_cwd = entry.get("cwd")
            if isinstance(raw_cwd, str) and not Path(raw_cwd).is_absolute():
                resolved_cwd = (config_path.parent / raw_cwd).resolve()
                if resolved_cwd == root_resolved:
                    entry.pop("cwd", None)
                else:
                    try:
                        entry["cwd"] = resolved_cwd.relative_to(
                            root_resolved
                        ).as_posix()
                    except ValueError:
                        entry["cwd"] = resolved_cwd.as_posix()

            merged[raw_name] = entry
            sources[raw_name] = rel

    if errors:
        return None, errors
    rendered = json.dumps({"mcpServers": merged}, indent=2) + "\n"
    return rendered, []


def _check_mcp_mirror_sync(repo_root: Path) -> list[str]:
    """Verify `.mcp.json` matches `.agents/plugins/*/mcp_config.json`."""
    expected, errors = _build_claude_mcp_mirror(repo_root)
    if errors:
        return errors

    mcp_path = repo_root / ".mcp.json"
    if expected is None:
        if mcp_path.is_file():
            msg = (
                ".mcp.json: exists without any .agents/plugins/*/mcp_config.json source "
                "(source is .agents/; run './tools/check agents --sync')"
            )
            return [msg]
        return []

    if not mcp_path.is_file():
        msg = (
            ".mcp.json: missing Claude mirror of .agents/plugins/*/mcp_config.json "
            "(run './tools/check agents --sync')"
        )
        return [msg]

    actual = mcp_path.read_text(encoding="utf-8")
    if actual != expected:
        msg = (
            ".mcp.json: out of sync with .agents/plugins/*/mcp_config.json "
            "(edit .agents/plugins/<name>/mcp_config.json and run './tools/check agents --sync')"
        )
        return [msg]
    return []


def sync_agent_files(repo_root: Path) -> list[str]:
    """Mirror `.agents/` sources into Claude targets (`.claude/skills/`, `.mcp.json`)."""
    changes: list[str] = []

    # 1. Skills mirror: .agents/skills/ -> .claude/skills/
    src_dir = repo_root / ".agents" / "skills"
    dst_dir = repo_root / ".claude" / "skills"
    if src_dir.is_dir() or dst_dir.is_dir():
        src_files = (
            {
                p.relative_to(src_dir).as_posix(): p
                for p in sorted(src_dir.rglob("*"))
                if p.is_file()
            }
            if src_dir.is_dir()
            else {}
        )
        dst_files = (
            {
                p.relative_to(dst_dir).as_posix(): p
                for p in sorted(dst_dir.rglob("*"))
                if p.is_file()
            }
            if dst_dir.is_dir()
            else {}
        )

        for rel, src_path in src_files.items():
            dst_path = dst_dir / rel
            src_bytes = src_path.read_bytes()
            if not dst_path.is_file() or dst_path.read_bytes() != src_bytes:
                dst_path.parent.mkdir(parents=True, exist_ok=True)
                dst_path.write_bytes(src_bytes)
                changes.append(f".agents/skills/{rel} -> .claude/skills/{rel}")

        for rel, dst_path in dst_files.items():
            if rel not in src_files:
                dst_path.unlink()
                changes.append(f"removed orphan .claude/skills/{rel}")

        if dst_dir.is_dir():
            for directory in sorted(dst_dir.rglob("*"), reverse=True):
                if directory.is_dir() and not any(directory.iterdir()):
                    directory.rmdir()

    # 2. MCP mirror: .agents/plugins/*/mcp_config.json -> .mcp.json
    expected_mcp, mcp_errors = _build_claude_mcp_mirror(repo_root)
    if not mcp_errors:
        mcp_path = repo_root / ".mcp.json"
        if expected_mcp is None:
            if mcp_path.is_file():
                mcp_path.unlink()
                changes.append(
                    "removed orphan .mcp.json (no .agents/plugins/ MCP source)"
                )
        elif (
            not mcp_path.is_file()
            or mcp_path.read_text(encoding="utf-8") != expected_mcp
        ):
            mcp_path.write_text(expected_mcp, encoding="utf-8")
            changes.append(_MCP_MIRROR_LABEL)

    return changes


_RULES: tuple[tuple[str, str, Callable[[Path], list[str]]], ...] = (
    ("skill_frontmatter", "", _check_skill_frontmatter),
    ("sql_presets_valid", "", _check_sql_presets_valid),
    ("skills_mirror_sync", _SKILLS_MIRROR_LABEL, _check_skills_mirror_sync),
    ("mcp_mirror_sync", _MCP_MIRROR_LABEL, _check_mcp_mirror_sync),
)


def run_check_agents(repo_root: Path, args: Sequence[str] = ()) -> int:
    """Optionally sync mirrors from `.agents/`, then verify all agent customization invariants."""
    sync_mode = False
    unknown: list[str] = []
    for arg in args:
        if arg == "--sync":
            sync_mode = True
        else:
            unknown.append(arg)
    if unknown:
        print(
            f"Usage: check agents [--sync]\nError: Unknown argument(s): {' '.join(unknown)}",
            file=sys.stderr,
        )
        return 2

    if sync_mode:
        print(
            f"==> Syncing agent mirrors in {repo_root} "
            "(source: .agents/ -> Claude mirrors)"
        )
        changes = sync_agent_files(repo_root)
        if changes:
            for item in changes:
                print(f"  [SYNC] {item}")
        else:
            print("  [SYNC] already up to date")

    print(f"==> Checking agent customizations in {repo_root}")
    all_passed = True
    for rule_name, rule_desc, rule_fn in _RULES:
        label = f"{rule_name} ({rule_desc})" if rule_desc else rule_name
        violations = rule_fn(repo_root)
        if violations:
            all_passed = False
            print(f"  [FAIL] {label}")
            for violation in violations:
                print(f"         - {violation}")
        else:
            print(f"  [PASS] {label}")

    state = "PASS" if all_passed else "FAIL"
    print(f"Result [{state}]: {len(_RULES)} rules checked")
    return 0 if all_passed else 1
