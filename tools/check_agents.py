"""Agent customization generator and verifier (skills, presets, auto-generated schema, mirrors)."""

from __future__ import annotations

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
from twdll.domain import BinaryName
from twdll.sql import (
    QUERIES_DIR,
    extract_sql_named_params,
    load_sql_presets,
    parse_sql_preset_file,
)

_SCHEMA_BEGIN = "<!-- BEGIN:twdll-sql-schema -->"
_SCHEMA_END = "<!-- END:twdll-sql-schema -->"
_SCHEMA_BLOCK_RE = re.compile(
    rf"{re.escape(_SCHEMA_BEGIN)}.*?{re.escape(_SCHEMA_END)}",
    re.DOTALL,
)

_PRESETS_BEGIN = "<!-- BEGIN:twdll-sql-presets -->"
_PRESETS_END = "<!-- END:twdll-sql-presets -->"
_PRESETS_BLOCK_RE = re.compile(
    rf"{re.escape(_PRESETS_BEGIN)}.*?{re.escape(_PRESETS_END)}",
    re.DOTALL,
)

_FRONTMATTER_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")
_TWDLL_SQL_SKILL_REL = Path(".agents") / "skills" / "twdll-sql" / "SKILL.md"
_QUERIES_REL = Path("cli") / "src" / "twdll" / "queries"

_DWARF_BINARIES: tuple[BinaryName, ...] = (BinaryName.ATTILA_LINUX_64,)
_PE_BINARIES: tuple[BinaryName, ...] = (
    BinaryName.ATTILA_WINDOWS_32,
    BinaryName.ROME2_WINDOWS_32,
    BinaryName.TOB_WINDOWS_32,
)


def _introspect_ddl(
    ddl_scripts: Sequence[str],
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, tuple[str, ...]]]]:
    """Execute DDL scripts in-memory and return sorted tables and explicit indexes."""
    with closing(sqlite3.connect(":memory:")) as conn:
        for script in ddl_scripts:
            conn.executescript(script)

        table_rows = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name"
        ).fetchall()
        tables: dict[str, tuple[str, ...]] = {}
        for (table_name,) in table_rows:
            col_rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
            tables[str(table_name)] = tuple(str(row[1]) for row in col_rows)

        index_rows = conn.execute(
            "SELECT name, tbl_name FROM sqlite_master "
            "WHERE type = 'index' AND sql IS NOT NULL "
            "ORDER BY name"
        ).fetchall()
        indexes: dict[str, tuple[str, tuple[str, ...]]] = {}
        for index_name, tbl_name in index_rows:
            idx_cols = conn.execute(f'PRAGMA index_info("{index_name}")').fetchall()
            indexes[str(index_name)] = (
                str(tbl_name),
                tuple(str(row[2]) for row in idx_cols if row[2] is not None),
            )

    return tables, indexes


def _format_schema_section(
    heading: str,
    tables: dict[str, tuple[str, ...]],
    indexes: dict[str, tuple[str, tuple[str, ...]]],
) -> list[str]:
    lines = [f"=== {heading} ==="]
    for table_name in sorted(tables):
        cols = ", ".join(tables[table_name])
        lines.append(f"  {table_name} ({cols})")
    if indexes:
        lines.append("  Indexes:")
        for index_name in sorted(indexes):
            tbl_name, cols = indexes[index_name]
            lines.append(f"    {index_name}: {tbl_name}({', '.join(cols)})")
    return lines


def render_twdll_sql_schema_block() -> str:
    """Render the auto-generated schema block directly from ``twdll.database`` DDL."""
    core_tables, core_indexes = _introspect_ddl(
        (CORE_EXTRACT_DDL, CORE_EXTRACT_INDEXES_DDL)
    )
    dwarf_all_tables, dwarf_all_indexes = _introspect_ddl(
        (CORE_EXTRACT_DDL, CORE_EXTRACT_INDEXES_DDL, DWARF_EXTRACT_DDL)
    )
    pe_all_tables, pe_all_indexes = _introspect_ddl(
        (CORE_EXTRACT_DDL, CORE_EXTRACT_INDEXES_DDL, PE_EXTRACT_DDL)
    )

    dwarf_tables = {k: v for k, v in dwarf_all_tables.items() if k not in core_tables}
    dwarf_indexes = {
        k: v for k, v in dwarf_all_indexes.items() if k not in core_indexes
    }
    pe_tables = {k: v for k, v in pe_all_tables.items() if k not in core_tables}
    pe_indexes = {k: v for k, v in pe_all_indexes.items() if k not in core_indexes}

    all_bins = ", ".join(b.value for b in BinaryName)
    dwarf_bins = ", ".join(b.value for b in _DWARF_BINARIES)
    pe_bins = ", ".join(b.value for b in _PE_BINARIES)

    body_sections = [
        "\n".join(
            _format_schema_section(
                f"Core tables ({all_bins})", core_tables, core_indexes
            )
        ),
        "\n".join(
            _format_schema_section(
                f"DWARF tables ({dwarf_bins})", dwarf_tables, dwarf_indexes
            )
        ),
        "\n".join(
            _format_schema_section(f"PE tables ({pe_bins})", pe_tables, pe_indexes)
        ),
    ]
    body = "\n\n".join(body_sections)
    return (
        f"{_SCHEMA_BEGIN}\n"
        "<!-- Auto-generated from twdll.database DDL via `./tools/check agents --sync`. "
        "Do not edit manually. -->\n"
        f"```text\n{body}\n```\n"
        f"{_SCHEMA_END}"
    )


def _resolve_queries_dir(repo_root: Path) -> Path:
    candidate = repo_root / _QUERIES_REL
    if candidate.is_dir():
        return candidate
    return QUERIES_DIR


def render_twdll_sql_presets_block(queries_dir: Path | None = None) -> str:
    """Render the auto-generated preset reference table from ``cli/src/twdll/queries/*.sql``."""
    presets = load_sql_presets(queries_dir if queries_dir is not None else QUERIES_DIR)
    rows = [
        "| Preset | Parameters | Default Target / Tables | Summary | Example |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for preset in presets:
        param_parts: list[str] = []
        for param in preset.params:
            type_suffix = f":{param.kind}" if param.kind != "str" else ""
            if param.required:
                param_parts.append(f"`<{param.name}{type_suffix}>`")
            else:
                param_parts.append(f"`[{param.name}{type_suffix}={param.default}]`")
        params_cell = " ".join(param_parts) if param_parts else "-"
        if preset.binaries:
            target_cell = ", ".join(f"`{b.value}`" for b in preset.binaries)
        elif preset.required_tables:
            target_cell = "tables: " + ", ".join(
                f"`{t}`" for t in preset.required_tables
            )
        else:
            target_cell = "any binary"
        summary_cell = preset.summary.replace("|", "\\|")
        example_cell = f"`./twdll sql {preset.example}`"
        rows.append(
            f"| `@{preset.name}` | {params_cell} | {target_cell} | {summary_cell} | {example_cell} |"
        )
    table = "\n".join(rows)
    return (
        f"{_PRESETS_BEGIN}\n"
        "<!-- Auto-generated from cli/src/twdll/queries/*.sql via `./tools/check agents --sync`. "
        "Do not edit manually. -->\n"
        f"{table}\n"
        f"{_PRESETS_END}"
    )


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

    core_tables, _ = _introspect_ddl((CORE_EXTRACT_DDL, CORE_EXTRACT_INDEXES_DDL))
    dwarf_tables, _ = _introspect_ddl(
        (CORE_EXTRACT_DDL, CORE_EXTRACT_INDEXES_DDL, DWARF_EXTRACT_DDL)
    )
    pe_tables, _ = _introspect_ddl(
        (CORE_EXTRACT_DDL, CORE_EXTRACT_INDEXES_DDL, PE_EXTRACT_DDL)
    )
    all_known_tables = set(core_tables) | set(dwarf_tables) | set(pe_tables)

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


def _check_twdll_sql_skill_presets(repo_root: Path) -> list[str]:
    """Verify the auto-generated preset block in twdll-sql SKILL.md matches queries/*.sql."""
    skill_path = repo_root / _TWDLL_SQL_SKILL_REL
    if not skill_path.is_file():
        return []

    text = skill_path.read_text(encoding="utf-8")
    match = _PRESETS_BLOCK_RE.search(text)
    if match is None:
        msg = (
            f"{_TWDLL_SQL_SKILL_REL.as_posix()}: missing "
            f"{_PRESETS_BEGIN} ... {_PRESETS_END} markers"
        )
        return [msg]

    expected = render_twdll_sql_presets_block(_resolve_queries_dir(repo_root))
    if match.group(0) != expected:
        msg = (
            f"{_TWDLL_SQL_SKILL_REL.as_posix()}: embedded SQL presets are out of sync with "
            "cli/src/twdll/queries/*.sql (run './tools/check agents --sync')"
        )
        return [msg]
    return []


def _check_twdll_sql_skill_schema(repo_root: Path) -> list[str]:
    """Verify the auto-generated schema block in twdll-sql SKILL.md matches twdll.database DDL."""
    skill_path = repo_root / _TWDLL_SQL_SKILL_REL
    if not skill_path.is_file():
        return []

    text = skill_path.read_text(encoding="utf-8")
    match = _SCHEMA_BLOCK_RE.search(text)
    if match is None:
        return [
            f"{_TWDLL_SQL_SKILL_REL.as_posix()}: missing {_SCHEMA_BEGIN} ... {_SCHEMA_END} markers"
        ]

    expected = render_twdll_sql_schema_block()
    if match.group(0) != expected:
        msg = (
            f"{_TWDLL_SQL_SKILL_REL.as_posix()}: embedded SQL schema is out of sync with "
            "twdll.database DDL (run './tools/check agents --sync')"
        )
        return [msg]
    return []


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
                "(run './tools/check agents --sync')"
            )
        elif src_path.read_bytes() != dst_path.read_bytes():
            violations.append(
                f".claude/skills/{rel}: differs from .agents/skills/{rel} "
                "(run './tools/check agents --sync')"
            )
    for rel in dst_files:
        if rel not in src_files:
            violations.append(
                f".claude/skills/{rel}: extra file not present in .agents/skills/ "
                "(run './tools/check agents --sync')"
            )
    return violations


def sync_agent_files(repo_root: Path) -> list[str]:
    """Regenerate auto-generated skill blocks and mirror .agents/skills/ -> .claude/skills/."""
    changes: list[str] = []

    skill_path = repo_root / _TWDLL_SQL_SKILL_REL
    if skill_path.is_file():
        original = skill_path.read_text(encoding="utf-8")
        updated = original
        if _PRESETS_BLOCK_RE.search(updated) is not None:
            expected_presets = render_twdll_sql_presets_block(
                _resolve_queries_dir(repo_root)
            )
            updated = _PRESETS_BLOCK_RE.sub(
                lambda _m: expected_presets, updated, count=1
            )
        if _SCHEMA_BLOCK_RE.search(updated) is not None:
            expected_schema = render_twdll_sql_schema_block()
            updated = _SCHEMA_BLOCK_RE.sub(lambda _m: expected_schema, updated, count=1)
        if updated != original:
            skill_path.write_text(updated, encoding="utf-8")
            changes.append(
                f"updated generated blocks in {_TWDLL_SQL_SKILL_REL.as_posix()}"
            )

    src_dir = repo_root / ".agents" / "skills"
    dst_dir = repo_root / ".claude" / "skills"
    if not src_dir.is_dir():
        return changes

    src_files = {
        p.relative_to(src_dir).as_posix(): p
        for p in sorted(src_dir.rglob("*"))
        if p.is_file()
    }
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
            changes.append(f"mirrored .claude/skills/{rel}")

    for rel, dst_path in dst_files.items():
        if rel not in src_files:
            dst_path.unlink()
            changes.append(f"removed orphan .claude/skills/{rel}")

    if dst_dir.is_dir():
        for directory in sorted(dst_dir.rglob("*"), reverse=True):
            if directory.is_dir() and not any(directory.iterdir()):
                directory.rmdir()

    return changes


_RULES: tuple[tuple[str, Callable[[Path], list[str]]], ...] = (
    ("skill_frontmatter", _check_skill_frontmatter),
    ("sql_presets_valid", _check_sql_presets_valid),
    ("twdll_sql_skill_presets", _check_twdll_sql_skill_presets),
    ("twdll_sql_skill_schema", _check_twdll_sql_skill_schema),
    ("skills_mirror_sync", _check_skills_mirror_sync),
)


def run_check_agents(repo_root: Path, args: Sequence[str] = ()) -> int:
    """Optionally sync, then verify all agent customization invariants against ``repo_root``."""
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
        print(f"==> Syncing agent files in {repo_root}")
        changes = sync_agent_files(repo_root)
        if changes:
            for item in changes:
                print(f"  [SYNC] {item}")
        else:
            print("  [SYNC] already up to date")

    print(f"==> Checking agent customizations in {repo_root}")
    all_passed = True
    for rule_name, rule_fn in _RULES:
        violations = rule_fn(repo_root)
        if violations:
            all_passed = False
            print(f"  [FAIL] {rule_name}")
            for violation in violations:
                print(f"         - {violation}")
        else:
            print(f"  [PASS] {rule_name}")

    state = "PASS" if all_passed else "FAIL"
    print(f"Result [{state}]: {len(_RULES)} rules checked")
    return 0 if all_passed else 1
