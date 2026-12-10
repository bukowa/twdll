"""Read-only SQL query, schema inspection, and drop-in `.sql` preset runner (`twdll sql`).

Layer-2 orchestration module: discovers completed `.twdll/extract/*.sqlite`
databases via `WorkspaceContext`, loads `.sql` presets from `twdll/queries/`,
and delegates all SQLite execution to `twdll.database`.

Design rule: never filter or group SQL queries or presets by `arch` (`elf64`/`pe32`).
Always target explicit binaries (`-b/--binary`) or actual database tables.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal

from twdll.database import (
    execute_readonly_sql,
    inspect_readonly_schema,
    list_sqlite_tables,
    read_extract_db_summary,
)
from twdll.domain import (
    BinaryName,
    QueryTimeoutError,
    SqlAttachedDb,
    SqlExecutionError,
    SqlQueryResult,
    SqlRow,
    SqlScalar,
    SqlSchemaResult,
    SqlSkippedDb,
    WorkspaceContext,
)

QUERIES_DIR: Final[Path] = Path(__file__).resolve().parent / "queries"
SQL_HISTORY_FILENAME: Final[str] = "sql_history.jsonl"

_HEADER_RE = re.compile(r"^--\s*([a-z]+)(?=\s|:)(.*)$")
_PARAM_SPEC_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)(?:\s+(str|int))?(?:\s*=\s*([^:]+?))?\s*:\s*(.+)$"
)
_PRESET_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_SQL_STRING_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")
_SQL_LINE_COMMENT_RE = re.compile(r"--[^\n]*")
_SQL_NAMED_PARAM_RE = re.compile(r"(?<!:):([A-Za-z_][A-Za-z0-9_]*)")


@dataclass(frozen=True, slots=True)
class SqlPresetParam:
    """Typed parameter declared via `-- param ...` in a `.sql` preset header."""

    name: str
    kind: Literal["str", "int"]
    default: str | int | None
    required: bool
    description: str

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "kind": self.kind,
            "required": self.required,
            "default": self.default,
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class SqlPreset:
    """Parsed drop-in SQL preset loaded from `cli/src/twdll/queries/<name>.sql`."""

    name: str
    summary: str
    binaries: tuple[BinaryName, ...]
    required_tables: tuple[str, ...]
    params: tuple[SqlPresetParam, ...]
    example: str
    sql: str
    source_path: Path

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "summary": self.summary,
            "binaries": [b.value for b in self.binaries],
            "required_tables": list(self.required_tables),
            "params": [p.to_dict() for p in self.params],
            "example": self.example,
        }


def extract_sql_named_params(sql_text: str) -> tuple[str, ...]:
    """Return unique SQLite `:name` placeholders referenced in `sql_text` (in order)."""
    no_comments = _SQL_LINE_COMMENT_RE.sub("", sql_text)
    no_strings = _SQL_STRING_LITERAL_RE.sub("''", no_comments)
    return tuple(dict.fromkeys(_SQL_NAMED_PARAM_RE.findall(no_strings)))


def _coerce_param_value(raw: str, *, name: str, kind: Literal["str", "int"]) -> str | int:
    if kind == "str":
        return raw
    try:
        return int(raw.strip(), 0)
    except ValueError as exc:
        raise ValueError(
            f"Preset parameter '{name}' expects an integer (decimal or 0x... hex), got {raw!r}."
        ) from exc


def parse_sql_preset_file(path: Path) -> SqlPreset:
    """Parse a single `.sql` preset file and validate its metadata headers."""
    name = path.stem
    if not _PRESET_NAME_RE.match(name):
        raise ValueError(
            f"Invalid preset filename '{path.name}': stem must match ^[a-z][a-z0-9_]*$."
        )

    lines = path.read_text(encoding="utf-8").splitlines()
    summary = ""
    example = ""
    binaries: list[BinaryName] = []
    required_tables: list[str] = []
    params: list[SqlPresetParam] = []
    seen_param_names: set[str] = set()

    body_start = 0
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            body_start = idx + 1
            continue
        if not stripped.startswith("--"):
            body_start = idx
            break
        match = _HEADER_RE.match(stripped)
        if match is None:
            body_start = idx
            break
        key = match.group(1)
        val = (match.group(2) or "").strip()
        if key == "summary":
            if not val.startswith(":"):
                raise ValueError(f"{path.name}:{idx + 1}: expected '-- summary: <text>'.")
            summary = val[1:].strip()
        elif key == "example":
            if not val.startswith(":"):
                raise ValueError(f"{path.name}:{idx + 1}: expected '-- example: <text>'.")
            example = val[1:].strip()
        elif key == "binary":
            if not val.startswith(":"):
                raise ValueError(f"{path.name}:{idx + 1}: expected '-- binary: <name>[, ...]'.")
            raw_bins = [tok.strip() for tok in val[1:].split(",") if tok.strip()]
            for raw_bin in raw_bins:
                try:
                    parsed_bin = BinaryName(raw_bin)
                except ValueError as exc:
                    valid = ", ".join(b.value for b in BinaryName)
                    raise ValueError(
                        f"{path.name}:{idx + 1}: unknown binary '{raw_bin}' (expected: {valid})."
                    ) from exc
                if parsed_bin not in binaries:
                    binaries.append(parsed_bin)
        elif key == "requires":
            if not val.startswith(":"):
                raise ValueError(f"{path.name}:{idx + 1}: expected '-- requires: <table>[, ...]'.")
            for tbl in (tok.strip() for tok in val[1:].split(",") if tok.strip()):
                if tbl not in required_tables:
                    required_tables.append(tbl)
        elif key == "param":
            param_match = _PARAM_SPEC_RE.match(val)
            if param_match is None:
                raise ValueError(
                    f"{path.name}:{idx + 1}: invalid '-- param' syntax {val!r}; "
                    "expected '-- param <name> [str|int] [= <default>]: <description>'."
                )
            p_name = param_match.group(1)
            raw_kind = param_match.group(2) or "str"
            kind: Literal["str", "int"] = "int" if raw_kind == "int" else "str"
            raw_default = param_match.group(3)
            p_desc = param_match.group(4).strip()
            if p_name in seen_param_names:
                raise ValueError(f"{path.name}:{idx + 1}: duplicate parameter '{p_name}'.")
            seen_param_names.add(p_name)
            if raw_default is None:
                default_val: str | int | None = None
                required = True
            else:
                default_val = _coerce_param_value(raw_default.strip(), name=p_name, kind=kind)
                required = False
            params.append(
                SqlPresetParam(
                    name=p_name,
                    kind=kind,
                    default=default_val,
                    required=required,
                    description=p_desc,
                )
            )
        elif key == "arch":
            raise ValueError(
                f"{path.name}:{idx + 1}: '-- arch' is forbidden in SQL presets; "
                "use '-- binary' or '-- requires' instead."
            )
        else:
            body_start = idx
            break
        body_start = idx + 1

    sql_body = "\n".join(lines[body_start:]).strip()
    if not summary:
        raise ValueError(f"{path.name}: missing required '-- summary:' header.")
    if not example:
        raise ValueError(f"{path.name}: missing required '-- example:' header.")
    if not sql_body:
        raise ValueError(f"{path.name}: SQL query body is empty.")

    # Enforce that required parameters precede optional parameters for clean positional CLI args.
    seen_optional = False
    for param in params:
        if param.required and seen_optional:
            raise ValueError(
                f"{path.name}: required parameter '{param.name}' cannot follow an optional one."
            )
        if not param.required:
            seen_optional = True

    return SqlPreset(
        name=name,
        summary=summary,
        binaries=tuple(binaries),
        required_tables=tuple(required_tables),
        params=tuple(params),
        example=example,
        sql=sql_body,
        source_path=path,
    )


def load_sql_presets(queries_dir: Path = QUERIES_DIR) -> tuple[SqlPreset, ...]:
    """Discover and parse all drop-in `.sql` presets in sorted order."""
    if not queries_dir.is_dir():
        return ()
    return tuple(parse_sql_preset_file(path) for path in sorted(queries_dir.glob("*.sql")))


def get_sql_preset(name: str, queries_dir: Path = QUERIES_DIR) -> SqlPreset:
    """Look up a single preset by name (with or without leading '@')."""
    cleaned = name.removeprefix("@").strip()
    presets = load_sql_presets(queries_dir)
    for preset in presets:
        if preset.name == cleaned:
            return preset
    available = ", ".join(f"@{p.name}" for p in presets) if presets else "(none)"
    raise ValueError(f"Unknown SQL preset '@{cleaned}'. Available presets: {available}")


def parse_preset_args(preset: SqlPreset, raw_args: Sequence[str]) -> dict[str, SqlScalar]:
    """Bind positional and `name=value` CLI arguments to a preset's typed SQL parameters."""
    params_by_name = {p.name: p for p in preset.params}
    bound: dict[str, SqlScalar] = {}
    positional_idx = 0
    saw_keyword = False

    for raw in raw_args:
        key_candidate, sep, val_candidate = raw.partition("=")
        if sep and key_candidate in params_by_name:
            saw_keyword = True
            if key_candidate in bound:
                raise ValueError(
                    f"Preset '@{preset.name}': duplicate value for parameter '{key_candidate}'."
                )
            spec = params_by_name[key_candidate]
            bound[key_candidate] = _coerce_param_value(
                val_candidate, name=spec.name, kind=spec.kind
            )
            continue

        if saw_keyword:
            raise ValueError(
                f"Preset '@{preset.name}': positional argument {raw!r} cannot follow name=value."
            )
        if positional_idx >= len(preset.params):
            expected = " ".join(
                f"<{p.name}>" if p.required else f"[{p.name}={p.default}]" for p in preset.params
            )
            raise ValueError(
                f"Preset '@{preset.name}': too many arguments "
                f"(expected: @{preset.name} {expected})."
            )
        spec = preset.params[positional_idx]
        positional_idx += 1
        bound[spec.name] = _coerce_param_value(raw, name=spec.name, kind=spec.kind)

    missing: list[str] = []
    for spec in preset.params:
        if spec.name in bound:
            continue
        if spec.required:
            missing.append(spec.name)
        else:
            bound[spec.name] = spec.default

    if missing:
        expected = " ".join(
            f"<{p.name}>" if p.required else f"[{p.name}={p.default}]" for p in preset.params
        )
        raise ValueError(
            f"Preset '@{preset.name}': missing required parameter(s): {', '.join(missing)}. "
            f"Usage: twdll sql @{preset.name} {expected}"
        )
    return bound


def _normalize_binaries(
    binary: BinaryName | Sequence[BinaryName] | None,
) -> tuple[BinaryName, ...]:
    if binary is None:
        return ()
    if isinstance(binary, BinaryName):
        return (binary,)
    return tuple(dict.fromkeys(binary))


def _discover_extract_dbs(
    ctx: WorkspaceContext,
    binaries: tuple[BinaryName, ...],
    *,
    alias_as_main: bool,
) -> tuple[tuple[SqlAttachedDb, ...], tuple[SqlSkippedDb, ...]]:
    if binaries:
        attached_explicit: list[SqlAttachedDb] = []
        for item in binaries:
            db_path = ctx.paths.extract_db_path(item)
            if not db_path.is_file():
                raise FileNotFoundError(
                    f"Extract database not found for {item.value}: {db_path}. "
                    f"Ask the user to run './twdll analyze {item.value}' and "
                    f"'./twdll extract {item.value}' (after './twdll init'; can take hours), "
                    f"or './tools/remote pull-db {item.value}'."
                )
            alias = "main" if alias_as_main else item.value
            summary = read_extract_db_summary(db_path, item, alias=alias)
            if summary is None:
                raise ValueError(
                    f"Extract database for {item.value} is incomplete or invalid: {db_path}. "
                    f"Re-run 'twdll extract {item.value}'."
                )
            attached_explicit.append(summary)
        return tuple(attached_explicit), ()

    attached: list[SqlAttachedDb] = []
    skipped: list[SqlSkippedDb] = []
    for item in BinaryName:
        db_path = ctx.paths.extract_db_path(item)
        if not db_path.is_file():
            skipped.append(SqlSkippedDb(binary=item, path=db_path, reason="missing"))
            continue
        alias = "main" if alias_as_main else item.value
        summary = read_extract_db_summary(db_path, item, alias=alias)
        if summary is None:
            skipped.append(SqlSkippedDb(binary=item, path=db_path, reason="incomplete"))
            continue
        attached.append(summary)

    if not attached:
        raise FileNotFoundError(
            f"No completed extract databases found in {ctx.paths.extract_dir}. "
            "Ask the user to run './twdll init', then './twdll analyze <binary>' and "
            "'./twdll extract <binary>' (can take hours), or './tools/remote pull-db <binary>'."
        )
    return tuple(attached), tuple(skipped)


def _run_sql_each(
    attached: tuple[SqlAttachedDb, ...],
    skipped: tuple[SqlSkippedDb, ...],
    query: str,
    *,
    params: Mapping[str, SqlScalar] | None = None,
    limit: int,
    timeout_seconds: float,
) -> SqlQueryResult:
    started = time.monotonic()
    deadline = started + timeout_seconds
    combined_columns: tuple[str, ...] | None = None
    combined_rows: list[SqlRow] = []
    truncated = False

    for item in attached:
        remaining_timeout = deadline - time.monotonic()
        if remaining_timeout < 0.1:
            raise QueryTimeoutError(f"Query exceeded timeout of {timeout_seconds:g}s.")
        remaining_limit = limit - len(combined_rows)
        per_db_limit = remaining_limit if remaining_limit > 0 else 1

        try:
            sub = execute_readonly_sql(
                (item,),
                query,
                single_as_main=True,
                params=params,
                limit=per_db_limit,
                timeout_seconds=remaining_timeout,
            )
        except SqlExecutionError as exc:
            raise SqlExecutionError(f"[{item.binary.value}] {exc}") from exc

        if combined_columns is None:
            combined_columns = ("binary", *sub.columns)
        elif sub.columns != combined_columns[1:]:
            raise SqlExecutionError(
                f"[{item.binary.value}] Column mismatch across --each databases; "
                "select explicit columns instead of 'SELECT *'."
            )

        if remaining_limit <= 0:
            if sub.rows:
                truncated = True
                break
            continue

        combined_rows.extend((item.binary.value, *row) for row in sub.rows)
        if sub.truncated:
            truncated = True
            break

    elapsed_ms = int((time.monotonic() - started) * 1000)
    return SqlQueryResult(
        columns=combined_columns or ("binary",),
        rows=tuple(combined_rows),
        truncated=truncated,
        attached_binaries=attached,
        skipped_binaries=skipped,
        elapsed_ms=elapsed_ms,
    )


def _record_sql_history(
    ctx: WorkspaceContext,
    result: SqlQueryResult,
    *,
    kind: Literal["raw", "preset"],
    sql: str | None = None,
    preset: str | None = None,
    each: bool = False,
) -> None:
    """Best-effort local JSONL query log for preset discovery (never fails queries)."""
    entry = {
        "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kind": kind,
        "preset": preset,
        "binaries": [db.binary.value for db in result.attached_binaries],
        "each": each,
        "rows": len(result.rows),
        "ms": result.elapsed_ms,
        "sql": sql,
    }
    try:
        history_path = ctx.paths.data_dir / SQL_HISTORY_FILENAME
        history_path.parent.mkdir(parents=True, exist_ok=True)
        with history_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def run_sql(
    ctx: WorkspaceContext,
    query: str,
    *,
    binary: BinaryName | Sequence[BinaryName] | None = None,
    each: bool = False,
    params: Mapping[str, SqlScalar] | None = None,
    limit: int = 100,
    timeout_seconds: float = 10.0,
) -> SqlQueryResult:
    """Execute a single read-only SQL query against one, selected, or all completed extract DBs."""
    if not query.strip():
        raise ValueError("SQL query must not be empty.")
    if limit < 1:
        raise ValueError("limit must be at least 1.")
    if timeout_seconds < 0.1:
        raise ValueError("timeout_seconds must be at least 0.1.")

    requested = _normalize_binaries(binary)
    single_as_main = (not each) and len(requested) == 1
    attached, skipped = _discover_extract_dbs(
        ctx,
        requested,
        alias_as_main=each or single_as_main,
    )
    if each:
        result = _run_sql_each(
            attached,
            skipped,
            query,
            params=params,
            limit=limit,
            timeout_seconds=timeout_seconds,
        )
    else:
        result = execute_readonly_sql(
            attached,
            query,
            single_as_main=single_as_main,
            params=params,
            limit=limit,
            timeout_seconds=timeout_seconds,
            skipped=skipped,
        )
    _record_sql_history(ctx, result, kind="raw", sql=query, each=each)
    return result


def run_sql_preset(
    ctx: WorkspaceContext,
    preset_name: str,
    raw_args: Sequence[str] = (),
    *,
    binary: BinaryName | Sequence[BinaryName] | None = None,
    each: bool = False,
    limit: int = 100,
    timeout_seconds: float = 10.0,
    queries_dir: Path = QUERIES_DIR,
) -> SqlQueryResult:
    """Execute a named `.sql` preset with bound parameters against matching binary DBs."""
    if limit < 1:
        raise ValueError("limit must be at least 1.")
    if timeout_seconds < 0.1:
        raise ValueError("timeout_seconds must be at least 0.1.")

    preset = get_sql_preset(preset_name, queries_dir=queries_dir)
    bound_params = parse_preset_args(preset, raw_args)

    requested = _normalize_binaries(binary)
    explicit_targets = requested if requested else preset.binaries
    attached, skipped = _discover_extract_dbs(
        ctx,
        explicit_targets,
        alias_as_main=True,
    )

    if preset.required_tables:
        req = set(preset.required_tables)
        if explicit_targets:
            for item in attached:
                available_tables = set(list_sqlite_tables(item.path))
                missing_tables = sorted(req - available_tables)
                if missing_tables:
                    raise SqlExecutionError(
                        f"Preset '@{preset.name}' requires table(s) {', '.join(missing_tables)} "
                        f"which are not present in '{item.binary.value}'."
                    )
        else:
            matching: list[SqlAttachedDb] = []
            extra_skipped = list(skipped)
            for item in attached:
                available_tables = set(list_sqlite_tables(item.path))
                if req.issubset(available_tables):
                    matching.append(item)
                else:
                    extra_skipped.append(
                        SqlSkippedDb(
                            binary=item.binary,
                            path=item.path,
                            reason="missing required tables",
                        )
                    )
            if not matching:
                raise FileNotFoundError(
                    f"No completed extract databases contain required table(s) "
                    f"for '@{preset.name}': {', '.join(sorted(req))}."
                )
            attached = tuple(matching)
            skipped = tuple(extra_skipped)

    effective_each = each or len(attached) > 1
    if effective_each:
        result = _run_sql_each(
            attached,
            skipped,
            preset.sql,
            params=bound_params,
            limit=limit,
            timeout_seconds=timeout_seconds,
        )
    else:
        result = execute_readonly_sql(
            attached,
            preset.sql,
            single_as_main=True,
            params=bound_params,
            limit=limit,
            timeout_seconds=timeout_seconds,
            skipped=skipped,
        )
    _record_sql_history(ctx, result, kind="preset", preset=preset.name, each=effective_each)
    return result


def run_schema(
    ctx: WorkspaceContext,
    *,
    binary: BinaryName | Sequence[BinaryName] | None = None,
    table: str | None = None,
    timeout_seconds: float = 10.0,
) -> SqlSchemaResult:
    """Inspect tables and indexes across one, selected, or all completed extract DBs."""
    if timeout_seconds < 0.1:
        raise ValueError("timeout_seconds must be at least 0.1.")

    requested = _normalize_binaries(binary)
    single_as_main = len(requested) == 1
    attached, skipped = _discover_extract_dbs(
        ctx,
        requested,
        alias_as_main=single_as_main,
    )
    return inspect_readonly_schema(
        attached,
        single_as_main=single_as_main,
        table=table,
        timeout_seconds=timeout_seconds,
        skipped=skipped,
    )
