"""Read-only SQLite query engine and schema inspection for `.twdll/extract/*.sqlite`.

By architectural contract (enforced via import-linter), `twdll.database` is the
ONLY package in `twdll` allowed to import `sqlite3`.
"""

from __future__ import annotations

import re
import sqlite3
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from twdll.domain import (
    BinaryArch,
    BinaryName,
    QueryPermissionError,
    QueryTimeoutError,
    SqlAttachedDb,
    SqlDatabaseSchema,
    SqlExecutionError,
    SqlQueryResult,
    SqlRow,
    SqlScalar,
    SqlSchemaObject,
    SqlSchemaResult,
    SqlSkippedDb,
)

_PROGRESS_HANDLER_STEPS: Final[int] = 10_000
_BLOB_PREVIEW_BYTES: Final[int] = 64
_GREP_MAX_CONTEXT: Final[int] = 20
_GREP_MAX_LINES: Final[int] = 80
_MAX_COLUMN_HINT_TABLES: Final[int] = 4
_SAFE_ALIAS_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SQL_IDENT_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

_ALLOWED_ACTIONS: Final[frozenset[int]] = frozenset(
    {
        sqlite3.SQLITE_SELECT,
        sqlite3.SQLITE_READ,
        sqlite3.SQLITE_RECURSIVE,
    }
)
_UNQUALIFIED_GUARD_FN: Final[str] = "_twdll_require_qualified"
_BLOCKED_FUNCTIONS: Final[frozenset[str]] = frozenset(
    {
        "zeroblob",
        "randomblob",
        "load_extension",
        "fts3_tokenizer",
    }
)
_ALLOWED_PRAGMAS: Final[frozenset[str]] = frozenset(
    {
        "database_list",
        "table_list",
        "table_info",
        "table_xinfo",
        "index_list",
        "index_info",
        "index_xinfo",
        "foreign_key_list",
    }
)

_ACTION_NAMES: Final[dict[int, str]] = {
    getattr(sqlite3, name): name
    for name in dir(sqlite3)
    if name.startswith("SQLITE_") and isinstance(getattr(sqlite3, name), int)
}


@dataclass
class _SessionState:
    denied: tuple[int, str | None, str | None, str | None] | None = None
    unqualified_table: str | None = None
    timed_out: bool = False
    guarded_table_owners: dict[str, tuple[str, ...]] | None = None


def readonly_uri(db_path: Path) -> str:
    """Build a SQLite read-only file URI safe for spaces and `#` characters."""
    return f"{db_path.resolve().as_uri()}?mode=ro"


def _is_readonly_wal_error(exc: sqlite3.Error) -> bool:
    return "readonly database" in str(exc).lower()


def _coerce_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, (float, str)):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def pe_ret_kind(
    callee_pop_bytes: object,
    has_ret_zero: object,
    has_ret_imm16: object,
) -> str:
    """Classify PE32 machine return stack-cleanup mechanics from `pe_function_exits`."""
    pop = _coerce_int(callee_pop_bytes)
    ret_zero = _coerce_int(has_ret_zero)
    ret_imm16 = _coerce_int(has_ret_imm16)
    if ret_zero not in (0, 1) or ret_imm16 not in (0, 1):
        return "unknown"
    if ret_zero == 1 and ret_imm16 == 1:
        return "ambiguous"
    if ret_imm16 == 1:
        if pop is not None and pop > 0:
            return f"callee_pop:{pop}"
        return "ambiguous"
    if ret_zero == 1:
        if pop == 0:
            return "ret_zero"
        return "ambiguous"
    if pop is not None:
        return "ambiguous"
    return "no_ret"


def va(value: object) -> str | None:
    """Format an integer virtual address or offset as lowercase hex (`0x...`)."""
    parsed = _coerce_int(value)
    if parsed is None:
        return None
    return f"-0x{-parsed:x}" if parsed < 0 else f"0x{parsed:x}"


def slice_lines(text: str | None, start_line: object, end_line: object) -> str | None:
    """Return 1-based inclusive numbered lines `[start_line..end_line]` from `text`."""
    if text is None:
        return None
    start = _coerce_int(start_line)
    end = _coerce_int(end_line)
    if start is None or end is None:
        return None
    lines = text.splitlines()
    total = len(lines)
    if total == 0 or start > end or end < 1 or start > total:
        return ""
    lo = max(1, start)
    hi = min(total, end)
    body = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(lo, hi + 1))
    if lo > 1 or hi < total:
        return f"{body}\n[lines {lo}..{hi} of {total}]"
    return body


def grep_lines(text: str | None, needle: object, context: object = 2) -> str | None:
    """Return 1-based numbered matching lines (case-insensitive) with surrounding context."""
    if text is None or needle is None:
        return None
    ctx = _coerce_int(context)
    if ctx is None:
        return None
    needle_str = str(needle)
    if not needle_str:
        return ""
    lines = text.splitlines()
    total = len(lines)
    if total == 0:
        return ""

    ctx = max(0, min(ctx, _GREP_MAX_CONTEXT))
    needle_lower = needle_str.lower()
    matches = [idx for idx, line in enumerate(lines, start=1) if needle_lower in line.lower()]
    if not matches:
        return ""

    hunks: list[tuple[int, int]] = []
    for line_no in matches:
        lo = max(1, line_no - ctx)
        hi = min(total, line_no + ctx)
        if hunks and lo <= hunks[-1][1] + 1:
            hunks[-1] = (hunks[-1][0], max(hunks[-1][1], hi))
        else:
            hunks.append((lo, hi))

    out: list[str] = []
    emitted = 0
    truncated = False
    for hunk_idx, (lo, hi) in enumerate(hunks):
        if hunk_idx > 0:
            out.append("--")
        for line_no in range(lo, hi + 1):
            if emitted >= _GREP_MAX_LINES:
                truncated = True
                break
            out.append(f"{line_no}: {lines[line_no - 1]}")
            emitted += 1
        if truncated:
            break

    if truncated:
        out.append(
            f"[truncated at {_GREP_MAX_LINES} lines; {len(matches)} matches in {total} lines]"
        )
    return "\n".join(out)


def read_extract_db_summary(
    db_path: Path,
    expected_binary: BinaryName,
    *,
    alias: str | None = None,
) -> SqlAttachedDb | None:
    """Read `meta` from an extracted SQLite DB without hashing binaries on disk.

    Returns `None` if the file is missing, unreadable, or not marked completed.
    Raises `SqlExecutionError` if an existing DB fails to open due to an
    uncheckpointed WAL file in read-only mode.
    """
    if not db_path.is_file():
        return None
    try:
        with closing(sqlite3.connect(readonly_uri(db_path), uri=True)) as conn:
            rows = conn.execute("SELECT key, value FROM meta").fetchall()
    except sqlite3.OperationalError as exc:
        if _is_readonly_wal_error(exc):
            raise SqlExecutionError(
                f"Cannot open {db_path} read-only ({exc}). "
                "Close any active writer and checkpoint the WAL or re-run 'twdll extract'."
            ) from exc
        return None
    except sqlite3.Error:
        return None

    meta = {str(key): str(val) for key, val in rows}
    if meta.get("completed") != "true" or meta.get("binary") != expected_binary.value:
        return None
    binary_sha256 = meta.get("binary_sha256", "").strip()
    if not binary_sha256:
        return None
    try:
        arch = BinaryArch(meta.get("arch", ""))
    except ValueError:
        return None
    extracted_at = meta.get("extracted_at", "").strip() or None
    return SqlAttachedDb(
        alias=alias or expected_binary.value,
        binary=expected_binary,
        path=db_path,
        arch=arch,
        binary_sha256=binary_sha256,
        extracted_at=extracted_at,
    )


def _validate_attachments(
    attachments: Sequence[SqlAttachedDb],
    *,
    single_as_main: bool,
) -> None:
    if not attachments:
        raise ValueError("At least one attached extract database is required.")
    if single_as_main and len(attachments) != 1:
        raise ValueError("single_as_main=True requires exactly one attached database.")
    for item in attachments:
        if not _SAFE_ALIAS_RE.match(item.alias):
            raise ValueError(f"Unsafe SQLite schema alias: {item.alias!r}")


def _format_denied_action(denied: tuple[int, str | None, str | None, str | None]) -> str:
    action, arg1, arg2, _db_name = denied
    action_name = _ACTION_NAMES.get(action, f"action={action}")
    if action == sqlite3.SQLITE_PRAGMA and arg1:
        return f"Read-only sandbox blocked PRAGMA '{arg1}'."
    if action == sqlite3.SQLITE_FUNCTION and arg2:
        return f"Read-only sandbox blocked SQL function '{arg2}'."
    detail = arg1 or arg2
    if detail:
        return f"Read-only sandbox blocked {action_name} ({detail})."
    return f"Read-only sandbox blocked {action_name}."


def _normalize_cell(value: object) -> SqlScalar:
    if value is None or isinstance(value, (int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if not raw:
            return "0x"
        if len(raw) <= _BLOB_PREVIEW_BYTES:
            return f"0x{raw.hex()}"
        return f"0x{raw[:_BLOB_PREVIEW_BYTES].hex()}... ({len(raw)} bytes)"
    return str(value)


def _install_multi_db_table_guards(
    conn: sqlite3.Connection,
    attachments: Sequence[SqlAttachedDb],
) -> dict[str, tuple[str, ...]]:
    """Create `TEMP VIEW` guards shadowing attached tables so unqualified reads fail at prepare."""
    owners_by_table: dict[str, list[str]] = {}
    for schema_name, table_name in _list_schema_tables(conn, attachments, single_as_main=False):
        owners_by_table.setdefault(table_name, []).append(schema_name)
    if not owners_by_table:
        return {}

    conn.create_function(_UNQUALIFIED_GUARD_FN, 1, lambda _name: 0, deterministic=True)
    for table_name in owners_by_table:
        quoted = table_name.replace('"', '""')
        escaped = table_name.replace("'", "''")
        conn.execute(
            f"CREATE TEMP VIEW \"{quoted}\" AS SELECT 1 WHERE {_UNQUALIFIED_GUARD_FN}('{escaped}')"
        )
    return {tbl.lower(): tuple(schemas) for tbl, schemas in owners_by_table.items()}


@contextmanager
def _open_readonly_session(
    attachments: Sequence[SqlAttachedDb],
    *,
    single_as_main: bool,
    timeout_seconds: float,
    guard_unqualified: bool = False,
) -> Iterator[tuple[sqlite3.Connection, _SessionState]]:
    _validate_attachments(attachments, single_as_main=single_as_main)
    if timeout_seconds < 0.1:
        raise ValueError("timeout_seconds must be at least 0.1.")

    if single_as_main:
        conn = sqlite3.connect(readonly_uri(attachments[0].path), uri=True)
    else:
        conn = sqlite3.connect("file::memory:?mode=memory", uri=True)

    state = _SessionState()
    try:
        # Phase 1: lock temp_store first (changing temp_store resets the `temp` schema),
        # attach target databases, install multi-DB guards, register UDFs, then lock query_only.
        conn.execute("PRAGMA temp_store = MEMORY")
        if not single_as_main:
            for item in attachments:
                conn.execute(
                    f'ATTACH DATABASE ? AS "{item.alias}"',
                    (readonly_uri(item.path),),
                )
            if guard_unqualified and len(attachments) > 1:
                state.guarded_table_owners = _install_multi_db_table_guards(conn, attachments)
        conn.create_function("va", 1, va, deterministic=True)
        conn.create_function("pe_ret_kind", 3, pe_ret_kind, deterministic=True)
        conn.create_function("slice_lines", 3, slice_lines, deterministic=True)
        conn.create_function("grep_lines", 2, grep_lines, deterministic=True)
        conn.create_function("grep_lines", 3, grep_lines, deterministic=True)
        conn.execute("PRAGMA query_only = ON")

        # Phase 2: install closed read-only authorizer and monotonic timeout handler.
        def _authorizer(
            action: int,
            arg1: str | None,
            arg2: str | None,
            db_name: str | None,
            trigger_name: str | None,
        ) -> int:
            if action in _ALLOWED_ACTIONS:
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_FUNCTION:
                fn_name = (arg2 or "").lower()
                if fn_name == _UNQUALIFIED_GUARD_FN:
                    if trigger_name is not None and state.unqualified_table is None:
                        state.unqualified_table = trigger_name
                    elif state.denied is None:
                        state.denied = (action, arg1, arg2, db_name)
                    return sqlite3.SQLITE_DENY
                if fn_name not in _BLOCKED_FUNCTIONS:
                    return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_PRAGMA:
                pragma_name = (arg1 or "").lower()
                if pragma_name in _ALLOWED_PRAGMAS:
                    return sqlite3.SQLITE_OK
            if state.denied is None:
                state.denied = (action, arg1, arg2, db_name)
            return sqlite3.SQLITE_DENY

        deadline = time.monotonic() + timeout_seconds

        def _on_progress() -> int:
            if time.monotonic() >= deadline:
                state.timed_out = True
                return 1
            return 0

        conn.set_authorizer(_authorizer)
        conn.set_progress_handler(_on_progress, _PROGRESS_HANDLER_STEPS)
        yield conn, state
    finally:
        conn.set_progress_handler(None, 0)
        conn.set_authorizer(None)
        conn.close()


def _list_schema_tables(
    conn: sqlite3.Connection,
    attachments: Sequence[SqlAttachedDb],
    *,
    single_as_main: bool,
) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for item in attachments:
        schema_name = "main" if single_as_main else item.alias
        rows = conn.execute(
            f'SELECT name FROM "{schema_name}".sqlite_master '
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name"
        ).fetchall()
        for (raw_name,) in rows:
            found.append((schema_name, str(raw_name)))
    return found


def _build_schema_error_hint(
    conn: sqlite3.Connection,
    attachments: Sequence[SqlAttachedDb],
    *,
    single_as_main: bool,
    query: str,
    exc: sqlite3.Error,
) -> str | None:
    msg_lower = str(exc).lower()
    if "no such table" not in msg_lower and "no such column" not in msg_lower:
        return None
    try:
        schema_tables = _list_schema_tables(conn, attachments, single_as_main=single_as_main)
        if not schema_tables:
            return None

        if "no such table" in msg_lower:
            unique_tables = sorted({tbl for _, tbl in schema_tables})
            if single_as_main:
                return f"Available tables: {', '.join(unique_tables)}"
            aliases = ", ".join(item.alias for item in attachments)
            return (
                f"Attached schemas: {aliases} (qualify tables as <binary>.<table> or pass "
                f"-b <binary> / --each). Available tables: {', '.join(unique_tables)}"
            )

        query_idents = {tok.lower() for tok in _SQL_IDENT_RE.findall(query)}
        seen_signatures: set[tuple[str, tuple[str, ...]]] = set()
        hints: list[str] = []
        for schema_name, table_name in schema_tables:
            if table_name.lower() not in query_idents:
                continue
            quoted_name = table_name.replace('"', '""')
            col_rows = conn.execute(
                f'PRAGMA "{schema_name}".table_info("{quoted_name}")'
            ).fetchall()
            cols = tuple(str(row[1]) for row in col_rows)
            sig = (table_name, cols)
            if sig in seen_signatures:
                continue
            seen_signatures.add(sig)
            hints.append(f"{table_name}({', '.join(cols)})")
            if len(hints) >= _MAX_COLUMN_HINT_TABLES:
                break
        if hints:
            return f"Hint: {'; '.join(hints)}"
    except sqlite3.Error:
        return None
    return None


def _format_unqualified_table_error(
    table_name: str,
    owners_by_table: dict[str, tuple[str, ...]] | None,
) -> str:
    owners = (owners_by_table or {}).get(table_name.lower(), ())
    if len(owners) == 1:
        owner = owners[0]
        return (
            f"Unqualified table '{table_name}' is not allowed in multi-database mode "
            f"(exists in: {owner}); qualify as {owner}.{table_name} or pass -b {owner}."
        )
    if owners:
        joined = ", ".join(owners)
        return (
            f"Unqualified table '{table_name}' is ambiguous across attached databases "
            f"({joined}); qualify as <binary>.{table_name}, or pass -b <binary> / --each."
        )
    return (
        f"Unqualified table '{table_name}' is not allowed in multi-database mode; "
        f"qualify as <binary>.{table_name}, or pass -b <binary> / --each."
    )


def _translate_sqlite_error(
    exc: sqlite3.Error,
    *,
    state: _SessionState,
    timeout_seconds: float,
    hint: str | None = None,
) -> QueryPermissionError | QueryTimeoutError | SqlExecutionError:
    if state.timed_out:
        return QueryTimeoutError(f"Query exceeded timeout of {timeout_seconds:g}s.")
    if state.unqualified_table is not None:
        return SqlExecutionError(
            _format_unqualified_table_error(state.unqualified_table, state.guarded_table_owners)
        )
    if state.denied is not None:
        return QueryPermissionError(_format_denied_action(state.denied))
    if _is_readonly_wal_error(exc):
        return SqlExecutionError(
            f"Read-only database error ({exc}). "
            "Close any active writer and checkpoint the WAL or re-run 'twdll extract'."
        )
    if hint:
        return SqlExecutionError(f"SQL execution failed: {exc}\n{hint}")
    return SqlExecutionError(f"SQL execution failed: {exc}")


def execute_readonly_sql(
    attachments: Sequence[SqlAttachedDb],
    query: str,
    *,
    single_as_main: bool,
    params: Mapping[str, SqlScalar] | None = None,
    limit: int = 100,
    timeout_seconds: float = 10.0,
    skipped: Sequence[SqlSkippedDb] = (),
) -> SqlQueryResult:
    """Execute a single read-only SQL statement with authorizer, timeout, and row cap."""
    stripped = query.strip()
    if not stripped:
        raise ValueError("SQL query must not be empty.")
    if stripped.startswith("."):
        raise SqlExecutionError(
            "SQLite CLI dot-commands (e.g. '.schema', '.tables') are not supported; "
            "use 'twdll sql --schema [TABLE]' or '--ddl [TABLE]' instead."
        )
    if limit < 1:
        raise ValueError("limit must be at least 1.")

    started = time.monotonic()
    with _open_readonly_session(
        attachments,
        single_as_main=single_as_main,
        timeout_seconds=timeout_seconds,
        guard_unqualified=True,
    ) as (conn, state):
        try:
            cursor = conn.execute(query, params) if params is not None else conn.execute(query)
            if cursor.description is None:
                raise SqlExecutionError("Query produced no result set (empty or comment-only SQL).")
            columns = tuple(str(col[0]) for col in cursor.description)
            raw_rows = cursor.fetchmany(limit + 1)
        except sqlite3.Error as exc:
            hint: str | None = None
            if not state.timed_out and state.unqualified_table is None and state.denied is None:
                hint = _build_schema_error_hint(
                    conn,
                    attachments,
                    single_as_main=single_as_main,
                    query=query,
                    exc=exc,
                )
            raise _translate_sqlite_error(
                exc,
                state=state,
                timeout_seconds=timeout_seconds,
                hint=hint,
            ) from exc

    truncated = len(raw_rows) > limit
    rows: tuple[SqlRow, ...] = tuple(
        tuple(_normalize_cell(cell) for cell in row) for row in raw_rows[:limit]
    )
    elapsed_ms = int((time.monotonic() - started) * 1000)
    return SqlQueryResult(
        columns=columns,
        rows=rows,
        truncated=truncated,
        attached_binaries=tuple(attachments),
        skipped_binaries=tuple(skipped),
        elapsed_ms=elapsed_ms,
    )


def inspect_readonly_schema(
    attachments: Sequence[SqlAttachedDb],
    *,
    single_as_main: bool,
    table: str | None = None,
    timeout_seconds: float = 10.0,
    skipped: Sequence[SqlSkippedDb] = (),
) -> SqlSchemaResult:
    """Read table and index DDL directly from `sqlite_master` across attached databases."""
    table_filter: str | None = None
    if table is not None:
        cleaned_table = table.strip()
        if not cleaned_table or not _SAFE_ALIAS_RE.match(cleaned_table):
            raise ValueError(
                f"Invalid table name {table!r}. Pass a single table name with "
                "--schema/--ddl, not a SQL query."
            )
        table_filter = cleaned_table

    databases: list[SqlDatabaseSchema] = []
    all_table_names: set[str] = set()
    with _open_readonly_session(
        attachments,
        single_as_main=single_as_main,
        timeout_seconds=timeout_seconds,
    ) as (conn, state):
        try:
            for item in attachments:
                schema_name = "main" if single_as_main else item.alias
                rows = conn.execute(
                    f'SELECT type, name, tbl_name, sql FROM "{schema_name}".sqlite_master '
                    "WHERE type IN ('table', 'index') "
                    "AND name NOT LIKE 'sqlite_%' "
                    "AND sql IS NOT NULL "
                    "ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END, name"
                ).fetchall()
                objects: list[SqlSchemaObject] = []
                for obj_type, raw_name, raw_tbl_name, sql in rows:
                    name = str(raw_name)
                    tbl_name = str(raw_tbl_name) if raw_tbl_name is not None else None
                    kind: Literal["table", "index"] = (
                        "table" if str(obj_type) == "table" else "index"
                    )
                    if kind == "table":
                        all_table_names.add(name)
                    if table_filter is not None:
                        if kind == "table" and name != table_filter:
                            continue
                        if kind == "index" and tbl_name != table_filter:
                            continue
                    quoted_name = name.replace('"', '""')
                    if kind == "table":
                        col_rows = conn.execute(
                            f'PRAGMA "{schema_name}".table_info("{quoted_name}")'
                        ).fetchall()
                        cols = tuple(str(row[1]) for row in col_rows)
                    else:
                        idx_rows = conn.execute(
                            f'PRAGMA "{schema_name}".index_info("{quoted_name}")'
                        ).fetchall()
                        cols = tuple(str(row[2]) for row in idx_rows if row[2] is not None)
                    objects.append(
                        SqlSchemaObject(
                            kind=kind,
                            name=name,
                            sql=str(sql).strip(),
                            table_name=tbl_name,
                            columns=cols,
                        )
                    )
                if table_filter is not None and not objects:
                    continue
                databases.append(
                    SqlDatabaseSchema(
                        alias=schema_name,
                        binary=item.binary,
                        arch=item.arch,
                        objects=tuple(objects),
                    )
                )
        except sqlite3.Error as exc:
            raise _translate_sqlite_error(
                exc,
                state=state,
                timeout_seconds=timeout_seconds,
            ) from exc

    if table_filter is not None and not databases:
        available = ", ".join(sorted(all_table_names))
        raise SqlExecutionError(
            f"Table '{table_filter}' not found in attached databases. Available tables: {available}"
        )

    mode: Literal["single", "multi"] = "single" if single_as_main else "multi"
    return SqlSchemaResult(
        mode=mode,
        databases=tuple(databases),
        attached_binaries=tuple(attachments),
        skipped_binaries=tuple(skipped),
    )
