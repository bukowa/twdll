"""Read-only SQL query and schema inspection step (`twdll sql`).

Layer-2 orchestration module: discovers completed `.twdll/extract/*.sqlite`
databases via `WorkspaceContext` and delegates all SQLite execution to
`twdll.database`.
"""

from __future__ import annotations

import time
from collections.abc import Sequence

from twdll.database import (
    execute_readonly_sql,
    inspect_readonly_schema,
    read_extract_db_summary,
)
from twdll.domain import (
    BINARY_SPECS,
    BinaryArch,
    BinaryName,
    QueryTimeoutError,
    SqlAttachedDb,
    SqlExecutionError,
    SqlQueryResult,
    SqlRow,
    SqlSchemaResult,
    SqlSkippedDb,
    WorkspaceContext,
)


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
    arch: BinaryArch | None = None,
    alias_as_main: bool,
) -> tuple[tuple[SqlAttachedDb, ...], tuple[SqlSkippedDb, ...]]:
    if binaries and arch is not None:
        raise ValueError("--arch cannot be combined with -b/--binary.")
    if binaries:
        attached_explicit: list[SqlAttachedDb] = []
        for item in binaries:
            db_path = ctx.paths.extract_db_path(item)
            if not db_path.is_file():
                raise FileNotFoundError(
                    f"Extract database not found for {item.value}: {db_path}. "
                    f"Run 'twdll extract {item.value}' first."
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

    candidates = (
        tuple(item for item in BinaryName if BINARY_SPECS[item].arch == arch)
        if arch is not None
        else tuple(BinaryName)
    )
    attached: list[SqlAttachedDb] = []
    skipped: list[SqlSkippedDb] = []
    for item in candidates:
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
        arch_label = f"{arch.value} " if arch is not None else ""
        raise FileNotFoundError(
            f"No completed {arch_label}extract databases found in {ctx.paths.extract_dir}. "
            "Run 'twdll status' or 'twdll extract' first."
        )
    return tuple(attached), tuple(skipped)


def _run_sql_each(
    attached: tuple[SqlAttachedDb, ...],
    skipped: tuple[SqlSkippedDb, ...],
    query: str,
    *,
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


def run_sql(
    ctx: WorkspaceContext,
    query: str,
    *,
    binary: BinaryName | Sequence[BinaryName] | None = None,
    arch: BinaryArch | None = None,
    each: bool = False,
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
        arch=arch,
        alias_as_main=each or single_as_main,
    )
    if each:
        return _run_sql_each(
            attached,
            skipped,
            query,
            limit=limit,
            timeout_seconds=timeout_seconds,
        )
    return execute_readonly_sql(
        attached,
        query,
        single_as_main=single_as_main,
        limit=limit,
        timeout_seconds=timeout_seconds,
        skipped=skipped,
    )


def run_schema(
    ctx: WorkspaceContext,
    *,
    binary: BinaryName | Sequence[BinaryName] | None = None,
    arch: BinaryArch | None = None,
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
        arch=arch,
        alias_as_main=single_as_main,
    )
    return inspect_readonly_schema(
        attached,
        single_as_main=single_as_main,
        table=table,
        timeout_seconds=timeout_seconds,
        skipped=skipped,
    )
