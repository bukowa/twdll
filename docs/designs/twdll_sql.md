# `twdll sql` — Read-Only Knowledge Base Query Engine (`[C1]`)

- **Status:** Shipped (`cli/`, `tools/remote.py`, `docs/re/querying.md`, and tests verified).
- **Scope:** Strictly read-only SQL querying and compact schema inspection over completed `.twdll/extract/<binary>.sqlite` databases.

---

## 1. Design Principle: Small Verified Core, Telemetry-Driven Polish

`[C1]` shipped a minimal locked-down SQL core first, then validated it across 15 isolated RE benchmark tasks (`research/sql_trial/SUMMARY.md`) before adding only the exact high-signal primitives proven by empirical telemetry: `va()`, `grep_lines()`, `--each` (with repeatable `-b`), compact grouped `--schema` (`--ddl` for full SQL), and no-wrap wide TTY rendering.

---

## 2. Architecture & Layer Boundaries

All module boundaries are enforced by `import-linter` in `cli/pyproject.toml`:

| Layer | Module | Responsibility |
| :--- | :--- | :--- |
| **Layer 0** | `twdll.domain` | Frozen dataclasses (`SqlAttachedDb`, `SqlSkippedDb`, `SqlSchemaObject`, `SqlDatabaseSchema`, `SqlSchemaResult`, `SqlQueryResult`) and domain exceptions (`QueryError`, `QueryPermissionError`, `QueryTimeoutError`, `SqlExecutionError`). `WorkspaceContext.paths.extract_db_path()` remains the sole path source. |
| **Layer 1** | `twdll.database` (`staging.py`, `readonly.py`, `__init__.py`) | Sole package permitted to import `sqlite3`. `staging.py` owns extract DDL/bulk-load; `readonly.py` owns `readonly_uri`, two-phase locked-down sessions, deterministic UDFs (`va`, `slice_lines`, `grep_lines`), query execution, and schema inspection. |
| **Layer 2** | `twdll.sql` | Orchestrates DB discovery across `BinaryName` (`_discover_extract_dbs`), `--each` per-binary fan-out (`_run_sql_each`), and exposes typed `run_sql(...)` / `run_schema(...)`. Strictly forbidden from importing `twdll._ghidra` (`allow_indirect_imports = false`). |
| **Layer 3** | `twdll.cli` | Thin Typer wrapper (`twdll sql`) formatting `stdout` payloads (Rich `Table` wrapped in `rich.text.Text` when rows fit terminal width, automatic unwrapped `--- row N ---` blocks for multiline/tab/wide-TTY rows, TSV on non-TTY, or `--json`) and routing footers/errors to `stderr`. |

---

## 3. Read-Only Safety & Execution Contract (`database/readonly.py`)

1. **URI & WAL Safety:** Opens every DB via `f"{path.resolve().as_uri()}?mode=ro"` (safe for spaces, `#`, and `'`). Unpromoted `.staging` files and incomplete DBs (missing required `meta` keys) are skipped in multi-DB mode or rejected when explicitly selected via `-b`. Unrecovered WAL read-only errors surface as `SqlExecutionError`.
2. **Two-Phase Session Lockdown:**
   - **Phase 1 (Setup):** Open `:memory:` (multi-DB) or the target DB as `main`, validate aliases against `^[A-Za-z_][A-Za-z0-9_]*$`, attach DBs via parameterized `ATTACH DATABASE ? AS "{alias}"`, enable `PRAGMA query_only = ON` and `PRAGMA temp_store = MEMORY`, and register deterministic UDFs `va(int)`, `slice_lines(text, start, end)`, and `grep_lines(text, needle[, context])`.
   - **Phase 2 (Locked User Query):** Install `set_authorizer` allowing only `SQLITE_SELECT`, `SQLITE_READ`, `SQLITE_RECURSIVE`, safe metadata `PRAGMA`s (`arg1` in allowlist: `database_list`, `table_list`, `table_info`, `table_xinfo`, `index_list`, `index_info`, `index_xinfo`, `foreign_key_list`), and `SQLITE_FUNCTION` (`arg2` not in `zeroblob`, `randomblob`, `load_extension`, `fts3_tokenizer`). Install `set_progress_handler` every `10,000` VM steps to enforce `--timeout`. Clear both handlers in `finally:`.
3. **Bounds & Serialization:** Fetches `limit + 1` rows to detect truncation without full counts, formats `BLOB` cells as bounded hex previews (`<= 64 B`), caps `grep_lines` at 80 output lines, and rejects empty/comment-only SQL.

---

## 4. CLI Surface (`twdll sql`)

```text
twdll sql [OPTIONS] [QUERY]
  --schema              Compact grouped table/column/index summary (~2 KB across 4 DBs)
  --ddl                 With --schema, print full CREATE TABLE/INDEX DDL
  -b, --binary <bin>    Target binary (repeatable; 1 -> 'main', 0 or 2+ -> attached by name)
  --each                Run one single-DB query against each target binary, prepending 'binary'
  --limit <int>         Maximum rows to return (default: 100)
  --timeout <float>     Query timeout in seconds (default: 10.0)
  --json                Emit machine-readable JSON on stdout (banners/errors on stderr)
```

---

## 5. Intentionally Excluded (YAGNI)

- **Process-global `PRAGMA hard_heap_limit` save/restore:** Unnecessary for short-lived CLI queries already bounded by `--timeout`, `--limit`, and blocked blob-bomb functions.
- **Magic `--hex` column-name heuristic & `--format` flag matrix:** Replaced by explicit `va(int)` SQL UDF and automatic non-wrapping TTY fallback.
- **Staleness / `analyze.meta.json` `SHA256` cross-checking:** Owned by `twdll status`; `twdll sql` reports attached `sha256` from `meta` without duplicating status logic.
- **Upfront `twdll inspect` subcommand suite:** Deferred until real RE workflows prove recurring value beyond raw SQL + `--each` + `docs/re/querying.md`.
