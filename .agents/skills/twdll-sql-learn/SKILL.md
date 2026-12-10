---
name: twdll-sql-learn
description: Review local .twdll/sql_history.jsonl query history (and current session queries) to discover repeated ad-hoc SQL patterns, audit preset usage, and propose new drop-in cli/src/twdll/queries/*.sql presets.
---

# Learn `twdll sql` Presets (`cli/src/twdll/queries/`)

Use this skill when reviewing recent RE sessions to turn repeated ad-hoc `./twdll sql` queries into clean, parameterized `@<preset>` commands.

## Workflow

1. **Inspect query history & existing presets:**
   - Read `.twdll/sql_history.jsonl` (JSONL entries: `ts`, `kind`, `preset`, `binaries`, `each`, `rows`, `ms`, `sql`). Also include any raw `./twdll sql` queries from the current conversation if history is empty or sparse.
   - Check existing presets via `./twdll sql --presets` or `cli/src/twdll/queries/*.sql` to avoid duplicates.

2. **Filter for high-signal candidates:**
   - **Propose a preset when:** a `kind == "raw"` query pattern repeats **2+ times** across sessions OR involves non-trivial boilerplate (multi-table joins, recursive CTEs, UDF formatting like `va()` / `pe_ret_kind()` / `grep_lines()` / `slice_lines()`) that generalizes cleanly with 1–3 parameters.
   - **Skip:** trivial one-off probes (`SELECT count(*)`, ad-hoc hardcoded addresses that don't generalize, or queries already covered by an existing `@<preset>`).
   - **Optional audit:** briefly note any existing presets that are never used or consistently slow (`ms`) if history shows a clear signal.

3. **Propose exact `.sql` preset files and wait for user approval (`ok`):**
   - Path: `cli/src/twdll/queries/<name>.sql` (`<name>` matches `^[a-z][a-z0-9_]*$`).
   - Required/supported header format:
     ```sql
     -- summary: One-line description of what the preset returns
     -- binary: attila_linux_64           -- optional; omit to auto-match by -- requires:
     -- requires: table_a, table_b        -- optional comma-separated required tables
     -- param target: Description         -- string param (default type: str)
     -- param va int: Function VA         -- integer param (accepts 0x... hex or decimal)
     -- param context int=2: Context lines -- optional param with default
     -- example: ./twdll sql -b attila_windows_32 @my_preset 0x10d70380

     SELECT ...
     WHERE ... = :va;
     ```
   - **Hard binary-first rule:** NEVER add `-- arch:` headers and NEVER filter/group presets by architecture. Always use `-- binary:` (explicit binaries) and/or `-- requires:` (actual tables).
   - Every `:param` used in SQL must be declared via `-- param`, and vice versa.

4. **Apply, sync, and verify (only after user `ok`):**
   - Write the approved `.sql` file(s) under `cli/src/twdll/queries/`.
   - Run `./tools/check agents --sync` — this compiles & executes every preset against live DDL + UDFs in `:memory:` SQLite and syncs `.agents/` mirrors for Claude Code. New `.sql` presets are automatically exposed as tools by `./twdll mcp` and as `@<name>` by `./twdll sql`.
   - Smoke-test each new preset with `./twdll sql @<name> ...` on a local extracted DB if available.
