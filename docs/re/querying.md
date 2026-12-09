# Querying `.twdll/extract/*.sqlite` (`twdll sql`)

Read-only SQLite query playbook for Warscape Total War Knowledge Bases (`attila_linux_64`, `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`).

## 1. CLI Quick Reference

```bash
# Compact schema summary (~2 KB; grouped by arch). Add --ddl for full CREATE TABLE/INDEX SQL.
.twdll/uv/venv/bin/twdll sql --schema

# Single binary (opened as 'main'; tables need no prefix):
.twdll/uv/venv/bin/twdll sql -b attila_linux_64 "SELECT va(address), name FROM functions LIMIT 5"

# Same single-DB query across all (or selected) binaries with prepended 'binary' column:
.twdll/uv/venv/bin/twdll sql --each "SELECT count(*) AS funcs FROM functions"
.twdll/uv/venv/bin/twdll sql --each -b attila_windows_32 -b rome2_windows_32 -b tob_windows_32 \
  "SELECT dll_name, import_name, va(iat_slot_address) AS iat FROM pe_imports WHERE import_name = 'timeGetTime'"

# Multi-DB join / UNION (tables qualified as <binary>.<table>):
.twdll/uv/venv/bin/twdll sql "SELECT count(*) FROM attila_windows_32.strings a JOIN tob_windows_32.strings t ON a.value = t.value"

# Machine-readable JSON on stdout (diagnostics/footers go to stderr; safe over SSH):
./tools/remote run --no-sync sql --json -b attila_linux_64 "SELECT key, value FROM meta"
```

**Built-in read-only SQL functions:**
- `va(int)` — formats an integer VA/offset as lowercase `0x...` (`NULL` -> `NULL`). Do not use SQLite's built-in `hex(int)` (it hex-encodes ASCII digits).
- `slice_lines(text, start_line, end_line)` — 1-based inclusive numbered line slice for bounded pseudocode reads.
- `grep_lines(text, needle[, context])` — case-insensitive substring grep over `c_code` returning 1-based numbered lines with context (default `2`, capped at 80 output lines).

## 2. Schema Layout & Key Gotchas

- **7 core tables (all 4 DBs):** `meta`, `sections`, `symbols`, `functions`, `pseudocode`, `strings`, `xrefs`.
- **12 ELF64-only tables (`attila_linux_64`):** `dwarf_units`, `dwarf_types`, `dwarf_members`, `dwarf_inheritance`, `dwarf_enumerators`, `dwarf_functions`, `dwarf_parameters`, `dwarf_variables`, `dwarf_inlines`, `dwarf_globals`, `dwarf_vtable_entries`, `dwarf_secondary_vtables`.
- **3 PE32-only tables (`attila_windows_32`, `rome2_windows_32`, `tob_windows_32`):** `pe_imports`, `pe_function_exits`, `pe_reloc_code_ptrs`. *(There is no `pe_exports` table; DLL exports are documented in [binaries.md](binaries.md) and appear in `symbols`.)*
- **`meta` is key-value (`key`, `value`):** query `SELECT value FROM meta WHERE key = 'binary_sha256'`, not `SELECT binary_sha256 FROM meta`.
- **`xrefs.from_function_address` is pre-populated and indexed (`idx_xrefs_from_function`):** join `ON x.from_function_address = f.address` instead of slow `from_address BETWEEN address AND end_address` range joins. Note it is nullable for non-function/data xrefs.
- **SQLite `LIKE` wildcards:** `_` matches any single character. For literal underscores, use `LIKE '%LUA\_%' ESCAPE '\'` or `instr(col, 'LUA_') > 0`.
- **Nullable / filtered columns:** `pseudocode.c_code` is `NULL` unless `status = 'ok'`; filter `dwarf_functions.is_declaration = 0` for definitions and `symbols.is_primary = 1` to avoid duplicate aliases.

## 3. Verified SQL Recipes

### Context grep inside large decompiled functions
```sql
SELECT va(f.address) AS va, f.name, grep_lines(p.c_code, '0x5010', 2) AS hit
FROM pseudocode p
JOIN functions f ON f.address = p.function_address
WHERE p.status = 'ok' AND p.c_code LIKE '%0x5010%' AND p.c_code LIKE '%custom_malloc%';
```

### PE32 string -> xref -> enclosing caller + calling convention (`pe_function_exits`)
```sql
SELECT va(s.address) AS str_va, va(f.address) AS caller_va, f.name, f.byte_size,
       CASE
         WHEN e.callee_pop_bytes = 0 AND e.has_ret_zero = 1 THEN '__cdecl'
         WHEN e.callee_pop_bytes > 0 AND e.has_ret_imm16 = 1 THEN '__thiscall/__stdcall'
         ELSE f.calling_convention
       END AS cc,
       e.callee_pop_bytes
FROM strings s
JOIN xrefs x ON x.to_address = s.address
JOIN functions f ON f.address = x.from_function_address
LEFT JOIN pe_function_exits e ON e.function_address = f.address
WHERE s.value LIKE '%scripting.lua%';
```

### ELF64 DWARF struct/class layout (`dwarf_types` + `dwarf_members`)
```sql
SELECT m.ordinal, va(m.byte_offset) AS off, m.byte_size, m.name, mt.qualified_name AS member_type
FROM dwarf_types p
JOIN dwarf_members m ON m.parent_type_id = p.type_id
JOIN dwarf_types mt ON mt.type_id = m.member_type_id
WHERE p.qualified_name = 'CA::String' AND p.is_declaration = 0
ORDER BY m.ordinal;
```
