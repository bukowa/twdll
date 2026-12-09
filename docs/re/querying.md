# Querying `.twdll/extract/*.sqlite` (`twdll sql`)

Read-only SQLite query playbook for Warscape Total War Knowledge Bases (`attila_linux_64`, `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`).

## 1. CLI Quick Reference

```bash
# Compact schema summary (~2 KB; grouped by arch), or inspect one table directly:
.twdll/uv/venv/bin/twdll sql --schema
.twdll/uv/venv/bin/twdll sql --schema dwarf_functions
.twdll/uv/venv/bin/twdll sql --ddl pe_reloc_code_ptrs

# Single binary (opened as 'main'; tables need no prefix):
.twdll/uv/venv/bin/twdll sql -b attila_linux_64 "SELECT va(address), name FROM functions LIMIT 5"

# Same single-DB query across all (or arch-filtered / selected) binaries with prepended 'binary' column:
.twdll/uv/venv/bin/twdll sql --each "SELECT count(*) AS funcs FROM functions"
.twdll/uv/venv/bin/twdll sql --each --arch pe32 \
  "SELECT dll_name, import_name, va(iat_slot_address) AS iat FROM pe_imports WHERE import_name = 'timeGetTime'"

# Multi-DB join / UNION (unqualified tables are rejected when 2+ DBs are attached; qualify as <binary>.<table>):
.twdll/uv/venv/bin/twdll sql "SELECT count(*) FROM attila_windows_32.strings a JOIN tob_windows_32.strings t ON a.value = t.value"

# Machine-readable JSON on stdout (diagnostics/footers go to stderr; safe over SSH):
./tools/remote run --no-sync sql --json -b attila_linux_64 "SELECT key, value FROM meta"
```

**Built-in read-only SQL functions:**
- `va(int)` — formats an integer VA/offset as lowercase `0x...` (`NULL` -> `NULL`). Do not use SQLite's built-in `hex(int)` (it hex-encodes ASCII digits).
- `pe_ret_kind(callee_pop_bytes, has_ret_zero, has_ret_imm16)` — classifies PE32 machine return stack-cleanup mechanics from `pe_function_exits` (`ret_zero`, `callee_pop:<N>`, `no_ret`, `ambiguous`, or `unknown`). Never guesses calling convention names (plain `RET` (`C3`) covers both `__cdecl` and 0-stack-arg `__thiscall`/`__stdcall`/`__fastcall`).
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
- **Commonly confused column names (do not guess — or check `--schema <table>`):**
  - `functions.byte_size` (not `size`), `xrefs.ref_type` (not `xref_type`), `pe_reloc_code_ptrs.slot_address` (not `address`).
  - `dwarf_functions.qualified_name` / `linkage_name` (not `name`), `dwarf_types.kind` (not `tag`), `dwarf_inheritance.derived_type_id` + `base_type_id` (not `parent_type_id`).
  - SQLite CLI dot-commands (`.schema`, `.tables`) are not SQL; use `--schema [TABLE]` or `--ddl [TABLE]`.

## 3. Verified SQL Recipes

### Context grep inside large decompiled functions
```sql
SELECT va(f.address) AS va, f.name, grep_lines(p.c_code, '0x5010', 2) AS hit
FROM pseudocode p
JOIN functions f ON f.address = p.function_address
WHERE p.status = 'ok' AND p.c_code LIKE '%0x5010%' AND p.c_code LIKE '%custom_malloc%';
```

### PE32 string -> xref -> enclosing caller + machine return stack cleanup (`pe_ret_kind`)
```sql
SELECT va(s.address) AS str_va, va(f.address) AS caller_va, f.name, f.byte_size,
       pe_ret_kind(e.callee_pop_bytes, e.has_ret_zero, e.has_ret_imm16) AS ret_kind,
       f.calling_convention AS ghidra_cc
FROM strings s
JOIN xrefs x ON x.to_address = s.address
JOIN functions f ON f.address = x.from_function_address
LEFT JOIN pe_function_exits e ON e.function_address = f.address
WHERE s.value LIKE '%scripting.lua%';
```

### Inbound callers / xrefs to a target function or global VA
```sql
SELECT va(x.from_address) AS site_va, va(f.address) AS caller_va, f.name, f.byte_size, x.ref_type
FROM xrefs x
JOIN functions f ON f.address = x.from_function_address
WHERE x.to_address = 0x10d70380
ORDER BY x.from_address;
```

### ELF64 DWARF direct struct/class members (`dwarf_members`)
```sql
SELECT m.ordinal, va(m.byte_offset) AS off, m.byte_size, m.name, mt.qualified_name AS member_type
FROM dwarf_types t
JOIN dwarf_members m ON m.parent_type_id = t.type_id
LEFT JOIN dwarf_types mt ON mt.type_id = m.member_type_id
WHERE t.qualified_name = 'CA::String' AND t.is_declaration = 0
ORDER BY m.ordinal;
```

### ELF64 DWARF virtual methods / vtable slots (`dwarf_vtable_entries`)
```sql
SELECT v.slot_index, va(v.target_address) AS fn_va, v.is_pure_virtual, v.method_name
FROM dwarf_types t
JOIN dwarf_vtable_entries v ON v.class_type_id = t.type_id
WHERE t.qualified_name = 'EMPIREUTILITY::EVENT' AND t.is_declaration = 0
ORDER BY v.slot_index;
```

### ELF64 DWARF full class layout with inherited fields (`dwarf_inheritance` + `dwarf_members`)
```sql
WITH RECURSIVE hierarchy(type_id, owner_name, base_offset, depth) AS (
  SELECT type_id, qualified_name, 0, 0
  FROM dwarf_types
  WHERE qualified_name = 'UIDLL::UIComponent' AND is_declaration = 0
  UNION ALL
  SELECT i.base_type_id, bt.qualified_name, h.base_offset + i.byte_offset, h.depth + 1
  FROM hierarchy h
  JOIN dwarf_inheritance i ON i.derived_type_id = h.type_id
  JOIN dwarf_types bt ON bt.type_id = i.base_type_id
  WHERE h.depth < 8
)
SELECT va(h.base_offset + m.byte_offset) AS off, m.byte_size, h.owner_name, m.name,
       mt.qualified_name AS member_type
FROM hierarchy h
JOIN dwarf_members m ON m.parent_type_id = h.type_id
LEFT JOIN dwarf_types mt ON mt.type_id = m.member_type_id
ORDER BY h.base_offset + m.byte_offset, m.ordinal;
```
