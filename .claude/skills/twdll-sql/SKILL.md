---
name: twdll-sql
description: Query the local read-only SQLite reverse-engineering Knowledge Bases (.twdll/extract/*.sqlite) for Warscape Total War binaries (attila_linux_64, attila_windows_32, rome2_windows_32, tob_windows_32) using ./twdll sql and built-in @preset commands to inspect symbols, DWARF struct layouts, vtables, xrefs, imports, strings, and decompiled pseudocode.
---

# `twdll sql` — Reverse-Engineering Knowledge Base

Use `./twdll sql` (Linux/macOS) or `twdll.cmd sql` (Windows) for read-only queries against `.twdll/extract/*.sqlite`.
If a target DB is missing, report it to the user — never run `twdll init` or `twdll extract` yourself.
**Binary-first rule:** Always target explicit binaries (`-b <binary>`) or actual database tables — never filter or group queries by `arch`.
For Attila C++ offsets/vtables, start from `attila_linux_64` (DWARF tables) and map onto `attila_windows_32` (`empire.retail.dll`).

## 1. Built-in `@preset` Queries (Prefer First — Minimal Tokens)

Prefer `@<preset>` over writing raw SQL whenever a preset fits. Parameters accept positional args or `name=value`; `int` params accept `0x...` hex or decimal.

<!-- BEGIN:twdll-sql-presets -->
<!-- Auto-generated from cli/src/twdll/queries/*.sql via `./tools/check agents --sync`. Do not edit manually. -->
| Preset | Parameters | Default Target / Tables | Summary | Example |
| :--- | :--- | :--- | :--- | :--- |
| `@code` | `<va:int>` `[start:int=1]` `[end:int=120]` | tables: `functions`, `pseudocode` | Bounded numbered lines of decompiled pseudocode for a function VA | `./twdll sql -b attila_windows_32 @code 0x10d70380 1 80` |
| `@code_grep` | `<needle>` `[context:int=2]` | tables: `functions`, `pseudocode` | Case-insensitive context grep across decompiled pseudocode | `./twdll sql -b attila_windows_32 @code_grep 0x5010` |
| `@layout` | `<class>` | `attila_linux_64` | Full DWARF class/struct layout including inherited fields | `./twdll sql @layout UIDLL::UIComponent` |
| `@members` | `<class>` | `attila_linux_64` | Direct DWARF struct/class members (non-inherited) | `./twdll sql @members CA::String` |
| `@refs` | `<va:int>` | tables: `xrefs`, `functions` | Inbound callers and xrefs to a function or global VA | `./twdll sql -b attila_windows_32 @refs 0x10d70380` |
| `@str_refs` | `<needle>` | tables: `strings`, `xrefs`, `functions`, `pe_function_exits` | String substring -> xrefs -> callers + PE machine return cleanup | `./twdll sql -b attila_windows_32 @str_refs scripting.lua` |
| `@sym` | `<needle>` | tables: `functions` | Search functions by case-insensitive name substring | `./twdll sql -b attila_linux_64 @sym MESSAGE_REPORTER` |
| `@vtable` | `<class>` | `attila_linux_64` | DWARF virtual methods and vtable slot layout | `./twdll sql @vtable EMPIREUTILITY::EVENT` |
<!-- END:twdll-sql-presets -->

**Proposing new presets:** If you repeat a non-trivial SQL query pattern 2+ times during RE work, propose adding a single drop-in file `cli/src/twdll/queries/<name>.sql` with `-- summary:`, optional `-- binary:` / `-- requires:`, `-- param ...`, and `-- example:` headers (never `-- arch:`), then run `./tools/check agents --sync` to validate it against live DDL and regenerate this table.

## 2. CLI Syntax & Options (Ad-Hoc SQL Escape Hatch)

```bash
./twdll sql [OPTIONS] [QUERY_OR_PRESET [ARGS...]]
```

| Option | Values / Default | Behavior |
| :--- | :--- | :--- |
| `-b`, `--binary` | `attila_linux_64`, `attila_windows_32`, `rome2_windows_32`, `tob_windows_32` (repeatable) | Single `-b` opens that DB as `main` (unqualified tables allowed). Multiple `-b` or omitting `-b` attaches by binary name — **must qualify raw SQL tables as `<binary>.<table>`**. |
| `--each` | flag | Run one single-DB query independently on every selected DB and prepend a `binary` column. |
| `--presets` | flag | List all built-in `@<preset>` queries (supports `--json`). |
| `--limit` | int >= 1 (default `100`) | Maximum rows returned. |
| `--timeout` | float >= 0.1 (default `10.0`) | Query timeout in seconds. |
| `--json` | flag | Emit JSON on stdout (diagnostics/footers go to stderr; safe over SSH). |
| `--schema` | flag (`[TABLE]`) | Print compact table/column/index summary (already embedded below). |
| `--ddl` | flag (`[TABLE]`) | Print full `CREATE TABLE`/`CREATE INDEX` DDL (implies `--schema`). |

**Common invocations:**
```bash
./twdll sql @layout UIDLL::UIComponent
./twdll sql -b attila_windows_32 @refs 0x10d70380
./twdll sql -b attila_windows_32 @code 0x10d70380 1 80
./twdll sql -b attila_linux_64 "SELECT va(address), name FROM functions LIMIT 5"
./twdll sql --each -b attila_windows_32 -b tob_windows_32 "SELECT dll_name, import_name, va(iat_slot_address) AS iat FROM pe_imports WHERE import_name = 'timeGetTime'"
./twdll sql "SELECT count(*) FROM attila_windows_32.strings a JOIN tob_windows_32.strings t ON a.value = t.value"
./tools/remote run --no-sync sql --json -b attila_linux_64 "SELECT key, value FROM meta"
```

## 3. Built-in Read-Only SQL Functions (UDFs)

- `va(int)` — formats an integer VA/offset as lowercase `0x...` (`NULL` -> `NULL`). Never use SQLite's built-in `hex(int)` (it hex-encodes ASCII digits).
- `pe_ret_kind(callee_pop_bytes, has_ret_zero, has_ret_imm16)` — classifies PE32 machine return stack cleanup from `pe_function_exits` (`ret_zero`, `callee_pop:<N>`, `no_ret`, `ambiguous`, `unknown`). Never guesses calling convention names (`RET` `C3` covers both `__cdecl` and 0-stack-arg `__thiscall`/`__stdcall`/`__fastcall`).
- `slice_lines(text, start_line, end_line)` — 1-based inclusive numbered line slice for bounded pseudocode reads.
- `grep_lines(text, needle[, context])` — case-insensitive substring grep over `c_code` returning 1-based numbered lines with context (default `2`, capped at 80 lines).

## 4. Schema Gotchas

- **`meta` is key-value (`key`, `value`):** use `SELECT value FROM meta WHERE key = 'binary_sha256'`.
- **Fast caller joins:** `xrefs.from_function_address` is pre-populated and indexed (`idx_xrefs_from_function`); join `ON x.from_function_address = f.address` instead of `BETWEEN` range scans. (Nullable for data/non-function xrefs.)
- **`LIKE` wildcards:** `_` matches any single char; escape literal underscores with `LIKE '%LUA\_%' ESCAPE '\'` or `instr(col, 'LUA_') > 0`.
- **Filters:** `pseudocode.c_code` is `NULL` unless `status = 'ok'`; filter `dwarf_functions.is_declaration = 0` for definitions and `symbols.is_primary = 1` to avoid aliases.
- **No `pe_exports` table:** DLL exports are in `symbols` and `docs/re/binaries.md`.
- **No SQLite dot-commands:** `.schema`/`.tables` are not SQL; use `--ddl [TABLE]` if you need full constraints/FKs.

## 5. Full Database Schema

<!-- BEGIN:twdll-sql-schema -->
<!-- Auto-generated from twdll.database DDL via `./tools/check agents --sync`. Do not edit manually. -->
```text
=== Core tables (attila_linux_64, attila_windows_32, rome2_windows_32, tob_windows_32) ===
  functions (address, end_address, byte_size, name, namespace, signature, calling_convention, is_thunk, thunk_target_address, is_noreturn, is_variadic, is_default_name)
  meta (key, value)
  pseudocode (function_address, status, c_code, error_message, line_count, decompile_ms)
  sections (section_id, name, start_address, end_address, byte_size, is_read, is_write, is_exec, is_initialized)
  strings (address, value, encoding, byte_length, section_name)
  symbols (symbol_id, address, name, namespace, kind, is_primary, is_external, external_library)
  xrefs (from_address, to_address, ref_type, from_function_address)
  Indexes:
    idx_functions_name: functions(name)
    idx_pseudocode_status: pseudocode(status)
    idx_symbols_address: symbols(address)
    idx_symbols_name: symbols(name)
    idx_xrefs_from_function: xrefs(from_function_address, ref_type)
    idx_xrefs_to_address: xrefs(to_address, ref_type)

=== DWARF tables (attila_linux_64) ===
  dwarf_enumerators (enum_type_id, ordinal, name, value)
  dwarf_functions (function_id, unit_id, address, byte_size, linkage_name, qualified_name, containing_type_id, return_type_id, vtable_slot_index, virtuality, is_inline, is_declaration, is_variadic, has_object_pointer, is_sret, decl_file, decl_line)
  dwarf_globals (global_id, unit_id, address, linkage_name, qualified_name, type_id, byte_size, is_static_member)
  dwarf_inheritance (inheritance_id, derived_type_id, base_type_id, byte_offset, vbase_vtable_offset, is_virtual, is_empty_base, has_tail_padding_overlap)
  dwarf_inlines (inline_id, caller_function_id, callee_function_id, callee_name, start_address, end_address, call_file, call_line)
  dwarf_members (member_id, parent_type_id, ordinal, name, member_type_id, byte_offset, byte_size, bit_offset, bit_size, is_artificial, is_flattened_base_member, is_layout_conflict)
  dwarf_parameters (function_id, ordinal, name, type_id, is_artificial, is_object_pointer, storage_kind, dwarf_reg, reg_name, stack_offset)
  dwarf_secondary_vtables (class_type_id, vtable_address, offset_to_top, slot_index, target_address)
  dwarf_types (type_id, kind, qualified_name, byte_size, target_type_id, array_count, containing_type_id, vtable_symbol, vtable_address, is_declaration, is_non_trivial_for_calls, is_stl_stub, is_referenced, abi_class)
  dwarf_units (unit_id, name, comp_dir, producer, language)
  dwarf_variables (variable_id, function_id, name, type_id, range_index, start_address, end_address, first_use_offset, storage_kind, reg_name, stack_offset, const_value)
  dwarf_vtable_entries (class_type_id, slot_index, method_name, linkage_name, function_id, target_address, is_pure_virtual)
  Indexes:
    idx_dwarf_functions_address: dwarf_functions(address)
    idx_dwarf_functions_linkage_name: dwarf_functions(linkage_name)
    idx_dwarf_inheritance_derived: dwarf_inheritance(derived_type_id)
    idx_dwarf_inlines_caller: dwarf_inlines(caller_function_id)
    idx_dwarf_inlines_start_address: dwarf_inlines(start_address)
    idx_dwarf_members_parent: dwarf_members(parent_type_id, ordinal)
    idx_dwarf_types_qualified_name: dwarf_types(qualified_name)
    idx_dwarf_variables_function: dwarf_variables(function_id)

=== PE tables (attila_windows_32, rome2_windows_32, tob_windows_32) ===
  pe_function_exits (function_address, ret_count, callee_pop_bytes, has_ret_zero, has_ret_imm16, has_tail_jump, has_int3_or_ud2)
  pe_imports (iat_slot_address, dll_name, import_name, ordinal)
  pe_reloc_code_ptrs (slot_address, target_address, source_section, target_function_address)
  Indexes:
    idx_pe_imports_dll_name: pe_imports(dll_name, import_name)
    idx_pe_reloc_code_ptrs_target: pe_reloc_code_ptrs(target_address)
    idx_pe_reloc_code_ptrs_target_fn: pe_reloc_code_ptrs(target_function_address)
```
<!-- END:twdll-sql-schema -->
