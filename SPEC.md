# `twdll` As-Built Technical Specification

`twdll` is a cross-platform (Linux and Windows) Python 3.12+ reverse-engineering CLI and stdio MCP server for Warscape Total War binaries, backed by portable Ghidra 12.2 (`pyghidra`), a Rust ELF64 DWARF v4 exporter (`tools/twdll-dwarf/`), and deterministic binary-physics gates (`./tools/check`).

---

## 1. Scope, Target Binaries & Workspace Layout

### 1.1 Closed CLI Surface (`cli/pyproject.toml`)
Runtime dependencies: `mcp>=2.0.0`, `pefile>=2024.8.26`, `pyelftools>=0.31`, `pyghidra>=2.0.0`, `rich>=14.0.0`, `typer>=0.15.0`, `vdf>=3.4`.

Root `twdll` callback builds `WorkspaceContext` from `Path.cwd()` (`twdll.toml`) with root-only toolchain overrides:
`twdll [--ghidra-dir PATH] [--java-home PATH] <command> ...`

| Command | Step Directory | Module | Entrypoint | Return Type (`domain.py`) |
| :--- | :--- | :--- | :--- | :--- |
| `twdll init [--no-toolchain] [--no-binaries] [--json]` | `.twdll/init/` | `twdll/init.py` | `init.init` | `InitResult` |
| `twdll status [--json]` | *(read-only)* | `twdll/init.py` | `init.status` | `WorkspaceStatus` |
| `twdll clean <init\|analyze\|extract\|all> [--json]` | `.twdll/<step>/` | `twdll/init.py` | `init.clean` | `CleanResult` |
| `twdll analyze [binaries...] [--json]` | `.twdll/analyze/` | `twdll/analyze.py` | `analyze.analyze` | `AnalyzeResult` |
| `twdll extract [binaries...] [--force] [--json]` | `.twdll/extract/` | `twdll/extract.py` | `extract.extract` | `ExtractResult` |
| `twdll mcp` | *(stdio JSON-RPC)* | `twdll/mcp.py` | `mcp.serve_mcp` | `None` |

### 1.2 Target Binaries & Reference Docs
- **Reference (`ELF64`, `has_dwarf=True`):** `attila_linux_64` (Total War: Attila Linux `Attila`).
- **Targets (`PE32`, `has_dwarf=False`):** `attila_windows_32`, `rome2_windows_32`, `tob_windows_32` (`empire.retail.dll`).
- Verified binary `SHA256`s, headers, and ABI physics live in [docs/re/binaries.md](docs/re/binaries.md), [docs/re/abi_elf64.md](docs/re/abi_elf64.md), and [docs/re/abi_pe32.md](docs/re/abi_pe32.md).

### 1.3 Flat 1-to-1 Workspace Layout
```text
<workspace>/
├── twdll                       # POSIX bootstrap wrapper (provisions .twdll/uv/)
├── twdll.cmd                   # Windows bootstrap wrapper (provisions .twdll/uv/)
├── twdll.toml                  # User config (created/updated by `twdll init`)
└── .twdll/
    ├── uv/                     # Isolated portable uv, Python 3.12+, venv (untouched by `clean`)
    ├── init/                   # Step 1 (`twdll init` / `twdll clean init`)
    │   ├── tools/              # Portable Ghidra 12.2, Temurin JDK 25, Rust 1.95, Zig/llvm-mingw, twdll-dwarf
    │   └── binaries/           # Header-verified staged binaries (`attila_linux_64`, `*_windows_32.dll`)
    ├── analyze/                # Step 2 (`twdll analyze` / `twdll clean analyze`)
    │   └── <binary>.gpr (+ <binary>.rep/ + <binary>.meta.json)
    └── extract/                # Step 3 (`twdll extract` / `twdll clean extract`)
        └── <binary>.sqlite (+ transient <binary>.sqlite.staging)
```

`.twdll/uv/` is separated from `.twdll/init/` so Windows `twdll clean init|all` never deletes the running `python.exe`.

`twdll.toml` format (`init.format_config_toml`):
```toml
# Selected 32-bit target binaries (attila_linux_64 reference is always included)
targets = ["attila_windows_32", "rome2_windows_32", "tob_windows_32"]

[binaries]
# Optional explicit file paths (auto-discovered from Steam if empty)
attila_linux_64 = ""
attila_windows_32 = ""
rome2_windows_32 = ""
tob_windows_32 = ""

[toolchain]
# Optional explicit tool directory overrides (never resolved from user PATH)
ghidra_dir = ""
java_home = ""
rust_dir = ""
```

---

## 2. Architectural Invariants & Mechanical Enforcement

### 2.1 Module Layout (`cli/`)
```text
cli/
├── pyproject.toml
├── src/twdll/
│   ├── domain.py                        # Layer 0 (stdlib-only): enums, NewTypes, specs, WorkspaceContext, dataclasses
│   ├── database.py                      # Layer 1 (stdlib-only): sole sqlite3 gateway (19 STRICT + FK tables)
│   ├── _ghidra/                         # Layer 1: PyGhidra/JPype facade (`__all__`)
│   │   ├── __init__.py                  # Public facade: runtime helpers, profiles, per-arch pass tuples
│   │   ├── runtime.py                   # JVM startup, RAM/worker sizing, dot-free staging, TaskMonitor, StatsCollector
│   │   ├── profiles.py                  # Declarative ANALYZER_PROFILES per BinaryArch
│   │   ├── analyze_passes/__init__.py   # Post-auto-analysis ProgramDB mutator slots
│   │   ├── enrich_passes/               # Pre-decompile ProgramDB enricher slots (`dwarf_{types,layouts,signatures,locals}.py`)
│   │   └── extract_passes/              # ProgramDB-to-SQLite extractor slots (`core_tables.py`, `pseudocode.py`)
│   ├── init.py                          # Layer 2: config, portable toolchain, Steam discovery, staging, status, clean (`__all__`)
│   ├── analyze.py                       # Layer 2: closed core runner (`__all__ = ["analyze"]`)
│   ├── extract.py                       # Layer 2: closed core runner (`__all__ = ["extract"]`)
│   ├── mcp.py                           # Layer 3: MCPServer stdio adapter (only module importing `mcp`)
│   └── cli.py                           # Layer 3: Typer CLI adapter (only module importing `typer`/`rich`)
└── tests/
    ├── fixtures/ghidra_fakes.py         # Shared fake Ghidra API harness for isolated unit tests
    └── test_{architecture,domain,database,init,mcp,analyze,extract,ghidra_extract,tools_check,dwarf_types,dwarf_layouts,dwarf_signatures,dwarf_locals}.py
```

### 2.2 Core Coding Contracts
- **Data-Driven `WorkspaceContext`:** Constructed via `WorkspaceContext.from_root(root)` and overridden with `dataclasses.replace`; Ruff `TID251` bans importing `twdll.domain.WorkspacePaths` or `twdll.domain.load_config` outside `domain.py`.
- **Single-Point Enums & Types (`domain.py`):** `Address`, `SteamAppId`, `BinaryName`, `BinaryArch`, `HostOS`, `StepName`, `CleanTarget`, `WorkspaceName`, `FileSuffix`, `ToolName`, `ToolSource`, `BinarySource`, `ProgressKind`, `DecompileStatus`, `SymbolKind`, `StringEncoding`, `XrefKind`, `DwarfPassName`, `ExtractPassName`, `PassStats`. Exhaustive `match / case` on `StrEnum` (no wildcard `case _:`).
- **Toolchain Resolution & Facades (`test_architecture.py`):** Execution steps (`analyze.py`, `extract.py`, `_ghidra/**`) must call `resolve_toolchain(ctx)` (never `.config.toolchain`). `init.py` (including public `build_cargo_env`), `analyze.py`, `extract.py`, `_ghidra`, and all `*_passes` packages must declare explicit `__all__`.
- **Pre-Release Zero-Versioning:** Never add `schema_version` or migration shims to `.meta.json`, SQLite `meta`, or `twdll.toml`.
- **CLI & MCP Dual-Transport (`cli.py`, `mcp.py`, `.agents/mcp.json`):**
  - `twdll_init`, `twdll_status`, and `twdll_clean` execute in-process against `_refresh_context(ctx)`.
  - JVM-bound tools (`twdll_analyze`, timeout `1800s`; `twdll_extract`, timeout `7200s`) spawn isolated worker subprocesses (`sys.executable -m twdll.cli <overrides> <cmd> ... --json`, `start_new_session=True` on POSIX, `taskkill /F /T` on Windows), forwarding only explicit root CLI overrides so `twdll.toml` edits apply immediately.
  - Command result/status dataclasses omit `slots=True` so `mcp` 2.x/Pydantic generates full `outputSchema`; high-volume SQLite row and config dataclasses keep `slots=True`.

### 2.3 Mechanical Linter & `import-linter` Enforcement (`cli/pyproject.toml`)
- **Ruff (`target-version = "py312"`, `line-length = 100`):** `C901 <= 8`, `PLR0912 <= 8`, `PLR0913 <= 5`, `PLR0915 <= 30`, `TID251` banned-api.
- **Typechecking & Suppression Ban:** `basedpyright` in `strict` mode; `test_architecture.py` enforces zero `# type: ignore` and zero `# pyright: ignore` across `cli/src/` and `cli/tests/`.
- **10 `import-linter` Contracts (`include_external_packages = true`):**
  1. Strict one-way layers: `twdll.cli` -> `twdll.mcp` -> `twdll.init | twdll.analyze | twdll.extract` -> `twdll._ghidra` -> `twdll.database` -> `twdll.domain`.
  2. Core steps (`cli`, `mcp`, `init`, `analyze`, `extract`) import only top-level `twdll._ghidra` facade (never `_ghidra.{runtime,profiles,analyze_passes,enrich_passes,extract_passes}`).
  3. `_ghidra.runtime` and `_ghidra.profiles` never import `*_passes`.
  4. Pass categories (`analyze_passes`, `enrich_passes`, `extract_passes`) are independent.
  5. Sibling modules in `twdll._ghidra.enrich_passes.*` are independent.
  6. Sibling modules in `twdll._ghidra.extract_passes.*` are independent.
  7. Only `twdll.database` may import `sqlite3`.
  8. Only `twdll._ghidra` may import `pyghidra` or `jpype`.
  9. Only `twdll.cli` may import `typer` or `rich`.
  10. Only `twdll.mcp` may import `mcp`.

---

## 3. `twdll analyze` (`Core + Profiles + Analyze Passes`)

### 3.1 Closed Core Lifecycle (`cli/src/twdll/analyze.py`)
1. Validate Ghidra + JDK via `require_ghidra_toolchain(ctx)` and resolve target binaries (defaults to all staged active binaries, `PE32` before `ELF64`).
2. Compute staged binary `SHA256` and check `_can_skip_target`: skips without starting a JVM when `<binary>.gpr`, `<binary>.rep/`, and `<binary>.meta.json` (`is_analyze_meta_valid` checking `binary` + `binary_sha256`) all match. Incomplete projects are removed and recreated.
3. Start JVM idempotently via `start_ghidra(ctx)` (sets `JAVA_HOME` & `JAVA_HOME_OVERRIDE`; `-Xmx4G` if host RAM `<= 16 GiB`, else `-Xmx8G`).
4. Stage project inside `ghidra_temp_dir(ctx.host_os)` (`/var/tmp` on Linux to avoid RAM-backed `/tmp` `tmpfs`; `%TEMP%` on Windows) because Ghidra's `ProjectLocator`/`NamingUtilities` rejects path segments starting with `.` (`.twdll`).
5. Run `analyze_and_save_project`: load via `pyghidra.program_loader().source(str(staged_path))` with `profile.loader_args`, apply `profile.analyzer_options` atomically, run `pyghidra.analyze(program, monitor=monitor)`, execute `ANALYZE_PASSES[arch]`, save `ProgramDB`, move `.gpr`/`.rep/` into `.twdll/analyze/`, and atomically write `<binary>.meta.json` (`binary`, `binary_sha256`, `analyzed_at`).

### 3.2 Declarative Analyzer Profiles (`_ghidra/profiles.py`) & Analyze Passes
- `ANALYZER_PROFILES[BinaryArch.ELF64]`:
  - `loader_args`: `(("-loader-includeOtherBlocks", "false"),)`
  - `analyzer_options` (10 disabled analyzers; `twdll-dwarf` + enrich passes supply ground truth and avoid Ghidra `DWARFAnalyzer` OOM/bugs): `DWARF`, `GCC Exception Handlers`, `Embedded Media`, `Call Convention ID`, `Demangler GNU.Apply Function Signatures`, `Demangler GNU.Apply Function Calling Conventions`, `Create Address Tables`, `Stack`, `Variadic Function Signature Override`, `Non-Returning Functions - Discovered`.
- `ANALYZER_PROFILES[BinaryArch.PE32]`: `loader_args=()`, `analyzer_options=()` (default PE32 analyzers).
- `ANALYZE_PASSES`: currently `()` for both `ELF64` and `PE32`.

---

## 4. `twdll extract` (`Core + Pre-Extract + Enrich Passes + Extract Passes`)

### 4.1 Closed Core Lifecycle (`cli/src/twdll/extract.py`)
1. Validate toolchain, target binaries, and `.twdll/analyze/` readiness (`_is_analyze_ready`).
2. Skip target if `not force` and `database.is_extract_db_complete(db_path, sha256)` (opening SQLite read-only via `f"{db_path.resolve().as_uri()}?mode=ro"` for cross-platform path safety) confirms `meta.completed == 'true'` and matching `binary_sha256`.
3. Initialize `<binary>.sqlite.staging` (`init_extract_staging_db`: `page_size=8192`, `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `CORE_EXTRACT_DDL` + optional `DWARF_EXTRACT_DDL`).
4. **Pre-Extract (`spec.has_dwarf`):** Resolve `twdll-dwarf` (`resolve_dwarf_exporter`: newest `mtime_ns` of `tools/twdll-dwarf/target/release/` vs `.twdll/init/tools/twdll-dwarf/`) and execute out-of-process Rust `gimli` + `object` + `libsqlite3` FFI populating all 12 `dwarf_*` tables in one transaction with `PRAGMA foreign_keys = ON`.
5. **Disposable Program Copy (`open_ghidra_program_copy`):** Copy `.gpr`/`.rep/` into `ghidra_temp_dir` (never mutates golden `.twdll/analyze/<binary>.gpr`; never hardlinks `.gbf`). On `has_dwarf`, fail fast if `count_function_dwarf_overlap == 0`.
6. **Enrich Passes (`ENRICH_PASSES[spec.arch]`):**
   - `BinaryArch.ELF64`: `(run_dwarf_types, run_dwarf_layouts, run_dwarf_signatures, run_dwarf_locals)` sharing materialized `(type_map, type_rows)` in `runtime._PROGRAM_DWARF_TYPES` (cleared on context exit) and serialized into `meta['dwarf_injection_report']`:
     - *Pass 1 (`dwarf_types.py`):* `/dwarf/...` shells, enum shells (sentinel filter), derived pointers/arrays/typedefs/`ptr_to_member` (16B subroutine vs 8B data), post-loop `subroutine` return-type patch.
     - *Pass 2 (`dwarf_layouts.py`):* primary & secondary `<Class>_vtbl` structs + stamping, topological union arms, pre-flattened struct members & bitfields, and `dwarf_globals` stamping.
     - *Pass 3 (`dwarf_signatures.py`):* static `noreturn` allowlist, un-thunk (`setThunkedFunction(None)`) before `CUSTOM_STORAGE` `updateFunction`, SysV register/stack params, `sret` vs MSB-first 2-register `Varnode` returns, `void *this` on `_ZThn*`/`_ZTvn*` adjusting thunks.
     - *Pass 4 (`dwarf_locals.py`):* non-overlapping negative `.eh_frame` CFA stack locals + inline call `PRE` comments only (zero CPU-register `LocalVariableImpl`).
   - `BinaryArch.PE32`: `()`.
7. **Extract Passes (`EXTRACT_PASSES[spec.arch]`):** `(run_core_tables, run_pseudocode)` on both `ELF64` and `PE32` via `ExtractStagingWriter`:
   - *`core_tables.py`:* extracts `sections`, `functions` (inside `writer.transaction()` so deferred forward-thunk FKs commit atomically), `symbols`, `strings`, `xrefs`.
   - *`pseudocode.py`:* bounded-window `ThreadPoolExecutor` (`recommended_worker_count`: `1` on `<= 16 GiB`, else `min((ram-12G)//3G, cpu//2, 8)`), `_CachedDecompileBridge` reflection skipping per-function `flushCache()`, `recycle_every=2000` (and on timeout/error), `timeout_seconds=30`, `retry_timeout_seconds=90`, `DecompileOptions.setMaxPayloadMBytes(>=512)`, `DecompileStatus.SKIPPED` on uninitialized memory blocks (`EXTERNAL`), `TaskMonitorAdapter` `SIGINT`/`KeyboardInterrupt` cancellation (cancelling all active monitors to abort in-flight native decompiler subprocesses immediately). Fails without promoting if `funcs_total > 0 and ok_cnt == 0`.
8. **Finalization (`finalize_extract_staging_db`):** Writes `meta` (`completed`, `binary`, `arch`, `pointer_size`, `binary_sha256`, `image_base`, `extracted_at`, optional `dwarf_injection_report`), runs `PRAGMA foreign_key_check` (`.fetchmany(5)`), builds `CORE_EXTRACT_INDEXES_DDL`, checkpoints WAL (`PRAGMA wal_checkpoint(TRUNCATE)`), switches `PRAGMA journal_mode = DELETE`, unlinks `-wal`/`-shm`, and atomically promotes via `Path.replace()`.

---

## 5. Pass Extension Contract

New analysis, enrichment, or extraction behavior must be added as an isolated 1-file pass slot registered in its category tuple:

- **Signatures:**
  - `AnalyzePass = Callable[[Any], PassStats]` (`_ghidra/analyze_passes/`)
  - `EnrichPass = Callable[[Any, Path], PassStats]` (`_ghidra/enrich_passes/`)
  - `ExtractPass(Protocol)`: `(program, writer, ctx, *, prefix="", on_progress=noop_progress) -> PassStats` (`_ghidra/extract_passes/`)
- **Mandatory Rules:**
  1. Wrap all `ProgramDB` mutations in an atomic `program.startTransaction(...)` / `program.endTransaction(tx_id, commit)` block.
  2. Collect telemetry with `runtime.StatsCollector` and return a frozen `PassStats(pass_name, counts, error_counts, sample_errors, duration_seconds)`.
  3. Zero cross-pass imports (enforced mechanically by `import-linter`).
  4. Add isolated unit tests in `cli/tests/` (using `cli/tests/fixtures/ghidra_fakes.py`).
  5. Pair every pass with a deterministic invariant rule in `tools/check_analyze.py` (`@analyze_rule`) or `tools/check_extract.py` (`@extract_rule`).

---

## 6. Canonical 19-Table `STRICT` SQLite Schema

Defined in `cli/src/twdll/database.py` (with lockstep 12-table DWARF parity in `tools/twdll-dwarf/src/db.rs`). Every table uses `STRICT`, boolean `CHECK (... IN (0, 1))` constraints (29 boolean columns), domain/enum/range `CHECK`s, and **24 `DEFERRABLE INITIALLY DEFERRED` foreign keys** verified with `PRAGMA foreign_keys = ON` and `PRAGMA foreign_key_check`.

### 6.1 Core Tables (`CORE_EXTRACT_DDL` — 7 Tables, 6 Secondary Indexes)

| Table | Primary Key | Key Columns, `CHECK`s & `DEFERRABLE` Foreign Keys |
| :--- | :--- | :--- |
| `meta` | `key` | `value TEXT NOT NULL` |
| `sections` | `section_id` | `name`, `start_address`, `end_address`, `byte_size >= 0`, `is_read`, `is_write`, `is_exec`, `is_initialized`, `end_address >= start_address` |
| `functions` | `address` | `end_address >= address`, `byte_size >= 0`, `name`, `namespace`, `signature`, `calling_convention`, `is_thunk`, `thunk_target_address -> functions(address)`, `is_noreturn`, `is_variadic`, `is_default_name` |
| `pseudocode` | `function_address` | `function_address -> functions(address)`, `status IN ('ok','timeout','error','skipped')`, `c_code`, `error_message`, `line_count >= 0`, `decompile_ms >= 0` |
| `symbols` | `symbol_id` | `address`, `name`, `namespace`, `kind IN ('function','data','label','external')`, `is_primary`, `is_external`, `external_library` |
| `strings` | `address` | `value`, `encoding IN ('ascii','utf8','utf16le','utf32le','unknown')`, `byte_length >= 0`, `section_name` |
| `xrefs` | `(from_address, to_address, ref_type)` | `ref_type IN ('call','jump','data_read','data_write','data_offset','other')`, `from_function_address -> functions(address)` |

Secondary indexes (`CORE_EXTRACT_INDEXES_DDL`): `idx_functions_name`, `idx_pseudocode_status`, `idx_symbols_address`, `idx_symbols_name`, `idx_xrefs_to_address`, `idx_xrefs_from_function`.

### 6.2 DWARF Tables (`DWARF_EXTRACT_DDL` — 12 Tables, 8 Indexes)

| Table | Primary Key | Key Columns, `CHECK`s & `DEFERRABLE` Foreign Keys |
| :--- | :--- | :--- |
| `dwarf_units` | `unit_id` | `name`, `comp_dir`, `producer`, `language` |
| `dwarf_types` | `type_id` | `kind` (14-value enum), `qualified_name`, `byte_size >= 0`, `target_type_id -> dwarf_types(type_id)`, `array_count >= 0`, `containing_type_id -> dwarf_types(type_id)`, `vtable_symbol`, `vtable_address`, `is_declaration`, `is_non_trivial_for_calls`, `is_stl_stub`, `is_referenced`, `abi_class` (7-value SysV enum) |
| `dwarf_members` | `member_id` | `parent_type_id -> dwarf_types(type_id)`, `ordinal >= 0`, `name`, `member_type_id -> dwarf_types(type_id)`, `byte_offset >= 0`, `byte_size >= 0`, `bit_offset`, `bit_size`, `is_artificial`, `is_flattened_base_member`, `is_layout_conflict` |
| `dwarf_inheritance` | `inheritance_id` | `derived_type_id -> dwarf_types(type_id)`, `base_type_id -> dwarf_types(type_id)`, `byte_offset`, `vbase_vtable_offset`, `is_virtual`, `is_empty_base`, `has_tail_padding_overlap` |
| `dwarf_vtable_entries` | `(class_type_id, slot_index)` | `class_type_id -> dwarf_types(type_id)`, `slot_index >= 0`, `method_name`, `linkage_name`, `function_id -> dwarf_functions(function_id)`, `target_address`, `is_pure_virtual` |
| `dwarf_secondary_vtables` | `(class_type_id, vtable_address, slot_index)` | `class_type_id -> dwarf_types(type_id)`, `offset_to_top`, `slot_index >= 0`, `target_address` |
| `dwarf_enumerators` | `(enum_type_id, ordinal)` | `enum_type_id -> dwarf_types(type_id)`, `ordinal >= 0`, `name`, `value` |
| `dwarf_functions` | `function_id` | `unit_id -> dwarf_units(unit_id)`, `address`, `byte_size >= 0`, `linkage_name`, `qualified_name`, `containing_type_id -> dwarf_types(type_id)`, `return_type_id -> dwarf_types(type_id)`, `vtable_slot_index >= 0`, `virtuality IN (0,1,2)`, `is_inline`, `is_declaration`, `is_variadic`, `has_object_pointer`, `is_sret`, `decl_file`, `decl_line` |
| `dwarf_parameters` | `(function_id, ordinal)` | `function_id -> dwarf_functions(function_id)`, `ordinal >= 0`, `name`, `type_id -> dwarf_types(type_id)`, `is_artificial`, `is_object_pointer`, `storage_kind IN ('none','register','stack','constant')`, `dwarf_reg`, `reg_name`, `stack_offset` |
| `dwarf_variables` | `variable_id` | `function_id -> dwarf_functions(function_id)`, `name`, `type_id -> dwarf_types(type_id)`, `range_index >= 0`, `start_address`, `end_address >= start_address`, `first_use_offset`, `storage_kind`, `reg_name`, `stack_offset`, `const_value` |
| `dwarf_inlines` | `inline_id` | `caller_function_id -> dwarf_functions(function_id)`, `callee_function_id -> dwarf_functions(function_id)`, `callee_name`, `start_address`, `end_address >= start_address`, `call_file`, `call_line` |
| `dwarf_globals` | `global_id` | `unit_id -> dwarf_units(unit_id)`, `address UNIQUE`, `linkage_name`, `qualified_name`, `type_id -> dwarf_types(type_id)`, `byte_size >= 0`, `is_static_member` |

---

## 7. Verification Gates & `SHA256` Drift Protocol

Developer gate runner (`./tools/check` -> `tools/check.py`):

| Command | Gate Slot | Checks |
| :--- | :--- | :--- |
| `./tools/check` (`all`) | `py` + `rust` | Full offline code gate (`cli/` + `tools/` + `tools/twdll-dwarf/`) |
| `./tools/check py` | `check.py` | `ruff format --check` (`cli`, `tools`), `ruff check` (`cli`, `tools`), `basedpyright` strict, `import-linter` (10 contracts), `pytest` |
| `./tools/check rust` | `check.py` | `cargo clippy --all-targets --offline -- -D warnings`, `cargo test --offline` |
| `./tools/check binaries [--report] [binary...]` | `check_binaries.py` | `pefile`/`pyelftools` header + `BINARY_SPECS[name].expected_sha256` check; `--report` emits deterministic JSON census |
| `./tools/check analyze [binary...]` | `check_analyze.py` | `@analyze_rule`: `project_meta_and_hash`, `ghidra_analyzed_and_coverage` (`ELF64` `.symtab` `STT_FUNC` + `PE32` `.reloc` `HIGHLOW` data->`.text`) |
| `./tools/check extract [binary_or_db...]` | `check_extract.py` | 7 `@extract_rule`s: `schema_strict_and_foreign_keys`, `extract_health`, `function_section_bounds`, `dwarf_completeness_and_injection`, `elf_vtable_physics`, `sysv_abi_consistency`, `struct_member_bounds` |

### `SHA256` Drift & Re-Verification Protocol
When `./tools/check binaries` reports a `SHA256` mismatch against `BINARY_SPECS[binary].expected_sha256`:
1. Run `./tools/check binaries --report` to emit the updated deterministic header, section, export, import, `.reloc`, and RTTI summary.
2. Update `expected_sha256` in `cli/src/twdll/domain.py` and update [docs/re/binaries.md](docs/re/binaries.md).
3. Rebuild `./twdll analyze <binary>` -> `./tools/check analyze <binary>` and `./twdll extract --force <binary>` -> `./tools/check extract <binary>` (`0` violations).
4. Mark any VA-specific claims in `docs/re/<binary>/<topic>.md` or `docs/plans/*.md` carrying the old `SHA256` as `ASSUMPTION / To settle` until re-verified against the updated `.sqlite`.
