# Production Ghidra `twdll extract` & Unified Full-Binary SQLite Quality Gate

*   **Author:** Bukowa
*   **Status:** Proposed
*   **Date:** 2026-11-27

--------------------------------------------------------------------------------

## Overview

`twdll` reverse-engineers stripped 32-bit Windows Warscape Total War binaries (`attila_windows_32`, `rome2_windows_32`, `tob_windows_32`) by anchoring them against the 64-bit Linux reference binary (`attila_linux_64`), which ships with full DWARF debug information (166,593 concrete DWARF functions / 168,849 Ghidra functions).

This design defines a three-part implementation to complete the Ghidra extraction stage of the CLI pipeline and run deterministic structural and syntactic quality checks across 100% of `attila_linux_64`:

1.  **Prerequisite bounded fix commit:** Land one isolated commit fixing the four already-diagnosed DWARF/ABI/vtable defects and the operator-precedence assertion bug in `tools/ghidra-audit/test_local_gates.py`, verified against existing audit gates (`cargo test`, `local_dwarf`, `local_golden`) before running a full extraction.
2.  **Production `twdll extract` (Ghidra backend):** Implement `cli/src/twdll/extract.py` and its supporting changes in `domain.py`, `database.py`, `cli.py`, `mcp.py`, `cli/src/twdll/_ghidra/`, and `cli/pyproject.toml` to produce one self-contained, backend-neutral SQLite database per `(decompiler, binary)` at `.twdll/extract/<decompiler>_<binary>.sqlite`.
3.  **Full extraction and lean zero-JVM SQLite quality gate:** Run a full extraction over 100% of `attila_linux_64` (target ~15–25 minutes on a 12-core/24-thread, 64 GiB Windows workstation while remaining runnable on 8–16 GiB hosts), then verify output quality with one standalone Python/SQLite gate in `tools/ghidra-audit/` + `pytest` that requires no JVM startup, enforces `tools/ghidra-audit/golden_set.json` assertions, and runs a SQL-backed full-binary anomaly census (target ~10–20s).

## The Problem

`twdll` has completed `init`, `analyze`, the Rust DWARF v4 exporter (`tools/twdll-dwarf/`), and the four-pass DWARF-to-Ghidra injection pipeline (`Pass 1–4`: type skeletons, struct/class layouts and vtables, function signatures and calling conventions, and local variables/globals; see [ghidra_64bit_quality_gateway_design.md](./ghidra_64bit_quality_gateway_design.md)), but it cannot yet extract a complete binary into its production SQLite database. That leaves four concrete problems:

1.  **No production extraction path exists:** `twdll extract` is not implemented. Modders and AI agents cannot query extracted functions, pseudocode, symbols, strings, sections, or cross-references (`xrefs`), and downstream `twdll sql` (Step 3C) and `twdll derive` have no input database to consume.
2.  **Ad-hoc audit scripts do not scale to 169k functions:** Current verification relies on single-threaded JSONL batch extraction (`tools/ghidra-audit/extract_batch.py`) and random LLM review batches. Scaling single-threaded extraction to 50k–169k functions takes hours, omits `xrefs`, produces throwaway files outside `.twdll/extract/`, and duplicates local Ghidra snapshots and DWARF databases.
3.  **Existing Ghidra runtime and SQLite staging code have known reliability hazards:**
    *   `cli/src/twdll/_ghidra/lifecycle.py` hardcodes `-Xmx8G` (which exhausts memory on 8–16 GiB hosts once native C++ `decompile` subprocesses allocate 0.5–2+ GiB each), is not idempotent if PyGhidra is already started, and uses a progress monitor whose cancellation hooks are no-ops, preventing `Ctrl-C` from killing in-flight native decompiler processes.
    *   Ghidra's `ParallelDecompiler` cannot be subclassed via `jpype.JProxy` (`DecompilerCallback<R>` is an abstract Java class, not an interface), buffers all `DecompileResults` in Java heap, and does not recycle native `decompile` child processes.
    *   `cli/src/twdll/database.py` does not verify `PRAGMA wal_checkpoint(TRUNCATE)` or `PRAGMA journal_mode = DELETE` before unlinking `-wal`/`-shm` files, and constructs read-only SQLite URIs with `file:{path.as_posix()}?mode=ro` instead of `as_uri()`, which breaks on paths containing spaces, `#`, `?`, or Windows drive letters.
4.  **Known DWARF/ABI/vtable bugs would pollute the first full extraction:** Running a full extraction before fixing the four already-diagnosed DWARF/ABI/vtable defects would cascade callee signature and vtable-offset errors into thousands of callers, making the first full-binary census noisy and forcing an immediate second extraction.

## Goals

*   **Clean prerequisite baseline:** Fix strictly the four already-diagnosed DWARF/ABI/vtable bugs and the `tools/ghidra-audit/test_local_gates.py` operator-precedence bug in one isolated commit verified by existing audit gates (`cargo test`, `local_dwarf`, `local_golden`).
*   **Bounded-memory production extraction:** Implement `twdll extract [binaries...] [--force] [--json]` (CLI and MCP) so JVM heap and worker concurrency scale to host RAM and CPU cores (from 8–16 GiB hosts up to 64 GiB workstations), with working `Ctrl-C` cancellation, periodic native decompiler recycling, live error/timeout visibility, and atomic database promotion.
*   **Backend-neutral SQLite contract:** Lock the core extracted schema (`meta`, `sections`, `functions`, `pseudocode`, `symbols`, `strings`, `xrefs`) plus conditional `DWARF_EXTRACT_DDL` for `has_dwarf=True` binaries, with strict `EXTERNAL:` / non-RAM address-space isolation, verified `image_base`, checked WAL checkpointing, `as_uri()` read-only URIs, and post-bulk index creation.
*   **Full-binary deterministic quality gate:** Extract 100% of `attila_linux_64` into `.twdll/extract/ghidra_attila_linux_64.sqlite` and run deterministic Golden Set, pass-budget (target `< 1s`), and SQL-backed full-binary syntactic/DWARF-structural anomaly checks (target `~10–20s`, zero JVM startup) reusing `tools/ghidra-audit/audit_common.py` helpers.
*   **Cross-platform architecture compliance:** Pass `ruff format`, `ruff check`, `basedpyright` (strict), `lint-imports` (`import-linter`), and offline Linux + Windows parametrized `pytest` suites without weakening any linter or typechecker rules.

## Non-Goals

*   Implementing `twdll sql` (`cli/src/twdll/query.py`) — scheduled for Step 3C immediately after `extract`.
*   Retiring legacy `tools/ghidra-audit/` prototype scripts and local caches in this change (deferred to a separate cleanup after the first full extraction is verified).
*   Building advanced multi-channel blast-radius analytics (statistical lift, vtable/inline weighting, `this->field_0xNN` interval-flattening proofs) before inspecting the first full-binary raw census.
*   Building a throwaway 50k JSONL dumper or running additional random LLM review batches on `attila_linux_64`.
*   Implementing mid-run `.sqlite.staging` crash-resume machinery (deferred until empirical runs show mid-run crash frequency justifies the complexity).
*   Persisting Ghidra-specific AST tables or columns (such as `ClangFieldToken`) in production `.sqlite`.
*   Automating `twdll-dwarf` distribution or local Cargo provisioning inside `.twdll/` (deferred to a dedicated packaging task).
*   Tuning 32-bit Windows PE extraction (`attila_windows_32`, `rome2_windows_32`, `tob_windows_32`), implementing the IDA 9.5 backend, implementing `twdll derive`, or modifying the frozen Stage 3 C++ SDK (`src/`, `CMakeLists.txt`, root `tests/`, LDoc `docs/`).
*   Adding `schema_version` keys, migration shims, FTS5 full-text indexes, or a new top-level CLI audit command.
*   Mutating `.twdll/analyze/*.{gpr,rep}` projects in place during extraction.

## Open Questions

*   **Empirical concurrency defaults:** Exact values for the worker cap (`W`), per-function decompile timeout (`30s` vs `60s`), and read mode (direct post-Pass-4 `ProgramDB` vs. immutable reopen) will be measured in the Phase 1 ~1,000-function benchmark on `attila_linux_64` (see §3).
*   **Empirical defect stop threshold:** Whether post-extraction defects justify a second full-binary re-extract will be decided from the first full sweep's census counts and top clusters rather than guessed in advance.

## Critical User Journeys (CUJs)

### CUJ 1: Modder or AI Agent Extracts `attila_linux_64` via CLI

*   **Given:** A workspace initialized with `twdll init` and analyzed with `twdll analyze attila_linux_64`, containing `.twdll/analyze/ghidra_attila_linux_64.gpr` and its `.meta.json` completion marker, plus a built `twdll-dwarf` Rust exporter binary (`tools/twdll-dwarf/`).
*   **When:** The user runs `./twdll extract attila_linux_64` (or `./twdll extract --json` for machine-readable output).
*   **Then:**
    1.  `twdll extract` removes any stale `.sqlite.staging` artifacts, runs `twdll-dwarf` to populate the 11 `dwarf_*` tables, opens a temporary copy of the immutable `.gpr` project, verifies function-address overlap with DWARF, applies Pass 1–4 DWARF injection, and extracts `sections`, `functions`, `symbols`, `strings`, `xrefs`, and `pseudocode` (recording `ok`, `timeout`, `error`, or `skipped` per function).
    2.  Progress updates on stderr display throughput (`funcs/s`), ETA, and live `ok`/`error`/`timeout` counts; under `--json`, Java stdout is redirected to stderr so stdout contains valid JSON.
    3.  Secondary indexes are built once, WAL is checkpointed and switched to `DELETE` mode with verified return codes, and `.sqlite.staging` is atomically promoted to `.twdll/extract/ghidra_attila_linux_64.sqlite` (unless `functions_total > 0` and `pseudocode_ok == 0`).
    4.  Running `./twdll extract attila_linux_64` a second time without `--force` skips work immediately when `meta` confirms `completed == 'true'`, matching `decompiler`, and matching `binary_sha256`; the promoted SQLite database is immediately queryable via `sqlite3` and `tools/ghidra-audit/verify_extract.py`.

### CUJ 2: AI Agent Triggers Extraction over MCP (`twdll mcp`)

*   **Given:** An MCP client connected to `twdll mcp` in an analyzed workspace.
*   **When:** The client invokes the `twdll_extract` tool with `binaries=["attila_linux_64"]` and `force=False`.
*   **Then:**
    1.  The MCP worker executes the CLI extraction command with `--json` (enabling Java stdout redirection) under a `7200s` timeout.
    2.  The tool returns a typed `ExtractResult` whose `ExtractTargetResult` entries include `binary`, `decompiler`, `db_path`, `skipped`, `duration_seconds`, `functions_total`, `pseudocode_ok`, `pseudocode_timeout`, `pseudocode_error`, and `pseudocode_skipped` matching the MCP `outputSchema`.

### CUJ 3: Interrupting Extraction Safely (`Ctrl-C`)

*   **Given:** A long-running `twdll extract attila_linux_64` run is actively decompiling functions across worker threads.
*   **When:** The user sends `SIGINT` (`Ctrl-C`).
*   **Then:**
    1.  Active worker cancellation monitors cancel in-flight native C++ `decompile` subprocesses without waiting for per-function timeouts, and unstarted futures are cancelled.
    2.  Every worker disposes its decompiler instance, temporary Ghidra project copies are removed, and no partial `.twdll/extract/ghidra_attila_linux_64.sqlite` is promoted (any leftover `.sqlite.staging` is removed on the next run).

### CUJ 4: Zero-JVM Full-Binary Quality & Regression Verification

*   **Given:** A completed `.twdll/extract/ghidra_attila_linux_64.sqlite` containing all 168,849 functions and `meta['dwarf_injection_report']`.
*   **When:** The developer runs `tools/ghidra-audit/verify_extract.py` (or `pytest tools/ghidra-audit/test_extract_gate.py -m local_extract`).
*   **Then:**
    1.  Golden Set assertions (`tools/ghidra-audit/golden_set.json`) and Pass 1–4 error budgets execute within the `< 1s` target with zero JVM startup.
    2.  The full-binary SQL-backed anomaly census completes within the `~10–20s` target, scanning 100% of `pseudocode` rows, filtering `DAT_*` to `.data`/`.bss` via `sections`, joining callers via indexed `xrefs`, and grouping top defect clusters using `tools/ghidra-audit/audit_common.py` helpers.
    3.  Default offline `uv run pytest` in `cli/` continues to pass in CI without requiring `.twdll/` or any copyrighted game binaries.

## Technical Plan (Architecture)

### 1. End-to-End Component & Data Flow

`twdll extract` follows the strict one-way module layers enforced by `import-linter` (distinct from the three test/audit gates in `tools/ghidra-audit/`): Layer 3 (`cli` -> `mcp`) -> Layer 2 step modules (`init | analyze | extract`) -> Layer 1 infrastructure siblings (`_ghidra | database`) -> Layer 0 (`domain`). Because `_ghidra` and `database` are isolated Layer 1 siblings, `twdll.extract` (Layer 2) coordinates both: `_ghidra` yields frozen `domain.py` row dataclasses via streaming iterators, and the main thread in `twdll.extract` commits them in ~500-row batches through an opaque staging writer in `twdll.database`.

```text
  twdll extract [binaries...] [--force] [--json]
         │                             ▲
         │ (CLI direct / MCP 7200s     │ ExtractResult
         │  --json worker subprocess)  │ (typed dataclass)
         ▼                             │
  ┌────────────────────────────────────────────────────────┐
  │  Layer 2: twdll.extract                                │
  │  1. Validate staged binary SHA-256 & analyze readiness │
  │  2. Wipe & init .sqlite.staging (page_size=8192, WAL)  │
  │     -> close Python conn -> run `twdll-dwarf`          │
  │  3. Open temp copy of immutable .gpr -> check overlap  │
  │     -> run Pass 1-4 (load -> pass -> del)              │
  │  4. Stream structural facts + bounded-window decompile │
  │  5. Build secondary indexes -> verify WAL -> replace() │
  └───────────────┬──────────────────────────┬─────────────┘
                  │                          │
                  ▼                          ▼
  ┌──────────────────────────────┐  ┌──────────────────────────────┐
  │ Layer 1: twdll._ghidra       │  │ Layer 1: twdll.database      │
  │ - Host-RAM-aware JVM (-Xmx)  │  │ - CORE_EXTRACT_DDL           │
  │ - Pass 1-4 DWARF injection   │  │ - DWARF_EXTRACT_DDL (cond.)  │
  │ - Streaming fact iterators   │  │ - CORE_EXTRACT_INDEXES_DDL   │
  │ - Bounded-window executor:   │  │ - ExtractStagingWriter       │
  │   * 1 DecompInterface/thread │  │   (~500-row batch commits)   │
  │   * TaskMonitorAdapter(True) │  │ - Checked wal_checkpoint +   │
  │   * Recycle every ~2k funcs  │  │   journal_mode=DELETE        │
  └──────────────┬───────────────┘  └──────────────▲───────────────┘
                 │   direct Iterator[PseudocodeRow] │
                 └─────── (~500-row commits) ───────┘
                                                   │
                                                   ▼
                   .twdll/extract/ghidra_attila_linux_64.sqlite (est. ~1.0-1.6 GB)
                                                   │
                 ┌─────────────────────────────────┴────────────────────────┐
                 ▼                                                          ▼
      sqlite3 / future twdll sql                      Zero-JVM Gate (tools/ghidra-audit/)
      (Step 3C)                                       - Golden Set + Pass budgets (< 1s est.)
                                                      - 100% SQL-backed Census (~10-20s est.)
```

### 2. Prerequisite DWARF, ABI & Vtable Defect Fixes

Before running the first 169k-function extraction, one isolated commit fixes strictly four already-diagnosed DWARF/ABI/vtable bugs plus one live test assertion bug, verified via Rust unit tests (`cargo test`) and local audit gates (`local_dwarf`, `local_golden`):

1.  **Stale `abi_class="memory"` on `<= 16B` trivial types (`tools/twdll-dwarf/`):** 244 `<= 16B` trivial types (`is_non_trivial_for_calls=0`) carry stale `abi_class="memory"`, affecting 42 returning functions (including all 9/9 Pass 3 signature-application errors, `sig_apply_err`) plus two iterator-by-value parameter functions. Fix the SysV AMD64 ABI classifier in `twdll-dwarf` so trivial `<= 16B` aggregates receive their accurate register class (`int`, `sse`, `int,int`, etc.) instead of `memory`.
2.  **Phantom register allocation for empty 1-byte C++ structs (`cli/src/twdll/_ghidra/dwarf_signatures.py`):** 638 functions accept empty 1-byte C++ tag structs or empty lambdas with `storage_kind="none"` (no DWARF location or register). Pass 3 currently allocates a fallback register for these parameters, shifting a subsequent real `RSI` parameter into the wrong register in 28 functions. Treat zero-member empty 1-byte structs with `storage_kind="none"` as phantom parameters so they consume no registers.
3.  **Adjusting thunks for `sret` functions (`tools/twdll-dwarf/` + `cli/src/twdll/_ghidra/dwarf_signatures.py`):** 78 `_ZThn*` / `_ZTvn*` adjusting thunks targeting `sret` functions have `return_type_id=None`, `is_sret=0`, and `param[0]=this` in `RSI`, omitting the hidden `RDI` `__return_storage_ptr__`. Propagate `is_sret` / hidden return pointer storage for `sret` adjusting thunks so `RDI` holds `__return_storage_ptr__` and `RSI` holds `this`.
4.  **Offset-to-top metadata leaking into `dwarf_vtable_entries` (`tools/twdll-dwarf/src/vtable.rs`):** 170 `dwarf_vtable_entries` rows have `function_id IS NULL` with raw offset-to-top values (166 negative offsets such as `-8`/`-128` and 4 small positive offsets `< 4096`), shifting downstream vtable slot indices invisibly to text/regex Golden Set assertions. Filter non-code offset-to-top and RTTI slots out of `dwarf_vtable_entries` during ELF `.symtab` / `_ZTV*` scanning.
5.  **Operator-precedence assertion bug (`tools/ghidra-audit/test_local_gates.py`):** The Pass 1 type-error budget `assert` binds `<=` only to the `else` branch of a conditional expression. Parenthesize the conditional expression so both branches are compared against the budget.

### 3. Ghidra Runtime, Concurrency, RAM Safety & Cancellation (`cli/src/twdll/_ghidra/`)

*   **Host-RAM-aware JVM startup (`lifecycle.py`):**
    *   Make `start_ghidra()` idempotent by checking `getattr(pyghidra, "started", None)` before launching.
    *   Detect total host RAM via stdlib only: parse `MemTotal` from `/proc/meminfo` on Linux and call `ctypes.windll.kernel32.GlobalMemoryStatusEx` on Windows (falling back to conservative `<= 16 GiB` defaults if detection fails).
    *   Set JVM heap to `-Xmx4G` (with `W=1`) on `<= 16 GiB` hosts and `-Xmx8G` (with benchmarked `W`) on `> 16 GiB` hosts, leaving headroom for native C++ `decompile` child processes.
    *   Reuse existing `ghidra_temp_dir(host_os)` (which places temporary `.gpr`/`.rep` copies in disk-backed `/var/tmp` on Linux—avoiding `/tmp` `tmpfs` RAM consumption—and the system temp directory on Windows, using a dot-free path required by Ghidra's project loader).
    *   When CLI `--json` mode is active, redirect `java.lang.System.out` to `java.lang.System.err` immediately after JVM startup so third-party Java/Ghidra stdout chatter cannot corrupt JSON output.
*   **Bounded-window worker pool & periodic recycling (`_ghidra/decompile.py`):**
    *   Replace Ghidra's `ParallelDecompiler` (whose `DecompilerCallback<R>` abstract class cannot be proxied via `jpype.JProxy` and whose pool buffers all ASTs without recycling native `decompile` processes) with a direct generator (`iter_pseudocode(...) -> Iterator[PseudocodeRow]`) backed by `ThreadPoolExecutor(max_workers=W)`.
    *   Submit only a bounded sliding window of futures (`2 * W`) at a time instead of queuing all 168,849 functions or adding a separate coordinator thread and `queue.Queue`. The main thread in `twdll.extract` iterates results directly, committing ~500-row locally sorted batches into `twdll.database` with zero producer-consumer queue deadlock surface.
    *   Each worker lazily initializes one `DecompInterface`, configures decompiler options, calls `openProgram(program)`, and pairs it with a real Java `ghidra.util.task.TaskMonitorAdapter(True)`. Because JPype releases the GIL during blocking IPC to native `decompile`, Python threads achieve multi-core parallelism.
    *   Every `~2,000` functions (or immediately after any timeout or exception), the worker calls `decomp.dispose()` and instantiates a fresh `DecompInterface` so native C++ RSS stays bounded. All workers dispose cleanly in `try / finally`.
    *   On `SIGINT` / `KeyboardInterrupt`, the generator cancels all registered `TaskMonitorAdapter` instances (aborting in-flight native `decompile` subprocesses without waiting for per-function timeouts) and shuts down the executor with `shutdown(wait=True, cancel_futures=True)`.
    *   Per-function `ERROR` and `TIMEOUT` outcomes are recorded in `pseudocode` and shown live on the stderr progress display so operators can inspect or retry them later. Only a total extraction failure (`functions_total > 0 and pseudocode_ok == 0`) blocks promotion to `completed = "true"`.
*   **Empirical 1,000-function concurrency benchmark (Phase 1):**
    *   Before locking final constants for worker cap `W`, per-function timeout (`30s` vs `60s`), and read mode (direct concurrent `DecompInterface` reads on the post-Pass-4 in-memory `ProgramDB` vs. saving once into `ghidra_temp_dir` and reopening via `getImmutableDomainObject`), run a ~1,000-function benchmark on `attila_linux_64` measuring wall-clock `funcs/s`, peak RSS (JVM + native `decompile` children), timeout rate, and thread-safety stability.

### 4. Backend-Neutral SQLite Schema & Staging Lifecycle (`domain.py`, `database.py`)

*   **DDL split (`database.py`):**
    *   `CORE_EXTRACT_DDL`: tables created for every `(decompiler, binary)` database (no secondary indexes yet).
    *   `CORE_EXTRACT_INDEXES_DDL`: secondary indexes built once inside `finalize_extract_staging_db()` right before WAL checkpointing.
    *   `DWARF_EXTRACT_DDL`: the 11 existing `dwarf_*` tables (`dwarf_units`, `dwarf_types`, `dwarf_members`, `dwarf_inheritance`, `dwarf_enum_values`, `dwarf_functions`, `dwarf_parameters`, `dwarf_locals`, `dwarf_vtable_entries`, `dwarf_inlines`, `dwarf_globals`), created only when `BINARY_SPECS[binary].has_dwarf` is `True` (replacing `arch == BinaryArch.ELF64` checks in `analyze.py` and `extract.py`).
*   **Core extracted tables (all addresses stored as non-negative integers within SQLite's signed 64-bit `INTEGER` range paired with `meta['image_base']`, zero `schema_version` key):**

| Table | Columns & Keys | Notes / Invariants |
| :--- | :--- | :--- |
| `meta` | `key TEXT PRIMARY KEY, value TEXT NOT NULL` | Required keys: `completed` (`"true"`), `decompiler`, `binary`, `arch`, `pointer_size`, `binary_sha256`, `image_base`, `extracted_at`. Optional `dwarf_injection_report` JSON on `has_dwarf=True` binaries. |
| `sections` | `section_id INTEGER PRIMARY KEY, name TEXT NOT NULL, start_address INTEGER NOT NULL, end_address INTEGER NOT NULL, byte_size INTEGER NOT NULL, is_read INTEGER NOT NULL, is_write INTEGER NOT NULL, is_exec INTEGER NOT NULL, is_initialized INTEGER NOT NULL` | Loaded, non-overlay memory blocks (`block.isLoaded() and not block.isOverlay() and block.getStart().isMemoryAddress()`). Drives `.rodata` vs `.data`/`.bss` filtering in the quality gate and `.rdata` vtable scanning in future `derive`. |
| `functions` | `address INTEGER PRIMARY KEY, end_address INTEGER NOT NULL, byte_size INTEGER NOT NULL, name TEXT NOT NULL, namespace TEXT NOT NULL, signature TEXT NOT NULL, calling_convention TEXT NOT NULL, is_thunk INTEGER NOT NULL, thunk_target_address INTEGER, is_noreturn INTEGER NOT NULL, is_variadic INTEGER NOT NULL, is_default_name INTEGER NOT NULL` | Narrow metadata table restricted to `addr.isMemoryAddress()`. PLT/IAT thunks are stored at their in-image VA with `is_thunk = 1`; `thunk_target_address` is `NULL` when the thunk target is outside RAM (`not target.isMemoryAddress()`, e.g. `EXTERNAL:`). |
| `pseudocode` | `function_address INTEGER PRIMARY KEY, status TEXT NOT NULL, c_code TEXT, error_message TEXT, line_count INTEGER NOT NULL, decompile_ms INTEGER NOT NULL` | Vertically split from `functions` so metadata scans avoid reading ~1 GB of C text. `status` uses closed `DecompileStatus` `StrEnum` (`ok \| timeout \| error \| skipped`); `c_code` is `NULL` on non-`ok`. Zero Ghidra AST columns. |
| `symbols` | `symbol_id INTEGER PRIMARY KEY, address INTEGER, name TEXT NOT NULL, namespace TEXT NOT NULL, kind TEXT NOT NULL, is_primary INTEGER NOT NULL, is_external INTEGER NOT NULL, external_library TEXT` | `kind` uses closed `SymbolKind` `StrEnum` (`function \| data \| label \| external`). RAM symbols require `addr.isMemoryAddress()`; `EXTERNAL:` imports are stored with `address = NULL`, `is_external = 1`, and `external_library`. |
| `strings` | `address INTEGER PRIMARY KEY, value TEXT NOT NULL, encoding TEXT NOT NULL, byte_length INTEGER NOT NULL, section_name TEXT` | `encoding` uses closed `StringEncoding` `StrEnum` (`ascii \| utf8 \| utf16le \| utf32le \| unknown`). Restricted to `addr.isMemoryAddress()`. |
| `xrefs` | `from_address INTEGER NOT NULL, to_address INTEGER NOT NULL, ref_type TEXT NOT NULL, from_function_address INTEGER, PRIMARY KEY (from_address, to_address, ref_type)` | `ref_type` uses closed `XrefKind` `StrEnum` (`call \| jump \| data_read \| data_write \| data_offset \| other`), excluding `FALL_THROUGH`. Strictly restricted to `ref.isMemoryReference()` with both `from_addr.isMemoryAddress()` and `to_addr.isMemoryAddress()`. `from_function_address` is pre-materialized via `fm.getFunctionContaining(from_addr)` for indexed caller joins without range scans. Deduplicated via `INSERT OR IGNORE`. |

*   **Post-bulk secondary indexes (`CORE_EXTRACT_INDEXES_DDL`):**
    *   `idx_functions_name ON functions (name)`
    *   `idx_pseudocode_status ON pseudocode (status)`
    *   `idx_symbols_address ON symbols (address)` and `idx_symbols_name ON symbols (name)`
    *   `idx_xrefs_to_address ON xrefs (to_address, ref_type)` and `idx_xrefs_from_function ON xrefs (from_function_address, ref_type)`
*   **`twdll-dwarf` handoff, address-space & `image_base` integrity:**
    *   `init_extract_staging_db(staging_path, *, include_dwarf: bool)` creates `.sqlite.staging` (`PRAGMA page_size = 8192` before DDL, `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = NORMAL`) and **closes** its Python connection before `extract.py` spawns `twdll-dwarf` (preventing `SQLITE_BUSY` across Python and Rust `libsqlite3`; `twdll-dwarf` preserves existing tables and pragmas).
    *   Read `image_base = int(program.getImageBase().getOffset())` directly from Ghidra.
    *   On `has_dwarf=True` binaries, immediately after opening the `.gpr` copy and **before** running Pass 1–4, verify non-zero overlap between Ghidra's memory function entrypoints and `dwarf_functions.address` via `database.count_function_dwarf_overlap(...)`; fail fast if overlap is zero.
*   **Staging lifecycle, WAL checkpoint verification & URI safety (`database.py`):**
    *   `ExtractStagingWriter` (context manager exported by `database.py`) keeps one SQLite connection open for ~500-row batch commits without exposing `sqlite3` to `twdll.extract`.
    *   `finalize_extract_staging_db(...)` writes all required `meta` keys, executes `CORE_EXTRACT_INDEXES_DDL`, commits, runs `PRAGMA wal_checkpoint(TRUNCATE)` and asserts `busy == 0`, runs `PRAGMA journal_mode = DELETE` and asserts the returned mode equals `"delete"`, closes the connection, unlinks `-wal`/`-shm`, and atomically promotes via `staging_path.replace(final_path)`.
    *   `is_extract_db_complete()` and `list_sqlite_tables()` build read-only URIs using `f"{db_path.resolve().as_uri()}?mode=ro"` so paths with spaces, `#`, `?`, or Windows drive letters work reliably.

### 5. CLI, MCP, Guardrails & Observability

*   **Domain models (`domain.py`):**
    *   Add `has_dwarf: bool = False` to `BinarySpec` (`True` only for `ATTILA_LINUX_64`).
    *   Add closed `StrEnum`s: `DecompileStatus`, `SymbolKind`, `StringEncoding`, `XrefKind`.
    *   Add high-volume `@dataclass(frozen=True, slots=True)` row types (`SectionRow`, `FunctionRow`, `PseudocodeRow`, `SymbolRow`, `StringRow`, `XrefRow`) and `ExtractMeta` (Ghidra-specific `DecompileOptions` stays inside `cli/src/twdll/_ghidra/decompile.py`).
    *   Add fields to `ExtractTargetResult` (omitting `slots=True` so `mcp` 2.x generates full `outputSchema`): `binary`, `decompiler`, `db_path`, `skipped`, `duration_seconds`, `functions_total`, `pseudocode_ok`, `pseudocode_timeout`, `pseudocode_error`, `pseudocode_skipped`.
    *   Update `resolve_dwarf_exporter()` missing-binary error message to include the exact build command (`cargo build --release --manifest-path tools/twdll-dwarf/Cargo.toml`).
    *   Lift shared read-only `.meta.json` / `.gpr` / `.rep` readiness validation out of `analyze.py` into `domain.py` (or `_ghidra/lifecycle.py`) so `analyze.py` and `extract.py` share one implementation without violating `import-linter` sibling isolation.
*   **CLI (`cli.py`):**
    *   Standardize `twdll extract [binaries...] [--force] [--json]` with positional binary arguments matching `twdll analyze` (updating `SPEC.md`).
    *   Enhance `_cli_progress` with throughput (`funcs/s`), ETA (`TimeRemainingColumn`), and live `ok`/`err`/`timeout` counts on stderr, and wrap operational errors (`FileNotFoundError`, `RuntimeError`, `ValueError`, `NotImplementedError`) into plain-text single-line stderr messages (`typer.echo(f"Error: {exc}", err=True)`) with exit code 1.
*   **MCP (`mcp.py`):**
    *   Add `twdll_extract(binaries: list[BinaryName] | None = None, force: bool = False) -> ExtractResult` reusing synchronous `_run_worker_json` with a `7200s` timeout and `--json` (so Java stdout redirection is active in the worker subprocess).
*   **Mechanical guardrails (`cli/pyproject.toml`):**
    *   Add `twdll.extract` to the `layers` contract (`twdll.init | twdll.analyze | twdll.extract`) and to all four `forbidden` contracts (`sqlite3`, `pyghidra`/`jpype`, `typer`/`rich`, `mcp`).
    *   Keep all functions within configured Ruff limits (`C901 <= 8`, `PLR0912 <= 8`, `PLR0913 <= 5`, `PLR0915 <= 30`) with zero `# noqa` or `# type: ignore`.

### 6. Lean Zero-JVM SQLite Quality & Regression Gate (`tools/ghidra-audit/` + `pytest`)

*   **Zero-JVM architecture:** Create a standalone verifier (`tools/ghidra-audit/verify_extract.py`) plus marker-gated `pytest` tests (`tools/ghidra-audit/test_extract_gate.py`, `@pytest.mark.local_extract`) that open `.twdll/extract/ghidra_attila_linux_64.sqlite` read-only via `as_uri()` (`sqlite3` only, zero JVM startup), keeping default offline `uv run pytest` in `cli/` green without `.twdll/`.
*   **Golden Set & Pass-Budget check (`--mode golden`, target `< 1s`):**
    *   Reads `meta['dwarf_injection_report']` and verifies Pass 1–4 error counts against `tools/ghidra-audit/golden_set.json` budgets.
    *   Queries `pseudocode` + `functions` for all 18+ pinned addresses in `golden_set.json` and runs all required/forbidden assertions.
*   **SQL-backed 100% Anomaly Census (`--mode census`, target `~10–20s`):**
    *   Streams all `pseudocode` + `functions` rows once in SQLite, counting syntactic/ABI anomalies (`in_R*`, `in_XMM*`, `extraout_*`, `unaff_*`, `(**(code **)(*`, `halt_baddata`, `/* WARNING: ... */`, `CONCAT*`/`SUB168`, `field_0x*`, non-`ok` `pseudocode.status`), and filters `DAT_*` references to `.data`/`.bss` ranges loaded from `sections`.
    *   Uses indexed SQL joins on `xrefs (to_address, ref_type = 'call')` to report caller counts for top anomalous callees and groups defect clusters by normalized template skeleton and namespace tier via existing `tools/ghidra-audit/audit_common.py` helpers (`normalize_template_skeleton`, `classify_namespace_tier`).
    *   Richer analytics (statistical lift, vtable/inline multi-channel blast-radius, `this->field_0xNN` padding interval proofs) are deferred until after reviewing the first full-binary census output.

## Alternatives Considered

### Alternative A: Extend Single-Threaded `tools/ghidra-audit/extract_batch.py` for a 50k JSONL Dump

*   **Pros:** Zero new CLI or SQLite writer code required before measuring 50k functions.
*   **Cons:** Single-threaded extraction takes multiple hours for 50k–169k functions, omits `xrefs` and `sections`, writes throwaway JSONL outside `.twdll/extract/`, and delivers no reusable production artifact for future `twdll sql` or `twdll derive`.
*   **Reason for Rejection:** Multi-hour runtime, missing `xrefs`/`sections`, and throwaway code outside the production pipeline.

### Alternative B: Run Additional Random LLM Review Batches on `attila_linux_64`

*   **Pros:** Uses the existing `extract_batch.py` -> `prescan.py` -> LLM worker loop without building new tooling.
*   **Cons:** Diminishing returns after 1,750 cumulative audited functions (~1% coverage); consumes LLM tokens on repeated patterns and cannot compute whole-binary anomaly counts or caller joins across 169k functions.
*   **Reason for Rejection:** Diminishing returns on small random samples; a full SQLite census is deterministic, covers 100% of the binary, and uses zero LLM tokens.

### Alternative C: Defer the 4 Already-Diagnosed DWARF/ABI/Vtable Bugs Until After the First 169k Extraction

*   **Pros:** Starts implementing `twdll extract` immediately without touching `tools/twdll-dwarf/` or `dwarf_signatures.py` first.
*   **Cons:** Known callee ABI and vtable-offset bugs cascade into thousands of callers (and Bug #4's vtable slot shifts are invisible to Golden Set text/regex assertions), polluting the first full-binary census and forcing a wasted second full extraction.
*   **Reason for Rejection:** Fixing the 4 bounded, already-diagnosed bugs first takes an estimated ~3 minutes to verify via local audit gates and avoids a noisy first census and immediate re-extract.

### Alternative D: Use Ghidra `ParallelDecompiler` with `jpype.JProxy` on `DecompilerCallback`

*   **Pros:** Reuses Ghidra's built-in parallel decompiler wrapper instead of managing a Python `ThreadPoolExecutor`.
*   **Cons:** In Ghidra 12.x, `DecompilerCallback<R>` is a Java abstract class rather than an interface, so `jpype.JProxy` cannot subclass it. Single-shot `ParallelDecompiler.decompileFunctions(...)` also buffers all 168,849 `DecompileResults`/ASTs in Java heap, and its `CachingPool` does not recycle bloated native C++ `decompile` child processes (0.5–2+ GiB RSS each).
*   **Reason for Rejection:** Incompatible with `jpype.JProxy`, unbounded Java heap buffering, and no periodic recycling of native `decompile` child processes.

### Alternative E: Implement Fingerprint-Validated Mid-Run `.sqlite.staging` Resume Now

*   **Pros:** Allows resuming a crashed extraction from the last committed function address without re-decompiling earlier functions.
*   **Cons:** Adds staging fingerprint validation, partial-table consistency logic, and resume state-machine branches while still paying the ~2–3 minute Pass 1–4 reload on the immutable `.gpr` project.
*   **Reason for Rejection:** Adds staging state-machine complexity before empirical runs show whether mid-run crashes occur frequently enough to justify resume support.

### Alternative F: Split `dwarf_*` Tables into `.twdll/extract/dwarf_attila_linux_64.sqlite` (via `ATTACH`)

*   **Pros:** Keeps `ghidra_attila_linux_64.sqlite` smaller by separating the 11 DWARF tables into their own SQLite file.
*   **Cons:** Breaks the 1-to-1 `.twdll/extract/<decompiler>_<binary>.sqlite` directory contract, requires manual `ATTACH` in external SQLite browsers and `tools/` scripts, and complicates future `twdll sql` and `twdll clean extract`.
*   **Reason for Rejection:** Keeping `DWARF_EXTRACT_DDL` inside `.twdll/extract/<decompiler>_attila_linux_64.sqlite` (gated by `BinarySpec.has_dwarf=True`) preserves the 1-to-1 layout, leaves 32-bit PE databases free of 11 empty tables, and satisfies `tools/twdll-dwarf/src/db.rs` directly.

### Alternative G: Persist Ghidra `ClangFieldToken` AST References in Production `.sqlite`

*   **Pros:** Enables deterministic padding-gap proofs for non-`this` local pointer expressions (e.g., `pObj->field_0x18`) during SQLite quality checks.
*   **Cons:** Leaks Ghidra-only C-AST internals into a backend-neutral SQLite schema that IDA 9.5 cannot populate, adds storage bloat, and does not improve decompiled pseudocode output.
*   **Reason for Rejection:** Violates backend-neutral schema design and adds storage bloat without improving decompiled pseudocode output.

### Alternative H: Keep Repeated `--binary NAME` Option on `twdll extract` (`SPEC.md:263`)

*   **Pros:** Matches the older placeholder table in `SPEC.md:263` without editing the spec.
*   **Cons:** Inconsistent with `twdll analyze [binaries...]`, which already uses positional binary arguments in both `cli.py` and `mcp.py`.
*   **Reason for Rejection:** Standardizing `twdll extract [binaries...] [--force] [--json]` keeps CLI and MCP arguments consistent with `twdll analyze`.

## Risks & Mitigations

| Risk / Limit | Impact | Mitigation |
| :--- | :--- | :--- |
| **8 GiB host memory pressure on `attila_linux_64`** | `-Xmx4G` (~4.5–5 GiB JVM RSS) + OS + 1 native `decompile` child (`0.5–2+ GiB`) can push 8 GiB hosts into swap on large functions. | Enforce `W=1` and `-Xmx4G` on `<= 16 GiB` hosts; recycle `DecompInterface` every ~2,000 functions and immediately on timeout/error; reuse disk-backed `ghidra_temp_dir` (`/var/tmp` on Linux) so `.rep` copies never consume RAM; test full-speed concurrency on 64 GiB Windows workstation. |
| **Concurrent `ProgramDB` read instability** | Multiple `DecompInterface` threads reading a mutated post-Pass-4 `ProgramDB` could race or throw Java exceptions. | Phase 1 1,000-function benchmark explicitly tests direct in-memory `ProgramDB` vs. saving once in `ghidra_temp_dir` and reopening via `getImmutableDomainObject` before locking the read mode. |
| **Disk space exhaustion during `--force` re-extract** | Temporary `.rep` copy (~1.5 GB) + `.sqlite.staging` + WAL (~1.6 GB) + existing `.sqlite` (~1.6 GB) peaks at ~4.5–5 GB. | Unlink stale `.sqlite.staging`, `-wal`, and `-shm` at startup; clean up temporary `.rep` copies in `finally`; document ~5 GB free disk requirement. |
| **Native `decompile` process hangs on `Ctrl-C`** | Orphan C++ `decompile` processes continue consuming CPU/RAM after interruption. | Bind each worker to a real `TaskMonitorAdapter(True)`, call `monitor.cancel()` on `KeyboardInterrupt`, use `shutdown(wait=True, cancel_futures=True)`, and dispose all `DecompInterface` instances in `finally`. |
| **MCP client idle timeout during 15–25 min run** | Some MCP clients abort silent tool calls after 60–300s even though the server worker timeout is `7200s`. | Document CLI (`./twdll extract`) as the primary interface for full 169k extraction; keep MCP synchronous (`_run_worker_json`) and defer async MCP progress notifications to Future Improvements. |
| **Proprietary game content in `.sqlite` / gate outputs** | `.twdll/extract/*.sqlite` contains ~1.6 GB of decompiled copyrighted C pseudocode that must never be committed. | Keep all `.sqlite` files under gitignored `.twdll/extract/`, never copy pseudocode into git-tracked reports, and keep offline `cli/tests/` 100% synthetic. |
| **`twdll-dwarf` binary missing or stale** | Extraction fails or exports outdated DWARF rows if `twdll-dwarf` is unbuilt or un-rebuilt after Phase 0. | Fail fast with the exact `cargo build --release --manifest-path tools/twdll-dwarf/Cargo.toml` command, and verify `cargo build --release` in Phase 0's exit gate. |

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Performance & Latency (Targets):**
    *   Full extraction of `attila_linux_64` (168,849 Ghidra functions) targets ~15–25 minutes on a 12-core/24-thread, 64 GiB workstation.
    *   Zero-JVM Golden Set + Pass 1–4 budget check targets `< 1s`; full-binary 100% SQL-backed census targets `~10–20s`.
    *   MCP `twdll_extract` worker timeout is `7200s` (2 hours) to accommodate slower hardware without server-side premature cancellation.
*   **Memory & Storage Economics:**
    *   JVM heap scales automatically (`-Xmx4G` + `W=1` on `<= 16 GiB` hosts; `-Xmx8G` + benchmarked `W` on `> 16 GiB` hosts); each worker recycles its `DecompInterface` every ~2,000 functions or on timeout/error.
    *   Estimated final `ghidra_attila_linux_64.sqlite` size is ~1.0–1.6 GB; `PRAGMA page_size = 8192`, locally sorted ~500-row batch commits, streaming structural fact iterators, and post-bulk index creation minimize write amplification, Python RAM spikes, and file fragmentation.
*   **Data Integrity & Safe Rollback:**
    *   `.twdll/analyze/*.{gpr,rep}` projects are never mutated in place (extraction operates on a temporary copy inside `ghidra_temp_dir`).
    *   `.sqlite.staging` is promoted atomically via `Path.replace()` only after `pseudocode_ok > 0` (when `functions_total > 0`), `meta['completed'] = 'true'`, `CORE_EXTRACT_INDEXES_DDL`, verified `PRAGMA wal_checkpoint(TRUNCATE)` (`busy == 0`), and verified `PRAGMA journal_mode = DELETE` (`"delete"`). Interrupted runs leave any previous completed `.sqlite` untouched and are removed on retry or via `twdll clean extract`.
*   **Cross-Platform Portability:**
    *   All path operations use `pathlib.Path`, read-only SQLite URIs use `Path.resolve().as_uri()`, host RAM detection supports both Linux (`/proc/meminfo`) and Windows (`ctypes` `GlobalMemoryStatusEx`), and unit tests parametrize across `[HostOS.LINUX, HostOS.WINDOWS]`.

--------------------------------------------------------------------------------

## Additional Resources

*   [SPEC.md](../../SPEC.md) — CLI architecture, module layer contracts, and closed command surface.
*   [AGENTS.md](../../AGENTS.md) — Project guardrails, pre-release zero-versioning rule, and Ruff/`import-linter` constraints.
*   [ghidra_64bit_quality_gateway_design.md](./ghidra_64bit_quality_gateway_design.md) — Prior design for Pass 1–4 DWARF injection and the 3-layer audit harness.

## Future Improvements

*   **`twdll sql` (`cli/src/twdll/query.py`, Step 3C):** Read-only SQL query CLI and MCP tool consuming `.twdll/extract/<decompiler>_<binary>.sqlite`.
*   **Legacy `tools/ghidra-audit/` cleanup:** Retire superseded JSONL batch/LLM scripts (`extract_batch.py`, `merge_findings.py`, `PROMPT_*.md`) and duplicate local caches once `.twdll/extract/ghidra_attila_linux_64.sqlite` is verified.
*   **Advanced census analytics (if needed after first census):** Statistical anomaly lift, multi-channel vtable/inline blast-radius scoring, and `this->field_0xNN` padding interval proofs.
*   **`twdll-dwarf` provisioning / packaging:** Prebuilt binaries or local Cargo provisioning inside `.twdll/` so modders do not need a system Rust toolchain.
*   **Async MCP progress notifications (`notifications/progress`):** Stream incremental progress over MCP if long-running MCP tool calls hit client idle timeouts.
*   **32-bit Windows PE extraction tuning & IDA 9.5 backend:** Reuse `CORE_EXTRACT_DDL` and `twdll.extract` orchestration for `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`, and IDAPython once `attila_linux_64` passes the quality gate.
*   **`twdll derive` cross-binary matching:** Consume `.twdll/extract/<decompiler>_<binary>.sqlite` to build `.twdll/derive/<decompiler>.sqlite`.
*   **Mid-run `.sqlite.staging` resume:** Revisit only if empirical extraction runs experience frequent crashes mid-decompilation.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Execution Sequence

| Phase | Scope | Exit Gate |
| :--- | :--- | :--- |
| **Phase 0: Prerequisite Bounded Fix Commit** | Items 1–5 (`tools/twdll-dwarf/`, `dwarf_signatures.py`, `test_ghidra_dwarf.py`, `test_local_gates.py`) | `cargo test`, `cargo build --release`, `uv run pytest` (offline), `local_dwarf`, and `local_golden` pass with 0 Pass 3 `sig_apply_err` on the 9 known cases |
| **Phase 1: Empirical Concurrency Benchmark** | 1,000-function benchmark on `attila_linux_64` (run via scratch script outside source tree) | Lock worker cap `W`, per-function timeout (`30s` vs `60s`), and in-memory `ProgramDB` vs `getImmutableDomainObject` read mode |
| **Phase 2: Production `twdll extract` Vertical Slice** | Items 6–19 (`domain.py`, `database.py`, `_ghidra/`, `analyze.py`, `extract.py`, `cli.py`, `mcp.py`, `cli/pyproject.toml`, `cli/tests/`, Phase-2 compatibility updates in `tools/ghidra-audit/`) | `ruff format --check`, `ruff check`, `basedpyright`, `lint-imports`, and offline Linux + Windows `pytest` pass with 0 warnings/errors |
| **Phase 3: Full Extraction & Lean Zero-JVM Gate** | Items 20–24 (`verify_extract.py`, `test_extract_gate.py`, `conftest.py`, `tools/ghidra-audit/README.md`, full `attila_linux_64` extract, sync `SPEC.md`/`AGENTS.md`) | Full `.twdll/extract/ghidra_attila_linux_64.sqlite` passes `--mode golden` (target `< 1s`) and `--mode census` (target `~10–20s`) |

### Phase 1 Benchmark Decision Rules

*   **Read mode selection:** Test direct concurrent `DecompInterface` reads on the post-Pass-4 in-memory `ProgramDB` first. Switch to `save()` into `ghidra_temp_dir` + reopen via `getImmutableDomainObject` if any Java thread-safety exception, `ConcurrentModificationException`, or corrupted pseudocode occurs across the 1,000-function run.
*   **Timeout selection:** Use `30s` if timeout rate on the 1,000-function sample is `< 1%` (and spot-checked timeouts are genuinely pathological functions); otherwise bump to `60s`.
*   **Baseline `recommended_worker_count(host_os, cpu_count, ram_bytes)` formula (used by offline unit tests and refined by Phase 1):**
    *   If `ram_bytes is None` or `ram_bytes <= 16 GiB`: return `1`.
    *   Otherwise: `ram_budget_workers = max(1, (ram_bytes - 12 GiB) // 3 GiB)` and `cpu_workers = max(1, (cpu_count or 2) // 2)`; return `min(ram_budget_workers, cpu_workers, MAX_DECOMPILE_WORKERS)` (initial `MAX_DECOMPILE_WORKERS = 8`, adjusted if Phase 1 shows diminishing returns or RSS pressure).

### Target Files to Create, Modify, and Delete

#### Phase 0 — Prerequisite Bounded Fix Commit

##### 1. `tools/twdll-dwarf/src/dwarf.rs` (Modify)
*   **Type / Scope:** Rust DWARF v4 parser, SysV AMD64 ABI classifier, and unit tests.
*   **Proposed Changes:**
    *   Fix `classify_sysv_abi_class` so after computing global `is_non_trivial_for_calls` (including base/member transitivity), any `<= 16B` aggregate with `is_non_trivial_for_calls == false` is re-classified from its flattened member eightbytes (`int`, `sse`, `int,int`, `sse,sse`, `int,sse`, `sse,int`) instead of retaining stale `"memory"` (resolving all 9/9 Pass 3 `sig_apply_err` cases and 2 iterator-by-value parameter functions).
    *   Detect `_ZThn*` / `_ZTvn*` adjusting thunks targeting `sret` functions by stripping the thunk prefix (`_ZThn<offset>_` / `_ZTvn<voffset>_n<offset>_` -> `_Z...`) to look up the target function's `is_sret` and `return_type_id` (falling back to `param[0].is_object_pointer && param[0].dwarf_reg == Some(4)` when the target symbol is absent), and propagate `is_sret = true` so the 78 affected thunks reserve `RDI` for `__return_storage_ptr__` and keep `this` in `RSI`.
    *   Add unit tests covering trivial `<= 16B` ABI classification and `sret` adjusting thunk propagation.

##### 2. `tools/twdll-dwarf/src/vtable.rs` (Modify)
*   **Type / Scope:** Rust ELF `.symtab` `_ZTV*` vtable scanner and unit tests.
*   **Proposed Changes:**
    *   Update `build_elf_vtable_index` to retain only vtable slot words whose 64-bit target value falls inside an executable ELF section (`SHF_EXECINSTR` address range) or resolves to a known `STT_FUNC` symbol (excluding two's-complement negative offset-to-top words, small positive offsets `< 4096`, and non-code `.rodata`/`.data.rel.ro` RTTI pointers), eliminating the 170 shifted `function_id IS NULL` rows in `dwarf_vtable_entries`.
    *   Add unit tests verifying that secondary-base offset-to-top and RTTI words are not emitted as vtable slots.

##### 3. `cli/src/twdll/_ghidra/dwarf_signatures.py` (Modify)
*   **Type / Scope:** Python Pass 3 Ghidra function signature and custom-storage injector.
*   **Proposed Changes:**
    *   Extend `DwarfSignatureInputs` with `empty_struct_type_ids: frozenset[int]` (populated from `dwarf_types` where `kind IN ('struct', 'class') AND byte_size = 1` and `type_id` has zero rows in `dwarf_members` and `dwarf_inheritance`, computed before `dwarf_members` is freed after Pass 2).
    *   Update `_is_phantom_param(pr, inputs)` (not `_alloc_param_storage`) to return `True` when `pr.storage_kind == "none"` and the unwrapped `type_id` is in `inputs.empty_struct_type_ids`, skipping register allocation so subsequent parameters (e.g., `RSI`) do not shift into wrong registers (fixing 638 functions / 28 shifted-register cases).
    *   Verify `_build_return_param` reserves `RDI` for `__return_storage_ptr__` on `_ZThn*` / `_ZTvn*` adjusting thunks marked `is_sret=True` while `_resolve_param_type_and_abi` places `void *this` in `RSI`.

##### 4. `cli/tests/test_ghidra_dwarf.py` (Modify)
*   **Type / Scope:** Offline Python unit tests for Pass 1–4 DWARF injection.
*   **Proposed Changes:**
    *   Add unit tests asserting that `_is_phantom_param` skips empty 1-byte `storage_kind="none"` structs without shifting subsequent parameters, and that `sret` adjusting thunks bind `RDI` to `__return_storage_ptr__` and `RSI` to `this`.

##### 5. `tools/ghidra-audit/test_local_gates.py` (Modify)
*   **Type / Scope:** Local audit gates (`local_dwarf` and `local_golden`).
*   **Proposed Changes:**
    *   Fix the operator-precedence bug at lines 182–187 by parenthesizing the conditional expression before `<= budgets["pass1_types"]["total"]`.
    *   Add `local_dwarf` SQLite invariant assertions confirming zero `<= 16B` trivial types with `abi_class = 'memory'`, zero offset-to-top values in `dwarf_vtable_entries`, and `is_sret = 1` on all `sret`-targeting `_ZThn*` / `_ZTvn*` adjusting thunks.

#### Phase 2 — Production `twdll extract` Vertical Slice

##### 6. `cli/src/twdll/domain.py` (Modify)
*   **Type / Scope:** Layer 0 stdlib-only domain enums, specs, paths, and dataclasses.
*   **Proposed Changes:**
    *   Add `has_dwarf: bool = False` to `BinarySpec` (set `has_dwarf=True` on `ATTILA_LINUX_64` only).
    *   Add closed `StrEnum`s:
        *   `DecompileStatus`: `OK = "ok"`, `TIMEOUT = "timeout"`, `ERROR = "error"`, `SKIPPED = "skipped"`.
        *   `SymbolKind`: `FUNCTION = "function"`, `DATA = "data"`, `LABEL = "label"`, `EXTERNAL = "external"`.
        *   `StringEncoding`: `ASCII = "ascii"`, `UTF8 = "utf8"`, `UTF16LE = "utf16le"`, `UTF32LE = "utf32le"`, `UNKNOWN = "unknown"`.
        *   `XrefKind`: `CALL = "call"`, `JUMP = "jump"`, `DATA_READ = "data_read"`, `DATA_WRITE = "data_write"`, `DATA_OFFSET = "data_offset"`, `OTHER = "other"`.
    *   Add high-volume `@dataclass(frozen=True, slots=True)` row types (omitting SQLite auto-increment `section_id` / `symbol_id`):
        *   `SectionRow(name: str, start_address: Address, end_address: Address, byte_size: int, is_read: bool, is_write: bool, is_exec: bool, is_initialized: bool)`
        *   `FunctionRow(address: Address, end_address: Address, byte_size: int, name: str, namespace: str, signature: str, calling_convention: str, is_thunk: bool, thunk_target_address: Address | None, is_noreturn: bool, is_variadic: bool, is_default_name: bool)`
        *   `PseudocodeRow(function_address: Address, status: DecompileStatus, c_code: str | None, error_message: str | None, line_count: int, decompile_ms: int)`
        *   `SymbolRow(address: Address | None, name: str, namespace: str, kind: SymbolKind, is_primary: bool, is_external: bool, external_library: str | None)`
        *   `StringRow(address: Address, value: str, encoding: StringEncoding, byte_length: int, section_name: str | None)`
        *   `XrefRow(from_address: Address, to_address: Address, ref_type: XrefKind, from_function_address: Address | None)`
    *   Add `@dataclass(frozen=True, slots=True)` `ExtractMeta(decompiler: Decompiler, binary: BinaryName, arch: BinaryArch, pointer_size: int, binary_sha256: str, image_base: Address, extracted_at: str, dwarf_injection_report: str | None = None)`.
    *   Add fields to `ExtractTargetResult` (omitting `slots=True` for MCP `outputSchema`, matching `AnalyzeTargetResult` field order): `binary: BinaryName`, `decompiler: Decompiler`, `db_path: Path`, `skipped: bool = False`, `duration_seconds: float = 0.0`, `functions_total: int = 0`, `pseudocode_ok: int = 0`, `pseudocode_timeout: int = 0`, `pseudocode_error: int = 0`, `pseudocode_skipped: int = 0`.
    *   Add read-only analyze-readiness helper `is_analyze_meta_valid(meta_path: Path, expected_sha256: str, decompiler: Decompiler) -> bool` (lifted from `analyze.py` so both `analyze.py` and `extract.py` share one source of truth).
    *   Update `resolve_dwarf_exporter()` missing-binary error message to include `cargo build --release --manifest-path tools/twdll-dwarf/Cargo.toml`.

##### 7. `cli/src/twdll/database.py` (Modify)
*   **Type / Scope:** Layer 1 centralized SQLite schema, writer, and read-only query module.
*   **Proposed Changes:**
    *   Split `EXTRACT_STAGING_DDL` into `CORE_EXTRACT_DDL` (`meta`, `sections`, `functions`, `pseudocode`, `symbols`, `strings`, `xrefs` with `PRIMARY KEY (from_address, to_address, ref_type)` on `xrefs`—without secondary indexes), `CORE_EXTRACT_INDEXES_DDL` (secondary indexes built at finalization), and `DWARF_EXTRACT_DDL` (the 11 `dwarf_*` tables).
    *   Update `init_extract_staging_db(staging_path: Path, *, include_dwarf: bool = False) -> None` to execute `PRAGMA page_size = 8192` before DDL, then `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = NORMAL`, apply `CORE_EXTRACT_DDL` and conditionally `DWARF_EXTRACT_DDL`, and close the connection before returning.
    *   Add opaque context-managed writer `class ExtractStagingWriter` (entered via `with database.ExtractStagingWriter(staging_path) as writer:`) exposing typed batch methods (so `twdll.extract` never imports `sqlite3`):
        *   `insert_sections_batch(rows: Sequence[SectionRow]) -> None`
        *   `insert_functions_batch(rows: Sequence[FunctionRow]) -> None`
        *   `insert_pseudocode_batch(rows: Sequence[PseudocodeRow]) -> None`
        *   `insert_symbols_batch(rows: Sequence[SymbolRow]) -> None`
        *   `insert_strings_batch(rows: Sequence[StringRow]) -> None`
        *   `insert_xrefs_batch(rows: Sequence[XrefRow]) -> None` (uses `INSERT OR IGNORE`)
    *   Add `count_function_dwarf_overlap(staging_path: Path, ghidra_addresses: Iterable[Address]) -> int` (and `load_empty_struct_type_ids(staging_path: Path) -> frozenset[int]` for Phase 0 Item 3).
    *   Update `finalize_extract_staging_db(staging_path: Path, final_path: Path, *, meta: ExtractMeta) -> None` to write all required `meta` keys (`completed`, `decompiler`, `binary`, `arch`, `pointer_size`, `binary_sha256`, `image_base`, `extracted_at`, and optional `dwarf_injection_report`), execute `CORE_EXTRACT_INDEXES_DDL`, commit, verify `PRAGMA wal_checkpoint(TRUNCATE)` returns `busy == 0`, verify `PRAGMA journal_mode = DELETE` returns `"delete"`, close the connection, unlink `-wal`/`-shm`, and atomically rename via `staging_path.replace(final_path)`.
    *   Update `is_extract_db_complete(db_path: Path, expected_sha256: str, *, expected_decompiler: Decompiler | None = None) -> bool` and `list_sqlite_tables()` to use `f"{db_path.resolve().as_uri()}?mode=ro"`.

##### 8. `cli/src/twdll/_ghidra/lifecycle.py` (Modify)
*   **Type / Scope:** Layer 1 internal PyGhidra/JVM lifecycle helper.
*   **Proposed Changes:**
    *   Add `detect_host_ram_bytes(host_os: HostOS) -> int | None` using stdlib only (`/proc/meminfo` on Linux; `ctypes.windll.kernel32.GlobalMemoryStatusEx` on Windows) and `recommended_jvm_xmx(host_os: HostOS) -> str` returning `"-Xmx4G"` for `<= 16 GiB` (or unknown) and `"-Xmx8G"` for `> 16 GiB`.
    *   Make `start_ghidra(ctx: WorkspaceContext) -> Path` idempotent via defensive lookup (`started_fn = getattr(pyg, "started", None); if callable(started_fn) and started_fn(): return ghidra_dir`), passing `recommended_jvm_xmx(ctx.host_os)` instead of hardcoded `"-Xmx8G"`.
    *   Add `redirect_java_stdout_to_stderr() -> None` to redirect `java.lang.System.out` to `java.lang.System.err` when CLI `--json` mode is active.
    *   Add `open_analyzed_program_copy(ctx: WorkspaceContext, binary: BinaryName, tmp_dir: Path)` context manager that copies `.twdll/analyze/ghidra_<binary>.{gpr,rep}` into dot-free `tmp_dir` (inside `ghidra_temp_dir(ctx.host_os)`) and yields `(project, program)` without mutating `.twdll/analyze/` (exposing `project` so Phase 1's optional `save() + getImmutableDomainObject` path works without API churn).

##### 9. `cli/src/twdll/_ghidra/extract_facts.py` (Create)
*   **Type / Scope:** Layer 1 Ghidra structural fact extractor (streaming `Iterator[Row]`, zero `sqlite3` imports).
*   **Proposed Changes:**
    *   Implement `read_image_base(program: Any) -> Address` using `Address(int(program.getImageBase().getOffset()))`.
    *   Implement `iter_function_entry_addresses(program: Any) -> Iterator[Address]` for the fast pre-Pass-1 overlap probe.
    *   Implement deterministic sorted-address streaming iterators:
        *   `iter_sections(program: Any) -> Iterator[SectionRow]`: filters `block.isLoaded() and not block.isOverlay() and block.getStart().isMemoryAddress()`.
        *   `iter_functions(program: Any) -> Iterator[FunctionRow]`: strictly `func.getEntryPoint().isMemoryAddress()`; `is_default_name = (func.getSymbol().getSource() == SourceType.DEFAULT)`; `calling_convention = func.getCallingConventionName()`; `thunk_target_address = Address(int(target.getOffset()))` only when `func.isThunk()` and `target is not None and target.isMemoryAddress()`, else `None`.
        *   `iter_symbols(program: Any) -> Iterator[SymbolRow]`: RAM symbols via `addr.isMemoryAddress()`; `EXTERNAL:` imports via `sym.isExternal()` with `address=None`, `is_external=True`, `external_library=sym.getParentNamespace().getName()`.
        *   `iter_strings(program: Any) -> Iterator[StringRow]`: iterates `DefinedDataIterator.definedStrings(program)` restricted to `addr.isMemoryAddress()`, mapping Ghidra string data type names (`TerminatedCString`/`StringDataType` -> `ASCII`, `UTF8` -> `UTF8`, `UnicodeDataType`/`TerminatedUnicode` -> `UTF16LE`, `Unicode32`/`TerminatedUnicode32` -> `UTF32LE`, fallback `UNKNOWN`).
        *   `iter_xrefs(program: Any) -> Iterator[XrefRow]`: iterates `ReferenceManager` strictly where `ref.isMemoryReference()`, `ref.getFromAddress().isMemoryAddress()`, and `ref.getToAddress().isMemoryAddress()`, excluding `RefType.FALL_THROUGH`, mapping `isCall()` -> `CALL`, `isJump()` -> `JUMP`, `isWrite()` -> `DATA_WRITE`, `isRead()` -> `DATA_READ`, `isData()` -> `DATA_OFFSET`, fallback `OTHER`, and pre-materializing `from_function_address` via `fm.getFunctionContaining(from_addr)`.

##### 10. `cli/src/twdll/_ghidra/decompile.py` (Create)
*   **Type / Scope:** Layer 1 concurrent Ghidra decompilation pool with bounded-window streaming and clean cancellation.
*   **Proposed Changes:**
    *   Define `@dataclass(frozen=True, slots=True)` `DecompileOptions(workers: int, timeout_seconds: int = 30, recycle_every: int = 2000, use_immutable_reopen: bool = False)` inside `_ghidra/decompile.py` (keeping Ghidra-internal knobs out of Layer 0 `domain.py`).
    *   Implement `recommended_worker_count(host_os: HostOS, cpu_count: int | None = None, ram_bytes: int | None = None) -> int` using the Phase 1 baseline formula.
    *   Implement `iter_pseudocode(program: Any, project: Any, options: DecompileOptions, *, cancel_event: threading.Event | None = None) -> Iterator[PseudocodeRow]`:
        *   Submits a bounded sliding window of `2 * options.workers` futures at a time to `ThreadPoolExecutor(max_workers=options.workers)` over sorted memory-address functions, yielding completed `PseudocodeRow`s directly to the caller (zero coordinator thread, zero `queue.Queue`).
        *   Each worker owns one thread-local `DecompInterface` + real Java `ghidra.util.task.TaskMonitorAdapter(True)` registered in a thread-safe set.
        *   Recycles (`dispose()` + recreate) each worker's `DecompInterface` every `options.recycle_every` functions or immediately after any timeout/error, with `try / finally: dispose()`.
        *   On `KeyboardInterrupt` or `cancel_event.is_set()`, calls `monitor.cancel()` on all registered monitors and exits the executor with `shutdown(wait=True, cancel_futures=True)`.
        *   Implements the Phase 1 benchmark-selected read mode (direct post-Pass-4 `ProgramDB` vs. saved-in-`tmp_dir` `getImmutableDomainObject`).

##### 11. `cli/src/twdll/_ghidra/__init__.py` (Modify)
*   **Type / Scope:** Layer 1 internal package public re-exports.
*   **Proposed Changes:**
    *   Export `DecompileOptions`, `detect_host_ram_bytes`, `recommended_jvm_xmx`, `redirect_java_stdout_to_stderr`, `open_analyzed_program_copy`, `read_image_base`, `iter_function_entry_addresses`, `iter_sections`, `iter_functions`, `iter_symbols`, `iter_strings`, `iter_xrefs`, `recommended_worker_count`, and `iter_pseudocode`.

##### 12. `cli/src/twdll/analyze.py` (Modify)
*   **Type / Scope:** Layer 2 analysis step.
*   **Proposed Changes:**
    *   Replace `BINARY_SPECS[binary].arch == BinaryArch.ELF64` with `BINARY_SPECS[binary].has_dwarf` when deciding whether to disable Ghidra's built-in DWARF analyzer.
    *   Reuse `domain.is_analyze_meta_valid(...)` instead of keeping a private copy in `analyze.py`.

##### 13. `cli/src/twdll/extract.py` (Create)
*   **Type / Scope:** Layer 2 production extraction step entrypoint (`twdll.extract.extract`).
*   **Proposed Changes:**
    *   Implement `extract(ctx: WorkspaceContext, binaries: tuple[BinaryName, ...] = (), *, force: bool = False, on_progress: ProgressCallback = noop_progress, redirect_java_stdout: bool = False) -> ExtractResult`.
    *   Validate `ctx.decompiler` via exhaustive `match / case` (`IDA` raises `NotImplementedError`).
    *   Target resolution: when `binaries` is non-empty, validate each requested binary has valid `.gpr`/`.rep`/`.meta.json` via `domain.is_analyze_meta_valid` (raising `FileNotFoundError` naming the missing binary and `twdll analyze` if unanalyzed); when `binaries` is empty, auto-select all analyzed binaries in `BinaryName` declaration order (raising `FileNotFoundError` if none are analyzed).
    *   Skip targets where `not force and database.is_extract_db_complete(db_path, sha256, expected_decompiler=ctx.decompiler)`.
    *   Before processing the first non-skipped target, call `_ghidra.start_ghidra(ctx)` and (when `redirect_java_stdout=True`) `_ghidra.redirect_java_stdout_to_stderr()`.
    *   For each non-skipped target:
        1.  Initialize `.sqlite.staging` via `database.init_extract_staging_db(staging_path, include_dwarf=spec.has_dwarf)` (connection closed on return).
        2.  If `spec.has_dwarf`: resolve `twdll-dwarf` via `domain.resolve_dwarf_exporter(ctx)` and run `[str(exporter), "--binary", str(staged_binary), "--output", str(staging_path)]`.
        3.  Open a temporary copy of `.gpr`/`.rep` via `_ghidra.open_analyzed_program_copy(ctx, binary, tmp_dir)` yielding `(project, program)`.
        4.  If `spec.has_dwarf`: run fast pre-Pass-1 overlap check via `database.count_function_dwarf_overlap(staging_path, _ghidra.iter_function_entry_addresses(program))`, failing fast with `RuntimeError` if overlap is zero; then run Pass 1–4 sequentially (`load -> pass -> del` per pass to bound RAM) and serialize `DwarfInjectionReport` JSON for `meta`.
        5.  Open `with database.ExtractStagingWriter(staging_path) as writer:` and stream `iter_sections`, `iter_functions`, `iter_symbols`, `iter_strings`, and `iter_xrefs` in ~500-row batches.
        6.  Iterate `_ghidra.iter_pseudocode(program, project, options)` directly on the main thread, buffering ~500 rows sorted locally by `function_address` per `writer.insert_pseudocode_batch(...)` commit, and emitting `ProgressEvent` updates including live `ok`/`error`/`timeout` counts.
        7.  Verify `not (functions_total > 0 and pseudocode_ok == 0)` (raising `RuntimeError` without promoting if 100% of functions failed), then call `database.finalize_extract_staging_db(staging_path, final_path, meta=...)`.
        8.  Return `ExtractTargetResult` with populated counts (`functions_total`, `pseudocode_ok`, `pseudocode_timeout`, `pseudocode_error`, `pseudocode_skipped`).

##### 14. `cli/src/twdll/cli.py` (Modify)
*   **Type / Scope:** Layer 3 Typer CLI commands and Rich progress/output formatting.
*   **Proposed Changes:**
    *   Add `@app.command("extract")` accepting `binaries: list[BinaryName] | None = None`, `--force`, and `--json`, delegating to `twdll.extract.extract(...)` with `redirect_java_stdout=json_output`.
    *   Extract a small Rich `ProgressColumn` helper (keeping `_cli_progress` within `PLR0915 <= 30` / `C901 <= 8`) to display throughput (`funcs/s`), ETA (`TimeRemainingColumn`), and live `ok`/`err`/`timeout` counters on stderr.
    *   Wrap operational errors (`FileNotFoundError`, `RuntimeError`, `ValueError`, `NotImplementedError`) in `analyze` and `extract` commands using plain-text `typer.echo(f"Error: {exc}", err=True); raise typer.Exit(code=1)` (keeping MCP worker stderr free of ANSI escape codes).

##### 15. `cli/src/twdll/mcp.py` (Modify)
*   **Type / Scope:** Layer 3 MCP stdio server adapter.
*   **Proposed Changes:**
    *   Add `_EXTRACT_WORKER_TIMEOUT_SECONDS = 7200.0`, `_parse_extract_result(payload: dict[str, object]) -> ExtractResult`, and `@server.tool(structured_output=True) def twdll_extract(binaries: list[BinaryName] | None = None, force: bool = False) -> ExtractResult` forwarding positional binary args, `--force`, and `--json` to `_run_worker_json(..., timeout_seconds=_EXTRACT_WORKER_TIMEOUT_SECONDS)`.

##### 16. `cli/pyproject.toml` (Modify)
*   **Type / Scope:** Packaging, Ruff, BasedPyright, and `import-linter` configuration.
*   **Proposed Changes:**
    *   Add `twdll.extract` to `layers` (`twdll.init | twdll.analyze | twdll.extract`) and to all four `forbidden` `import-linter` contracts (`sqlite3`, `pyghidra`/`jpype`, `typer`/`rich`, `mcp`).
    *   Remove the stale `"twdll.domain.load_config"` rule from `[tool.ruff.lint.flake8-tidy-imports.banned-api]`.

##### 17. `tools/ghidra-audit/audit_common.py`, `tools/ghidra-audit/test_audit_harness.py`, `tools/ghidra-audit/extract_batch.py` (Modify — Phase 2 Compatibility)
*   **Type / Scope:** Existing audit callers of `database.py` staging helpers.
*   **Proposed Changes:**
    *   Update `init_extract_staging_db(...)` calls to pass `include_dwarf=True` and `finalize_extract_staging_db(...)` calls to pass `meta=ExtractMeta(...)` so `local_dwarf`, `local_golden`, and `test_audit_harness.py` remain green through Phase 2.

##### 18. `cli/tests/` (`test_domain.py`, `test_database.py`, `test_analyze.py`, `test_mcp.py` Modify; `test_extract.py` Create)
*   **Type / Scope:** Offline cross-platform unit and integration tests (Linux + Windows parametrized).
*   **Proposed Changes:**
    *   `test_domain.py`: Verify `BinarySpec.has_dwarf`, new `StrEnum`s, `ExtractTargetResult` serialization (including `decompiler` and `pseudocode_skipped`), `is_analyze_meta_valid`, and `resolve_dwarf_exporter()` build-command guidance.
    *   `test_database.py`: Verify `CORE_EXTRACT_DDL` vs `DWARF_EXTRACT_DDL`, `PRAGMA page_size = 8192`, `ExtractStagingWriter` batched inserts for all 6 fact tables (including `xrefs` deduplication via `INSERT OR IGNORE`), `count_function_dwarf_overlap`, post-bulk index creation, checked WAL checkpoint + `journal_mode = DELETE` error handling, and `as_uri()` paths with spaces/`#`/`?` across Linux and Windows.
    *   `test_analyze.py`: Add `"started"` to `_install_fake_pyghidra`, verify `start_ghidra()` idempotency and RAM-aware `-Xmx` selection, and assert single-line stderr exit-code-1 handling on operational errors in `twdll analyze`.
    *   `test_mcp.py`: Update tool set assertion to include `twdll_extract`, verify `inputSchema`/`outputSchema` for `ExtractResult`, and verify `7200s` timeout and `--force` / `--json` worker command assembly.
    *   `test_extract.py` (Create): Verify `extract.extract()` with mocked `_ghidra` + real SQLite staging/promotion across `[HostOS.LINUX, HostOS.WINDOWS]`, `--force` vs idempotent skip, `binaries=()` auto-selection of analyzed targets, `has_dwarf=True` vs `has_dwarf=False` table sets, pre-Pass-1 zero-overlap fail-fast check, 100%-error promotion guard (`pseudocode_ok == 0`), `KeyboardInterrupt` cancellation leaving no promoted `.sqlite`, and CLI `twdll extract --json` output + exit-code-1 error handling.

#### Phase 3 — Full Extraction & Lean Zero-JVM Quality Gate

##### 19. `tools/ghidra-audit/verify_extract.py` (Create)
*   **Type / Scope:** Standalone zero-JVM Python/SQLite quality and regression gate CLI.
*   **Proposed Changes:**
    *   CLI flags: `--db PATH` (default `.twdll/extract/ghidra_attila_linux_64.sqlite`), `--golden PATH` (default `tools/ghidra-audit/golden_set.json`), `--mode golden|census` (required), `--top N` (default `20`), `--json` (optional machine-readable report). Exit code `0` on pass, `1` on assertion/budget failure.
    *   Open `--db` read-only via `as_uri()` (`sqlite3` only, zero JVM).
    *   `--mode golden` (target `< 1s`): Validate `meta['dwarf_injection_report']` against `golden_set.json` Pass 1–4 budgets and run all pinned function required/forbidden assertions against `pseudocode` + `functions`.
    *   `--mode census` (target `~10–20s`):
        *   Stream all `pseudocode` + `functions` rows once, counting `pseudocode.status` totals (`ok`, `timeout`, `error`, `skipped`) and syntactic/ABI anomalies (`in_R*`, `in_XMM*`, `extraout_*`, `unaff_*`, `(**(code **)(*`, `halt_baddata`, `/* WARNING: ... */`, `CONCAT*`/`SUB168`, `field_0x*`).
        *   Load `.data`/`.bss` ranges from `sections` to filter `DAT_*` hits (excluding `.rodata` float/SIMD constants).
        *   Query indexed `xrefs (to_address, ref_type = 'call')` for caller counts on top anomalous callees.
        *   Group top-`N` defect clusters using existing `tools/ghidra-audit/audit_common.py` helpers (`normalize_template_skeleton`, `classify_namespace_tier`).

##### 20. `tools/ghidra-audit/test_extract_gate.py` (Create)
*   **Type / Scope:** Local marker-gated `pytest` wrapper (`@pytest.mark.local_extract`).
*   **Proposed Changes:**
    *   Execute `verify_extract.py` golden and census checks against `.twdll/extract/ghidra_attila_linux_64.sqlite` when explicitly invoked (`pytest tools/ghidra-audit/test_extract_gate.py -m local_extract`), excluded from default offline `cli/tests/` CI runs.

##### 21. `tools/ghidra-audit/conftest.py` (Modify)
*   **Type / Scope:** Local `pytest` marker registration.
*   **Proposed Changes:**
    *   Register `"local_extract: local zero-JVM SQLite extraction quality gate"` in `pytest_configure` so `-m local_extract` passes under `--strict-markers`.

##### 22. `tools/ghidra-audit/README.md` (Modify)
*   **Type / Scope:** Audit tooling documentation.
*   **Proposed Changes:**
    *   Document `twdll extract attila_linux_64` + `verify_extract.py` (`--mode golden` / `--mode census`) + `-m local_extract` commands, and record the first full-binary census baseline.

##### 23. `SPEC.md` and `AGENTS.md` (Modify)
*   **Type / Scope:** Project specification and agent rules synchronization.
*   **Proposed Changes:**
    *   Update `SPEC.md` (`§6.2` line 225 and `§7` line 263) to reflect positional `twdll extract [binaries...] [--force] [--json]`, the `cli/src/twdll/_ghidra/` package layout, configured Ruff limits (`PLR0913 <= 5`, `PLR0915 <= 30`), and the locked core extracted schema.
    *   Reconcile `AGENTS.md` drift regarding `_ghidra/`, configured Ruff limits, and current `sql`/`derive`/`search`/`show` implementation state.

### Verification Plan

*   **Rust Build & Tests (Phase 0):**
    *   `cargo test --manifest-path tools/twdll-dwarf/Cargo.toml`
    *   `cargo build --release --manifest-path tools/twdll-dwarf/Cargo.toml`
*   **Python Formatting, Linting, Typechecking & Layer Contracts (Phases 0 & 2):**
    *   `uv run --directory cli ruff format --check`
    *   `uv run --directory cli ruff check`
    *   `uv run --directory cli basedpyright`
    *   `uv run --directory cli lint-imports`
*   **Offline Cross-Platform Unit & Integration Tests (Phases 0 & 2):**
    *   `uv run --directory cli pytest` (must pass with zero `.twdll/` dependencies across Linux and Windows parametrized test cases)
*   **Local Prerequisite Audit Gates (Phase 0):**
    *   `.twdll/uv/venv/bin/pytest tools/ghidra-audit/test_local_gates.py -m local_dwarf`
    *   `.twdll/uv/venv/bin/pytest tools/ghidra-audit/test_local_gates.py -m local_golden`
*   **Full-Binary Extraction & Zero-JVM SQLite Gate (Phase 3):**
    *   `./twdll extract attila_linux_64`
    *   `.twdll/uv/venv/bin/python tools/ghidra-audit/verify_extract.py --mode golden` (target `< 1s`)
    *   `.twdll/uv/venv/bin/python tools/ghidra-audit/verify_extract.py --mode census` (target `~10–20s`)
    *   `.twdll/uv/venv/bin/pytest tools/ghidra-audit/test_extract_gate.py -m local_extract`

--------------------------------------------------------------------------------

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
