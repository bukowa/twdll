# Windows 32-bit Static Analyze and Extract Pipeline

* **Author:** Bukowa
* **Status:** Implemented
* **Date:** 2026-12-07

--------------------------------------------------------------------------------

## Overview

`twdll` builds verified SQLite Knowledge Bases for Warscape Total War engine binaries to power a future modding SDK and script extender (`src/`). The 64-bit Linux build (`attila_linux_64`) is already complete because it shipped with DWARF debug information (function names, struct layouts, enums, and virtual tables). Players on Windows run three 32-bit engine DLLs — `attila_windows_32`, `rome2_windows_32`, and `tob_windows_32` — that shipped stripped of debug symbols, source types, and over 99% of C++ class metadata.

Before downstream milestones can match stripped Windows functions against Linux DWARF symbols ([derive.md](../plans/derive.md)) or query databases via `twdll sql` ([PLAN.md](../../PLAN.md) `[C1]`), `twdll` must produce verified single-binary Ghidra projects (`.twdll/analyze/<binary>.gpr`) and SQLite databases (`.twdll/extract/<binary>.sqlite`) for all three Windows targets. The existing CLI has four user-facing stages: `twdll analyze` imports and analyzes a binary in Ghidra, `twdll extract` exports structural tables and decompiled C pseudocode to SQLite, `twdll open` launches the Ghidra GUI on a project, and `./tools/check` enforces deterministic verification rules. Heavy analysis and extraction run on the configured remote compute host (`./tools/remote`, see [remote.md](../../.agents/rules/remote.md)), while fast checks run locally.

This design extends `twdll analyze`, `twdll extract`, and `./tools/check` to `attila_windows_32` (pilot), `rome2_windows_32`, and `tob_windows_32` using byte-verified single-binary facts. Because zero Ghidra 12.2 baselines have run on Windows PE32 yet, **Steps 0–2 are locked for immediate implementation**, while **Steps 3–4 are defined as post-baseline architectural contracts** whose exact pass logic and additive SQLite table definitions will be finalized after Step 2 measures actual Ghidra 12.2 output.

## The Problem

Four concrete gaps block extending `twdll` from `attila_linux_64` to the three 32-bit Windows DLLs:

1. **Missing debug and unwind metadata:** All three DLLs were built with MSVC 2019 (Linker 14.21) with no `.pdb` debug files, no 32-bit `.pdata` function table, zero SafeSEH handlers, zero TLS startup callbacks, and C++ Run-Time Type Information (`RTTI`, `/GR-`) present for only `92` classes in Attila and Rome II and `15` in Thrones of Britannia ([binaries.md](../re/binaries.md)). Default Ghidra analyzers on stripped x86-32 PE32 binaries risk missing relocated functions, mis-recovering `switch` jump tables, or creating invalid functions via pattern-matching analyzers (`Function Start Search`). At the same time, each DLL contains `482,184` to `492,991` compiler-generated 32-bit relocation entries (`.reloc` `IMAGE_REL_BASED_HIGHLOW`, type `3`) mapping hardcoded code and data addresses.
2. **Unsafe iteration and missing remote triage:** Today, `twdll analyze` has no `--force` flag to rebuild a single binary, deletes the existing working `.gpr`/`.rep` project before replacement completes, ignores invalid Ghidra analyzer option names without rolling back or raising, and does not catch `ValueError`/`FileNotFoundError` cleanly in `cli.py`. In `extract.py`, `twdll open` copies `.twdll/analyze/<binary>.{gpr,rep}` into `.twdll/extract/` even when pre-decompile enrichment (`ENRICH_PASSES`) is empty and then serves that stale copy after re-analysis; `extract.py` does not detect when `.twdll/analyze/` is newer than `.twdll/extract/*.sqlite` or block promotion of truncated extracts; `database.finalize_extract_staging_db` writes `completed = 'true'` before running `PRAGMA foreign_key_check`; and `tools/check_extract.py` lacks a `--report` summary mode for SSH inspection (it already runs cross-arch checks for `halt_baddata`, `Response buffer size exceeded`, and `Unable to merge symbol`, while `BADSPACEBASE` and `ok_ratio` rules apply only to `attila_linux_64`).
3. **Frozen shared schema vs. 32-bit Windows facts:** The 7 core SQLite tables (`meta`, `sections`, `functions`, `pseudocode`, `symbols`, `strings`, `xrefs`) in `CORE_EXTRACT_DDL` must stay unchanged so the completed `attila_linux_64.sqlite` remains valid without re-extraction (this repository forbids `schema_version` and migration shims). Meanwhile, `core_tables.py` sets `address = NULL` on external symbols and skips non-memory `ExternalReference` edges, and the 7 core tables do not capture x86-32 machine exit facts such as `RET imm16` stack cleanup bytes or tail-jump targets.
4. **Cross-game structural differences break hardcoded section names:** Each DLL varies in section layout, exports, and uninitialized `.data` (`BSS`) tails ([binaries.md](../re/binaries.md)):
   * `attila_windows_32`: 9 sections (including `.msvcjmc`, `.fptable`, `.rodata`), `59` exports (`56` `libcurl`, `entry_point`, plus `2` exported C++ data globals — not functions — and `0` exported C++ functions), `12.84 MiB` `.data` BSS tail (`13.42 MiB` virtual vs. `592.0 KiB` raw).
   * `rome2_windows_32`: 8 sections (no `.rodata`), `522` exports (`463` FaceFX C++ functions), `39.91 MiB` `.data` BSS tail (`40.66 MiB` virtual vs. `763.0 KiB` raw).
   * `tob_windows_32` (2023 build): 7 sections (no `.msvcjmc`, no `.fptable`), `379` exports (`322` Wwise `AK::*` C++ functions), `15` RTTI classes, `7.02 MiB` `.data` BSS tail (`7.62 MiB` virtual vs. `610.5 KiB` raw).
   Existing verification scripts (`tools/check_binaries.py`, `tools/check_analyze.py`) duplicate PE parsing and hardcode section names (`.text`, `.rdata`, `.data`).

## Goals

Tracking Stage 2.5 Queue B tasks `[B1]`–`[B5]` in [PLAN.md](../../PLAN.md) (updating `[B1]` to check relocation containment inside function bodies rather than entry-point-only and `[B4]` to use byte-verified PE32 tables rather than heuristic `.reloc` vtables):

* **Pre-flight CLI safety and remote triage (Step 0):** Enable safe single-binary `twdll analyze --force` with post-success project replacement, timestamp-based extract staleness detection (`analyzed_at > extracted_at`), direct `.twdll/analyze/` opening when `ENRICH_PASSES` is empty, strict Ghidra option validation with rollback, incomplete-extract promotion blocking, `tools/check_extract.py --report`, and OpenSSH keepalive in `tools/remote.py`.
* **Unified offline PE32 verification (`[B1]`, Step 1):** Consolidate PE32 disk parsing into one pure-`pefile` module (`tools/_pe32.py`) shared by `tools/check_binaries.py` and `tools/check_analyze.py`, using PE section permission flags instead of section names.
* **Empirical Windows 32-bit Ghidra baseline and profile tuning (`[B2]`, Step 2):** Run raw Ghidra 12.2 on `attila_windows_32`, verify 1:1 `program.getRelocationTable()` parity and `.data` memory-block splitting, enable non-circular `@analyze_rule` gates (while keeping `attila_linux_64` passing), tune `_WINDOWS_32_PROFILE` from measured A/B data, cross-check `rome2_windows_32` and `tob_windows_32`, and inspect `.gpr` xref/IAT coverage.
* **Post-baseline structural recovery (`[B3]`, Step 3 — gated on Step 2 gaps):** Keep `ENRICH_PASSES` empty `()` for Windows 32-bit and ship isolated 1-file `ANALYZE_PASSES` (one pass + one gate per session, prototyped in `/tmp`) only for gaps measured in Step 2 until `./tools/remote check analyze` reaches `0` violations across all three DLLs.
* **Post-baseline pilot and minimal PE32 SQLite tables (`[B4]`, Step 4 — gated on Step 2 findings):** Keep `CORE_EXTRACT_DDL` unchanged, run a `/tmp` decompiler pilot on `attila_windows_32`, calibrate PE32 `@extract_rule` gates, and add minimal arch-gated, byte-verified PE32 SQLite tables locked in a post-Step-2 addendum.
* **Verified 3-game production output (`[B5]`, Step 5):** Run full remote `analyze`, `extract`, and `check` (`0` violations) across all three Windows DLLs while `attila_linux_64` stays green without re-extraction, record `SHA256`-backed facts in `docs/re/*_windows_32/analysis.md`, and remove completed `[B1]`–`[B5]` entries from [PLAN.md](../../PLAN.md).

## Non-Goals

* Cross-binary symbol porting, unlabeled C++ vtable or class-hierarchy inference, and structural fingerprinting ([derive.md](../plans/derive.md)).
* Building the read-only `twdll sql` query CLI ([PLAN.md](../../PLAN.md) `[C1]`).
* Live game execution, debugger tracing, memory dumping, or modding SDK hooks (`src/`).
* Modifying `CORE_EXTRACT_DDL` (7 shared tables) or re-extracting `attila_linux_64.sqlite`.
* Heuristic function guessing from byte prologues or strings, guessing calling conventions (`__thiscall` vs. `__stdcall` vs. `__fastcall`) from `RET imm16`, labeling unverified pointer arrays as C++ vtables, adding premature `pe_function_chunks` tables or SQLite `ATTACH` pseudocode caches, or maintaining a standalone Python x86 control-flow engine.

## Open Questions

These parameters depend on empirical measurements from Steps 1, 2, and 4 and will be settled by evidence rather than guessed upfront:

* **Question 1 (Windows 32-bit analyzer profile — settled in Step 2):** Which Ghidra 12.2 built-in analyzers (`Function Start Search`, `Create Address Tables`, `Non-Returning Functions - Discovered`, `Embedded Media`, `PDB Universal`, `Demangler Microsoft`, `Windows x86 PE RTTI`, `Stack`, `Call Convention ID`) produce `@analyze_rule` failures, error bookmarks, or high wall-clock cost (`>= 5%` of total time) with zero net recovered valid functions across the three DLLs?
* **Question 2 (Ghidra loader parity on PE32 — settled in Step 2):** Does `program.getRelocationTable()` (`type == 3`) match `pefile`'s 32-bit `IMAGE_REL_BASED_HIGHLOW` set 1:1 (including the `8–9` relocations whose target lies outside standard PE section ranges, documented in [binaries.md](../re/binaries.md)), and how does Ghidra split `.data` initialized disk bytes vs. uninitialized `BSS` memory blocks?
* **Question 3 (Relocation xrefs, RTTI symbols, and IAT representation — settled in Step 2):** On the raw `attila_windows_32.gpr`, does Ghidra's built-in MSVC RTTI analyzer populate `symbols` for all `92` valid `CompleteObjectLocator`s, do `xrefs` capture 100% of non-exec-to-exec relocations without conflating them with non-relocation refs, and what exact `ProgramDB` external-reference fields are needed to capture IAT `(iat_slot_address, dll_name, import_name, ordinal)` (plus whether any of the 3 DLLs has non-zero `DIRECTORY_ENTRY_DELAY_IMPORT`, checked in Step 1)?
* **Question 4 (Step 3 gaps & Step 4 decompiler health — settled in Steps 2 and 4):** How many uncontained relocations (including the `28.9k–36.1k` `.text -> .text` relocations per DLL), missing functions, unrecovered `switch` tables, `RET imm16` boundary conflicts, `BADSPACEBASE` warnings, timeouts (`90s` vs. `600s`), and peak multi-worker RAM levels occur on stripped x86-32 Windows DLLs?

## Critical User Journeys (CUJs)

### CUJ 1: Safe Single-Binary Re-Analysis During Profile and Pass Tuning

* **Given:** The remote compute host holds completed `.twdll/analyze/attila_linux_64.gpr`, `.twdll/extract/attila_linux_64.sqlite`, and prior `.twdll/analyze/attila_windows_32.gpr` + `.twdll/extract/attila_windows_32.sqlite`.
* **When:** A developer updates `_WINDOWS_32_PROFILE` or a Step 3 pass and runs `./tools/remote run analyze --force attila_windows_32`.
* **Then:**
  * `attila_linux_64` artifacts are untouched.
  * Unknown analyzer option names raise `ValueError` (rolling back the transaction and exiting with code `1`) before auto-analysis runs.
  * If analysis fails mid-run, the prior `.twdll/analyze/attila_windows_32.{gpr,rep,meta.json}` remains intact on disk.
  * On success, `replace_ghidra_project` installs the new project and updates `analyzed_at` in `.meta.json`; the next `twdll extract attila_windows_32` detects `analyzed_at > extracted_at` and re-extracts automatically, and `twdll open attila_windows_32` opens the updated `.twdll/analyze/attila_windows_32.gpr` directly.

### CUJ 2: Remote Triage Without Downloading Large SQLite Files

* **Given:** A Windows 32-bit Ghidra project and SQLite database exist on the remote compute host.
* **When:** A developer runs `./tools/remote check analyze --report attila_windows_32` and `./tools/remote check extract --report attila_windows_32`.
* **Then:**
  * Both commands inspect artifacts remotely in read-only mode without transferring `.sqlite` or `.rep` files over SSH.
  * Output summarizes per-analyzer timings, error bookmarks, relocation coverage, table row counts, pseudocode status breakdown, decompiler warning counts (`BADSPACEBASE`, `halt_baddata`, `Unable to merge symbol`, `Could not recover jumptable`, `Treating indirect jump as call`, `in_stack_`), `decompile_ms` percentiles, and database file size.
  * Truncated extracts where decompiled function count differs from `core_tables` `functions` count are blocked before promotion.

### CUJ 3: Verified 3-Game Production Output Preserving Linux Parity

* **Given:** Steps 0–4 pass on `attila_windows_32` and cross-checks pass on `rome2_windows_32` and `tob_windows_32`.
* **When:** A developer runs full remote `analyze`, `extract`, and `check analyze|extract` across all three Windows targets plus local `./tools/check`.
* **Then:**
  * All three Windows projects and SQLite databases pass every core and PE32 rule with `0` violations.
  * `attila_linux_64.sqlite` passes `./tools/remote check extract attila_linux_64` unchanged without re-extraction.
  * Local `./tools/check` passes all format, lint, typecheck, `import-linter`, documentation, Python, and Rust tests.

--------------------------------------------------------------------------------

## Technical Plan (Architecture)

### Pipeline Overview and Verification Boundary

Windows 32-bit plugs into `twdll`'s closed core (`analyze.py`, `extract.py`, `runtime.py`) through its four extension points: `ANALYZER_PROFILES`, `ANALYZE_PASSES`, `EXTRACT_PASSES`, and `@analyze_rule`/`@extract_rule` gates. `ENRICH_PASSES` — the pre-decompile `ProgramDB` mutation hook used on `attila_linux_64` to inject DWARF types — stays empty `()` for all three Windows targets (remaining available if verified external metadata is ever added later).

```text
  .twdll/init/binaries/<win32>.dll (raw PE32 on disk)
         |
         +----------------------------------------------------+
         | (Producer: Ghidra ProgramDB APIs)                  | (Independent Verifier: disk pefile + iced-x86)
         v                                                    v
  twdll analyze [--force]                              tools/_pe32.py (pure pefile reader)
    1. Load PE32 into dot-free temp dir                  - Permission-driven sections (raw vs BSS)
    2. Apply _WINDOWS_32_PROFILE (validated options)     - Exec roots (EntryPoint, exec exports, TLS)
    3. Run Ghidra 12.2 auto-analysis                     - Full HIGHLOW reloc matrix + 3-hop RTTI COLs
    4. Run ANALYZE_PASSES[binary] (Step 3, gated on      - IAT imports + delay-import directory count
       Step 2 baseline gaps; zero pefile imports)             |
    5. Post-success replace_ghidra_project into               +---> tools/check_binaries.py (--report)
       .twdll/analyze/<bin>.{gpr,rep} + .meta.json            +---> tools/check_analyze.py (read-only .gpr)
         |                                                            - @analyze_rule gates + --report
         | (.twdll/analyze/<bin>.gpr + analyzed_at)                   - Analysis Times + RET imm16 checks
         v                                                    |
  twdll extract [--force]                                     |
    1. Check sha256 + analyzed_at <= extracted_at             |
    2. Init .sqlite.staging (7 frozen core tables +           |
       Step 4 arch-gated PE_EXTRACT_DDL via BinarySpec)       |
    3. Open .gpr copy (ENRICH_PASSES = (); skip saving        |
       duplicate .twdll/extract/<bin>.{gpr,rep} copy)         |
    4. Run EXTRACT_PASSES[binary]                             |
    5. Verify pseudocode count == core_tables functions       |
       count, PRAGMA foreign_key_check, then write meta       |
       (completed='true'), indexes, WAL->DELETE, promote      |
         |                                                    |
         v                                                    v
  .twdll/extract/<win32>.sqlite  --------------------> tools/check_extract.py (?mode=ro)
                                                         - Cross-arch + PE32 @extract_rule gates
                                                         - --report remote summary JSON + stdout
```

### Step 0: Pre-Flight Safety and Observability (Locked)

Architecture-neutral improvements before running remote Windows baselines:

1. **Per-Binary `twdll analyze --force` and Centralized Post-Success Replacement (`runtime.py`, `analyze.py`, `cli.py`):**
   * Add `replace_ghidra_project(src_gpr, src_rep, dst_gpr, dst_rep)` in `cli/src/twdll/_ghidra/runtime.py` and reuse it in both `analyze.py` and `open_ghidra_program_copy`. Sequence: remove any stale `.new`/`.old` artifacts, copy `src` to target-filesystem `.new`, rename existing `dst` (guarded per artifact for partial projects) to `.old`, rename `.new` to `dst`, remove `.old`. On exception before final rename, clean `.new`, unlink any partial `dst`, and restore `.old`. This is a post-success replacement (not multi-path transactional atomicity) and requires temporary `2x` `.rep` headroom on the target filesystem.
   * Add keyword-only `force: bool = False` to `analyze(...)` (matching `extract(...)`), add `--force` to `cli.py:analyze_command`, and wrap `analyze(...)` in `try ... except (FileNotFoundError, RuntimeError, ValueError)` mirroring `extract_command`.
2. **Timestamp-Based Extract Staleness & Zero-Copy `twdll open` (`domain.py`, `database.py`, `extract.py`):**
   * Reuse existing UTC ISO-8601 `analyzed_at` in `.twdll/analyze/<bin>.meta.json` and `extracted_at` in SQLite `meta` (no new UUID `build_id` or legacy shims). `is_extract_db_complete(db_path, expected_sha256, *, min_extracted_at=None)` requires `extracted_at >= min_extracted_at` whenever `min_extracted_at` is provided; forward it at both `extract.py:266` and `extract.py:413`. Works unchanged on pre-Step-0 `attila_linux_64.sqlite`.
   * When `not ENRICH_PASSES[binary]`, `extract.py:open_ghidra` launches Ghidra GUI directly on `ctx.paths.ghidra_gpr_path(binary)` (`built=False`) without duplicating `.twdll/extract/<bin>.{gpr,rep}`, and `_run_program_passes` skips `save_to` so stale GUI copies cannot accumulate. When `ENRICH_PASSES[binary]` is non-empty, `_is_enriched_ghidra_ready` also checks that the enriched `.gpr` mtime is not older than `analyzed_at`.
3. **Strict Analyzer Option Validation (`_ghidra/profiles.py`):**
   * In `apply_analyzer_profile(program, profile)`, validate every `opt_name` via `options.contains(opt_name)` before mutating any option (raising `ValueError` listing all unknown names) and track `committed = False` so `program.endTransaction(tx_id, committed)` rolls back cleanly on error. If `options.getOptionNames()` is empty on a real Ghidra program (verified against `attila_linux_64`), initialize defaults via `AutoAnalysisManager.getAnalysisManager(program)` before checking; mocked unit-test programs with populated options skip JVM lookup so offline `test_analyze.py` tests stay green.
4. **Incomplete-DB Promotion Guard, FK Ordering Fix, and Fallback Warning (`extract.py`, `database.py`, `pseudocode.py`):**
   * In `database.finalize_extract_staging_db`, run `_verify_foreign_keys(conn, staging_path)` **before** writing `meta` (`completed = 'true'`) so failed staging DBs are never marked complete.
   * In `extract.py:_extract_single_binary`, check that `pseudocode`'s `functions_total` matches `core_tables`'s `functions` count (from `extract_stats`) before calling `finalize_extract_staging_db`, raising `RuntimeError` on mismatch while keeping `database.finalize_extract_staging_db` focused on SQLite integrity (preserving existing `test_database.py` unit tests).
   * In `pseudocode.py`, thread an optional callback from `run_pseudocode` through `iter_pseudocode` / `_WorkerPoolState` / `_DecompileWorker` invoked only on real `_CachedDecompileBridge` initialization exceptions (not missing `getClass`), emitting one deduplicated progress warning per run.
5. **Remote Extract Report and SSH Keepalive (`domain.py`, `tools/check_extract.py`, `tools/check.py`, `tools/remote.py`):**
   * Add `extract_report_path(binary)` on `WorkspacePaths`, add `--report` (and `_parse_args` rejecting unknown `-*` flags with exit code `2`) to `tools/check_extract.py`, update `tools/check.py` usage, add `-o ServerAliveInterval=30 -o ServerAliveCountMax=6` to SSH calls in `tools/remote.py:run_remote_shell`, and pull `.twdll/extract/{name}.report.json` optionally in `pull_databases`.

### Step 1: Shared Offline PE32 Verification Layer (Locked)

Create one pure-`pefile` helper (`tools/_pe32.py`, never imported by `cli/`, no `iced-x86`) used by `tools/check_binaries.py` and `tools/check_analyze.py` (removing hardcoded `".text"`, `(".rdata", ".data")`, and `".rdata"` filters in `tools/check_binaries.py:258, 272, 290`):

* **Permission-driven section model:** Classify sections solely by PE flags (`IMAGE_SCN_MEM_EXECUTE`, `READ`, `WRITE`) and record both initialized disk span (`min(VirtualSize, SizeOfRawData)`) and uninitialized `BSS` tail (`max(0, VirtualSize - SizeOfRawData)`).
* **Ground-truth extractors:**
  * Executable roots: `AddressOfEntryPoint`, non-forwarded exports landing in initialized executable sections (excluding data globals such as Attila's two `EMPIREUTILITY` tweakers), and TLS callbacks.
  * Complete `IMAGE_REL_BASED_HIGHLOW` (`type == 3`) relocation set and section-pair matrix, preserving out-of-section targets (`8–9` per DLL).
  * Three-hop verified MSVC RTTI `CompleteObjectLocator`s (`COL -> TypeDescriptor` and `COL -> ClassHierarchyDescriptor -> BaseClassArray`) plus unambiguous **vtable slot 0** (`col_ptr_va + 4`, avoiding delimiter-free vtable end-guessing).
  * IAT slots `(iat_slot_va, dll_name, import_name, ordinal)` plus `delay_import_count` (`DIRECTORY_ENTRY_DELAY_IMPORT`) to settle whether any DLL uses delay-load imports.
* **Integration:** Expose additive summary keys through existing `./tools/check binaries --report` (`inspect_pe32`) without changing existing baseline key values.

### Step 2: Baseline Measurement, Profile Tuning, and `@analyze_rule` Gates (Locked)

1. **Raw Pilot on `attila_windows_32`:** Run default `_WINDOWS_32_PROFILE` (`analyzer_options=()`) remotely, print `Analysis Times.Times` in `tools/check_analyze.py --report`, align PE32 `_extract_binary_sections` / `_collect_section_parity` with observed Ghidra 12.2 `PeLoader` memory blocks (including `.data` initialized + `BSS` splits), and verify 1:1 parity between `program.getRelocationTable()` (`type == 3`) and `tools/_pe32.py`.
2. **Hardened `@analyze_rule` Gates (`tools/check_analyze.py`, verified against `attila_linux_64` first):**
   * `arch=BinaryArch.PE32`: `pe32_reloc_table_parity` (`reloc.getType() == 3`, `mem.getInt(addr) & 0xFFFFFFFF` 1:1 with `tools/_pe32.py`); `pe32_exec_roots` (EntryPoint, non-forwarded exec exports, TLS on exact function entries); `pe32_rtti_slot0` (validated RTTI COL slot 0 on exact function entries); `pe32_reloc_data_to_text_defined` (non-exec-to-exec relocations land on defined instructions via `listing.getInstructionAt` inside a function body); `pe32_direct_branch_closure` (iterating Ghidra's decoded `Instruction` units via `check_analyze.py`'s existing `iced_x86` import: direct `CALL` targets a function entry excluding `call $+5` where `target == next_ip`; direct `JMP`/`Jcc` targets a defined instruction inside a function body); and `pe32_ret_imm16_boundary_consistency` (iterating `fn.getBody().getAddressRanges()` with `iced_x86` to flag any function containing `> 1` distinct non-zero `RET imm16` stack-pop values before multi-hour extraction).
   * `arch=None`: promote existing `overlapping_body_pairs == 0`, `null_target_thunks == 0`, `exec_mismatches == 0`, and zero functions outside initialized executable sections (excluding uninitialized synthetic `EXTERNAL` blocks via `not block.isInitialized()`, preserving `attila_linux_64`).
3. **Bounded A/B Profile Tuning (`_ghidra/profiles.py`):** Disable a built-in analyzer in `_WINDOWS_32_PROFILE` only if Step 2 measurements show it causes `> 0` `@analyze_rule` failures or error bookmarks, or consumes `>= 5%` of total analysis time with `0` net recovered valid functions. Cross-check on `rome2_windows_32` and `tob_windows_32` before locking; add per-binary overrides only if the shared profile triggers a failure or error bookmark on one game.
4. **Immediate Question 3 Inspection:** Inspect the Step 2 `attila_windows_32.gpr` directly (seconds, no decompilation) to settle RTTI symbol coverage, relocation xref fidelity, and IAT external-symbol extraction inputs for Step 4.

### Post-Baseline Contracts: Steps 3–5 (Locked Only After Step 2 Measurements)

* **Step 3 — Isolated `ANALYZE_PASSES` (`[B3]`):**
  * **Entry condition:** Only created if Step 2 `@analyze_rule` gates show non-zero gaps on any Windows DLL.
  * **Hard invariants:** `ENRICH_PASSES` stays `()`; passes live in 1-file modules under `cli/src/twdll/_ghidra/analyze_passes/` reading relocations from `program.getRelocationTable()` (zero `pefile` imports); prototype every pass in `/tmp` via `open_ghidra_program_copy`; ship one isolated pass + one gate per session; cover measured gaps across both data-to-code and `.text -> .text` (`28.9k–36.1k`) relocations and MSVC `/O2` switch idioms as actually observed; add `twdll._ghidra.analyze_passes.*` to `cli/pyproject.toml` `import-linter` independence contracts once `>= 2` pass submodules exist.
  * **Design lock:** Record exact pass names, `AnalyzePassName(StrEnum)` members, fixed-point bounds, and Ghidra API calls in a post-Step-2 addendum before editing production files.
* **Step 4 — `/tmp` Pilot and Minimal Additive PE32 SQLite Tables (`[B4]`):**
  * **Pilot mechanism:** Run a disposable `/tmp` script calling `extract_passes.iter_pseudocode` directly on `attila_windows_32` (top-N largest functions + stratified slice + cached vs. uncached comparison) to measure peak multi-worker RAM, retry timeout (`90s` vs. `600s`), warning rates, and decompiler determinism — zero pilot sampling flags in production `pseudocode.py`.
  * **Hard invariants:** `CORE_EXTRACT_DDL` (7 shared tables) remains untouched (`attila_linux_64.sqlite` unaffected); `database.init_extract_staging_db(staging_path: Path, *, spec: BinarySpec)` gates `PE_EXTRACT_DDL` on `spec.arch == BinaryArch.PE32` (migrating all existing call sites in `extract.py`, `test_database.py`, and `test_tools_check.py`); fast PE32 structural extract passes run *before* multi-hour `run_pseudocode`; `functions.calling_convention` is never mutated from `RET imm16`; `tools/check_extract.py` adds a separate `_rule_function_section_bounds` SQL check rejecting `s.name != 'EXTERNAL' AND (s.is_exec = 0 OR s.is_initialized = 0)` (no `.data` BSS loophole, keeping `attila_linux_64`'s `434` `EXTERNAL` stubs green).
  * **Design lock:** Finalize exact `PE_EXTRACT_DDL` tables (`pe_function_exits`, `pe_imports` given `core_tables.py`'s known `ExternalReference`/ordinal drop, and optional `pe_reloc_code_ptrs`), frozen `domain.py` row dataclasses (`slots=True`, `Address` types), and calibrated PE32 `@extract_rule` gates in a post-Step-2 addendum once Step 2 inspects `.twdll/analyze/attila_windows_32.gpr`.
* **Step 5 — Production Rollout & Documentation (`[B5]`):**
  * Zero new production code. Run full remote `analyze`, `extract`, and `check` across all three Windows DLLs plus regression checks on `attila_linux_64`; record `SHA256`-backed results in `docs/re/attila_windows_32/analysis.md`, `docs/re/rome2_windows_32/analysis.md`, and `docs/re/tob_windows_32/analysis.md`; delete completed `[B1]`–`[B5]` items from [PLAN.md](../../PLAN.md).

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: Standalone Python x86 Control-Flow Engine in `tools/check_analyze.py`

* **Pros:** Measures reachable code coverage completely outside Ghidra before headless analysis.
* **Cons:** Duplicates Ghidra's disassembly and CFG recovery across `78.38 MiB` of `/O2 /Oy` stripped x86-32 code. Breaks on unidentified non-returning calls, 2-level byte-indexed `switch` tables without internal relocations, MSVC C++ exception `catch` continuations returning mid-function addresses, negatively-biased switch bases, and direct `JMP` vs. tail-call ambiguity, exceeding the verification latency budget and increasing maintenance burden across game patches.
* **Reason for Rejection:** Replaced by a `<10s` zero-CFG offline `pefile` reader (`tools/_pe32.py`) paired with differential `@analyze_rule` checks against Ghidra's decoded instructions and function bodies.

### Alternative B: Extracting Unlabeled Pointer Arrays as C++ Vtables and Guessing Calling Conventions from `RET imm16`

* **Pros:** Exposes pre-labeled vtable tables and populates calling-convention fields on stripped functions immediately.
* **Cons:** Under `/GR-`, over 99% of classes have no RTTI header or end delimiter: adjacent vtables pack back-to-back, COMDAT folding merges identical tables, and C callback structs (`libcurl`, Lua, FaceFX, Wwise), `_initterm` arrays, and `switch` jump tables share the same byte layout. `RET imm16` counts only callee-popped stack bytes and cannot distinguish `__thiscall`, `__stdcall`, `__fastcall`, or custom `/O2` register conventions. Storing speculative labels in SQLite or mutating Ghidra calling conventions corrupts decompilation and risks crashing future hooks.
* **Reason for Rejection:** Single-binary Ghidra projects and SQLite databases store only byte-verified facts, keeping speculative grouping and calling-convention inference in downstream `derive` work.

### Alternative C: Pre-Splitting Pointer Arrays at Every Incoming Relocation or Counting `DATA_WRITE` Xrefs

* **Pros:** Attempts automatic segmentation of back-to-back `/GR-` vtables and constructor tagging during extraction.
* **Cons:** Splitting at incoming relocations fragments tables on negatively-biased switch bases (`table - offset`), one-past-the-end pointers, or mid-struct field offsets. Counting `DATA_WRITE` xrefs to `.rdata` misses every constructor assignment because `MOV [ECX], &vtbl` writes to `[ECX]`, so Ghidra records `DATA_OFFSET` (`0` `DATA_WRITE` xrefs on read-only `.rdata`).
* **Reason for Rejection:** If relocation pointers are persisted in Step 4, store flat `(slot_address, target_address)` rows with zero grouping heuristics and leave vtable segmentation to downstream queries.

### Alternative D: Separate `pe_rtti_cols` Table in SQLite

* **Pros:** Exposes MSVC `CompleteObjectLocator` metadata in dedicated structured columns.
* **Cons:** Covers under 1% of classes (`15` in `tob_windows_32`, `92` in `attila_windows_32` and `rome2_windows_32`) and duplicates class/vtable names if Ghidra's built-in MSVC RTTI analyzer already exports them to `symbols` (verified in Step 2).
* **Reason for Rejection:** Disproportionate schema surface for `<1%` coverage; verify `symbols` export in Step 2 rather than adding a dedicated RTTI table.

### Alternative E: Placing Windows `ProgramDB` Fixes Inside `ENRICH_PASSES`

* **Pros:** Allows re-running Windows Ghidra mutations via `twdll extract --force` instead of `twdll analyze --force`.
* **Cons:** Diverges `.twdll/analyze/<bin>.gpr` from `.twdll/extract/<bin>.gpr`, hides structural fixes from `./tools/check analyze`, passes an empty staging DB path to passes that do not read DWARF, drops pass stats whenever `has_dwarf` is `False`, and requires Java/Ghidra startup on `twdll open`.
* **Reason for Rejection:** Windows 32-bit has no external debug database; keep `ENRICH_PASSES` empty `()` and place all single-binary Windows structural mutations in `ANALYZE_PASSES`.

### Alternative F: Bundling Speculative Post-Baseline Telemetry and Pass Contracts Into Step 0

* **Pros:** Introduces all observability counters, cross-binary pass contracts, and Windows health rules upfront.
* **Cons:** Adds unconsumed metadata (`build_id`, `.meta.json` profile dumps, `PassStats` persistence) and speculative Linux ceilings before measuring Windows baselines, fails `import-linter` `independence` contracts when fewer than 2 submodules exist under `analyze_passes/`, and duplicates existing `analyzed_at`/`extracted_at` timestamps.
* **Reason for Rejection:** Restrict Step 0 to concrete pre-flight safety fixes that reuse existing timestamps and runtime helpers, deferring post-baseline pass contracts until Step 2 produces real numbers.

### Alternative G: Deferring Minimal PE32 Tables Until After `[C1]` (`twdll sql`) or Adding SQLite `ATTACH` Pseudocode Caching

* **Pros:** Ships pure 7-table Windows SQLite databases first, or avoids re-decompiling via a partial-table `ATTACH` carry-forward cache on later schema additions.
* **Cons:** Shipping pure 7-table extracts forces a second multi-hour 3-game decompilation pass once exit mechanics and IAT imports are needed; adding an `ATTACH` carry-forward cache into closed-core `extract.py`/`database.py` introduces cache-invalidation coupling (`functions` PKs, `ENRICH_PASSES`, decompiler timeouts, Ghidra version) before any re-extraction bottleneck is proven.
* **Reason for Rejection:** Sequence Step 4 physical table lock after Step 2 inspection and before Step 5 full 3-game extraction, avoiding both a second full run and premature caching.

### Alternative H: Piloting on `rome2_windows_32` Instead of `attila_windows_32`

* **Pros:** `rome2_windows_32` has the smallest `.text` section (`23.45 MiB`), the most C++ exports (`463` FaceFX functions), and the largest `.data` BSS tail (`39.91 MiB`).
* **Cons:** Omits `.rodata`, lacks exported C++ data globals, and has no matching unstripped Linux DWARF twin (`attila_linux_64`) for macro-level sanity checks.
* **Reason for Rejection:** Pilot on `attila_windows_32` (superset of all 9 PE sections plus direct comparison to `attila_linux_64`), then explicitly cross-check `rome2_windows_32` and `tob_windows_32` in Step 2 for C++ demangling and `.data` BSS splitting.

### Alternative I: Adding Windows Columns Directly to the Core `functions` Table or Adding `pe_function_chunks`

* **Pros:** Avoids joins for `pe_function_exits`, or enables Ghidra-free raw-byte verification of discontiguous multi-range functions in `tools/check_extract.py`.
* **Cons:** Altering `functions` breaks schema parity with `attila_linux_64.sqlite` (forcing Linux re-extraction because `schema_version`/shims are forbidden). Adding `pe_function_chunks` adds ~12–16 MiB per database solely to duplicate `fn.getBody().getAddressRanges()` geometry that `tools/check_analyze.py` already inspects via `iced_x86` in seconds.
* **Reason for Rejection:** Keep `CORE_EXTRACT_DDL` frozen, run `RET imm16` boundary-consistency verification in `tools/check_analyze.py`, and use arch-gated additive `PE_EXTRACT_DDL` tables only for proven Step 4 needs.

### Alternative J: Sharing One `pefile` Parser Across `cli/` Passes and `tools/` Checkers

* **Pros:** Eliminates any code duplication between analysis passes and verification scripts.
* **Cons:** Creates circular validation (producer and verifier share identical parsing bugs) and couples `AnalyzePass` to host file paths instead of the loaded `ProgramDB`.
* **Reason for Rejection:** `cli/` passes read `program.getRelocationTable()` (parity-checked 1:1 in Step 2), while `tools/` consolidates independent disk parsing in `tools/_pe32.py`.

--------------------------------------------------------------------------------

## Risks & Mitigations

* **Workspace & Privacy Isolation:** Verification scripts open SQLite files in `?mode=ro` and Ghidra projects via `open_ghidra_program_readonly`. Private remote hostnames, SSH aliases, and Wake-on-LAN settings remain in gitignored `.twdll/remote.toml` or `~/.config/twdll/remote.toml` per [remote.md](../../.agents/rules/remote.md).
* **`program.getRelocationTable()` Parity Mismatch:** If Step 2 detects any discrepancy between Ghidra's PE loader relocation table and `tools/_pe32.py`, halt before writing Step 3 passes and inspect Ghidra's `PeLoader` behavior rather than building a speculative raw `.reloc` memory parser upfront.
* **Stripped x86-32 `stackPurgeSize` / `BADSPACEBASE` Noise:** Without PDB/DWARF prototypes, Ghidra's x86-32 decompiler may mis-estimate callee stack purges on indirect or unanalyzed calls. Mitigation: measure actual `BADSPACEBASE` and `ok_ratio` rates in the Step 4 `/tmp` pilot before locking PE32 ceilings, and never mutate `functions.calling_convention` from `RET imm16`.
* **Known `core_tables.py` IAT External-Reference & Ordinal Drop:** `core_tables.py` nulls `address` on external symbols, skips non-memory `ExternalReference`s, and never extracts ordinals. Mitigation: check `DIRECTORY_ENTRY_DELAY_IMPORT` count in Step 1 (`tools/_pe32.py`) and inspect Ghidra's IAT symbol representation on `attila_windows_32.gpr` in Step 2 so Step 4's `pe_imports` addendum handles all observed import types cleanly.
* **SSH Idle Drops During Unresumable Multi-Hour Remote Runs:** Add static OpenSSH keepalive flags (`-o ServerAliveInterval=30 -o ServerAliveCountMax=6`) to `tools/remote.py:run_remote_shell` in Step 0 instead of custom heartbeat threads.
* **Peak Disk Headroom During Project Replacement:** `replace_ghidra_project` stages `.new` on the target filesystem before removing `.old`, requiring temporary `2x` `.rep` disk headroom (~0.7–1.4 GiB extra per active Windows target during swap).

## Non-Functional Requirements

* **Resource Envelope (`1.52x` ratio = `78.38 MiB` combined Windows `.text` / `51.47 MiB` `attila_linux_64` `.text`; unmeasured extrapolations to benchmark in Steps 2 and 4):**
  * Combined ~250k–350k functions across the three Windows DLLs; estimated ~2–5.5 hours total remote decompilation, ~1.5–3.3 GiB uncompressed SQLite, and ~1.0–2.1 GiB `.twdll/analyze/*.rep`.
  * Parallel decompiler workers run up to `MAX_DECOMPILE_WORKERS = 8` (`512 MiB` max payload cap); Step 4 `/tmp` pilot benchmarks peak RAM on the largest functions before full extraction.
  * `./tools/check binaries`, `./tools/check analyze`, and `./tools/check extract` keep checks linear (`O(N)`) over PE structures, Ghidra listings, and indexed SQLite queries so verification finishes within a few seconds per binary.
* **Rollout & Rollback Safety:**
  * `attila_linux_64.sqlite` requires zero re-extraction and remains valid with existing `CORE_EXTRACT_DDL` and timestamps.
  * Post-success project replacement in `runtime.py` preserves the prior working `.gpr`/`.rep` until the new project is written to disk; `twdll extract` promotes `.sqlite.staging` only after completeness, `PRAGMA foreign_key_check`, and WAL-to-`DELETE` checkpointing succeed.
  * One isolated pass + gate per session in Steps 3–4 keeps any rollback scoped to reverting a single pass module and re-running `twdll analyze --force` or `twdll extract --force`.

## Additional Resources

* [PLAN.md](../../PLAN.md) — Stage 2.5 active queue (`[B1]`–`[B5]`, `[C1]`) and architectural decisions.
* [docs/re/binaries.md](../re/binaries.md) — Verified 4-binary `SHA256`, section, export, import, `.reloc`, and RTTI baseline.
* [docs/re/attila_windows_32/analysis.md](../re/attila_windows_32/analysis.md), [docs/re/rome2_windows_32/analysis.md](../re/rome2_windows_32/analysis.md), [docs/re/tob_windows_32/analysis.md](../re/tob_windows_32/analysis.md) — Per-binary Windows PE32 facts and open baseline items.
* [docs/re/attila_linux_64/analysis.md](../re/attila_linux_64/analysis.md) — Reference 64-bit Linux DWARF/Ghidra baseline and verified upstream Ghidra 12.2 quirks.
* [docs/plans/derive.md](../plans/derive.md) — Downstream post-extract consumer contract.
* [.agents/rules/remote.md](../../.agents/rules/remote.md) — Remote SSH compute offload rules (`./tools/remote`).

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Execution proceeds strictly phase-by-phase. **Steps 0, 1, and 2** have locked file allowlists, exact signatures, unit tests, and pass/fail checkpoints ready for implementation. **Steps 3–5** are gated behind the Step 2 empirical baseline and locked in a post-Step-2 addendum before editing production code for Steps 3–4.

---

### Phase 0 (Step 0): Pre-Flight Safety & Remote Observability

#### Target File Allowlist (Modify Only)
* `cli/src/twdll/domain.py`
* `cli/src/twdll/_ghidra/runtime.py`
* `cli/src/twdll/_ghidra/profiles.py`
* `cli/src/twdll/_ghidra/extract_passes/pseudocode.py`
* `cli/src/twdll/analyze.py`
* `cli/src/twdll/cli.py`
* `cli/src/twdll/database.py`
* `cli/src/twdll/extract.py`
* `tools/check_extract.py`
* `tools/check.py`
* `tools/remote.py`
* `cli/tests/test_domain.py`
* `cli/tests/test_analyze.py`
* `cli/tests/test_database.py`
* `cli/tests/test_extract.py`
* `cli/tests/test_ghidra_extract.py`
* `cli/tests/test_tools_check.py`

#### Actionable Changes
1. **`cli/src/twdll/domain.py`:**
   * Add `extract_report_path(self, binary: BinaryName) -> Path` returning `self.extract_dir / f"{binary.value}{FileSuffix.REPORT_JSON.value}"` on `WorkspacePaths`.
   * Add `read_analyze_timestamp(meta_path: Path) -> datetime | None` alongside `is_analyze_meta_valid`: reads `.meta.json`, parses ISO-8601 `analyzed_at` (`datetime.fromisoformat`), normalizes UTC, and returns `None` on missing file, invalid JSON, non-dict, non-string, blank, or unparseable timestamp.
2. **`cli/src/twdll/_ghidra/runtime.py`:**
   * Add `replace_ghidra_project(src_gpr: Path, src_rep: Path, dst_gpr: Path, dst_rep: Path) -> None`:
     1. Ensure `dst_gpr.parent.mkdir(parents=True, exist_ok=True)`.
     2. Compute sibling staging/backup paths (`dst_gpr.with_name(f"{dst_gpr.name}.new")`, `dst_rep.with_name(f"{dst_rep.name}.new")`, `.old` counterparts) and pre-clean any stale `.new`/`.old` artifacts via `remove_ghidra_project`.
     3. Copy `src_gpr -> new_gpr` (`shutil.copy2`) and `src_rep -> new_rep` (`shutil.copytree`).
     4. Track `moved_old_gpr` / `moved_old_rep`: rename existing `dst_gpr` / `dst_rep` (guarded per artifact for partial projects) to `.old`.
     5. Rename `new_gpr -> dst_gpr` and `new_rep -> dst_rep`.
     6. On any exception during steps 3–5: remove `.new`, unlink any partially installed `dst_gpr`/`dst_rep` (required on Windows before rename), restore any `.old` artifacts back to `dst`, and re-raise.
     7. After step 5 succeeds, remove `.old` via `remove_ghidra_project`.
   * Replace the destructive `remove_ghidra_project` + `shutil.move` block in `open_ghidra_program_copy` (`runtime.py:827-831`) with `replace_ghidra_project(tmp_gpr, tmp_rep, dst_gpr, dst_rep)`.
3. **`cli/src/twdll/analyze.py`:**
   * Update signature to `analyze(ctx: WorkspaceContext, binaries: tuple[BinaryName, ...] = (), *, force: bool = False, on_progress: ProgressCallback = noop_progress) -> AnalyzeResult`. Bypass `_can_skip_target` when `force=True`.
   * In `_analyze_single_binary`, remove the pre-run `remove_ghidra_project` / `meta_path.unlink` block (`analyze.py:191-194`). Inside `with ghidra_temp_dir(ctx.host_os) as tmp_dir:`, after `analyze_and_save_project(...)` succeeds, call `replace_ghidra_project(tmp_dir / gpr_path.name, tmp_dir / rep_dir.name, gpr_path, rep_dir)`, then call `_write_meta_atomic(meta_path, binary, expected_sha256)`.
4. **`cli/src/twdll/cli.py`:**
   * Add `--force` boolean option (`force: bool = typer.Option(False, "--force", help="Rebuild Ghidra project even if already analyzed.")`) to `analyze_command`, forward `force=force`, and wrap `analyze(...)` in `try ... except (FileNotFoundError, RuntimeError, ValueError) as exc:` printing `Error: {exc}` to stderr and raising `typer.Exit(code=1)` (mirroring `extract_command`).
5. **`cli/src/twdll/_ghidra/profiles.py`:**
   * In `apply_analyzer_profile(program, profile)`:
     * Keep early return when `not profile.analyzer_options`.
     * Open transaction with `committed = False` and `finally: program.endTransaction(tx_id, committed)`.
     * Read `options = program.getOptions("Analyzers")`. If `hasattr(options, "getOptionNames") and not options.getOptionNames()`: initialize defaults via `runtime.jclass("ghidra.app.plugin.core.analysis.AutoAnalysisManager").getAnalysisManager(program)` and re-read `options` (verified on `attila_linux_64`; offline unit-test mocks with populated options bypass `jpype`).
     * Collect `missing = [name for name, _ in profile.analyzer_options if not bool(options.contains(name))]`; if `missing`, raise `ValueError(f"Unknown Ghidra analyzer option(s) for {profile.description!r}: {', '.join(missing)}")` without mutating any option or committing.
     * Apply all `options.setBoolean(opt_name, enabled)` calls, then set `committed = True`.
6. **`cli/src/twdll/database.py`:**
   * In `finalize_extract_staging_db` (`database.py:588-596`): call `_verify_foreign_keys(conn, staging_path)` **before** inserting `meta_rows` (including `("completed", "true")`), so FK failures never leave `.sqlite.staging` falsely marked `completed = 'true'`.
   * Extend `is_extract_db_complete(db_path: Path, expected_sha256: str, *, min_extracted_at: datetime | None = None) -> bool`: query `SELECT key, value FROM meta WHERE key IN ('completed', 'binary_sha256', 'extracted_at')`. When `min_extracted_at is not None`, parse `meta.get("extracted_at")` via `datetime.fromisoformat` (returning `False` if missing/invalid) and require `extracted_dt >= min_extracted_at`.
7. **`cli/src/twdll/extract.py`:**
   * Read `analyzed_at = read_analyze_timestamp(ctx.paths.analyze_meta_path(binary))` and forward `min_extracted_at=analyzed_at` to `database.is_extract_db_complete(...)` at **both** `_build_enriched_ghidra_project` (`extract.py:266`) and `extract` (`extract.py:413`).
   * In `_run_program_passes`, extract `core_functions_count` from `core_tables`'s `PassStats` (`counts.get("functions", 0)`) and return it alongside `_pseudocode_counts(extract_stats)`. In `_extract_single_binary` (immediately adjacent to `ok_cnt == 0` at `extract.py:326`), raise `RuntimeError` if `funcs_total != core_functions_count` so truncated runs never promote over an existing `.sqlite`.
   * In `_run_program_passes` (`extract.py:200-204`), set `save_to = None` whenever `not ENRICH_PASSES[binary]`.
   * In `open_ghidra` (`extract.py:487-527`): validate staged binary + `_is_analyze_ready(...)` first. When `not ENRICH_PASSES[binary]`, launch Ghidra GUI directly on `ctx.paths.ghidra_gpr_path(binary)` (`built=False`) without copying into `.twdll/extract/`. When `ENRICH_PASSES[binary]` is non-empty, update `_is_enriched_ghidra_ready` to also check that `extract_ghidra_gpr_path(binary).stat().st_mtime` is `>= analyzed_at.timestamp()` (rebuilding if stale).
8. **`cli/src/twdll/_ghidra/extract_passes/pseudocode.py`:**
   * Add optional `on_cached_bridge_fallback: Callable[[Exception], None] | None = None` to `iter_pseudocode`, `_WorkerPoolState`, and `_DecompileWorker`. Invoke it inside `_try_build_cached_bridge` only in `except Exception as exc:` (never when `not hasattr(program, "getClass")`). In `run_pseudocode`, guard with a thread-safe boolean flag (`threading.Lock`) so the first fallback emits one progress warning via `on_progress`.
9. **`tools/check_extract.py` & `tools/check.py`:**
   * Add `_parse_args(argv)` in `tools/check_extract.py` mirroring `tools/check_analyze.py` (`--report` flag; unknown `-*` flags print usage to stderr and exit with code `2`; no targets defaults to all existing `.twdll/extract/*.sqlite` binaries).
   * Implement read-only (`?mode=ro`) `--report`: collects JSON payload `{binary, db_path, file_size_bytes, meta, row_counts, pseudocode_statuses, warning_function_counts, top_error_buckets, decompile_ms_stats}` where `warning_function_counts` counts distinct functions matching SQL `LIKE` substrings (`BADSPACEBASE`, `halt_baddata`, `Unable to merge symbol`, `Could not recover jumptable`, `Treating indirect jump as call`, `in_stack_`), `top_error_buckets` lists top 10 normalized `error_message` values, and `decompile_ms_stats` computes `p50`/`p95`/`max` excluding `status = 'skipped'`. For named binary targets, write JSON to `ctx.paths.extract_report_path(binary)` and print stdout summary; for explicit `.sqlite` file paths, print stdout summary only (no sidecar write).
   * Update `tools/check.py` usage string to document `extract [--report] [binary_or_db...]`.
10. **`tools/remote.py`:**
    * Add `"-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=6"` to both Windows and Linux `ssh` invocations inside `run_remote_shell` (`remote.py:289-322`).
    * In `pull_databases` (`remote.py:496-501`), include `.twdll/extract/{name}.report.json` as an optional file when pulling `extract` artifacts.

#### Phase 0 Unit Test Plan
* `cli/tests/test_domain.py`: Test `WorkspacePaths.extract_report_path`; test `read_analyze_timestamp` on valid UTC ISO-8601, missing file, invalid JSON, non-dict, missing key, non-string, and blank/invalid timestamp.
* `cli/tests/test_analyze.py`: Update `_install_fake_pyghidra` mock options to implement `contains(name) -> True` and `getOptionNames() -> [...]`. Test `analyze(..., force=True)`, `CliRunner` `analyze --force` and exit-code-1 error formatting on `ValueError`/`FileNotFoundError`, `replace_ghidra_project` handling fresh target, partial existing target (`.gpr` without `.rep`), stale `.new`/`.old` pre-cleanup, and rollback preserving prior project on analysis exception and mid-swap failure; test `apply_analyzer_profile` raising `ValueError` on unknown option with `endTransaction(tx_id, False)` rollback and zero `setBoolean` mutations.
* `cli/tests/test_database.py`: Test `is_extract_db_complete` with `min_extracted_at` older, equal, newer, missing `extracted_at`, and `None`; test `finalize_extract_staging_db` leaves `.sqlite.staging` without `completed = 'true'` when `_verify_foreign_keys` fails (existing `test_forward_thunk_promotes_cleanly_on_finalize` and `test_finalize_rejects_foreign_key_violations_before_promotion` remain green untouched).
* `cli/tests/test_extract.py`: Test stale `analyzed_at > extracted_at` triggers re-extraction in both `extract` and `_build_enriched_ghidra_project`; test `funcs_total != core_functions_count` raises `RuntimeError` without promoting `.sqlite.staging` or overwriting existing `.sqlite`; test `open_ghidra` opens `.twdll/analyze/<bin>.gpr` directly (`built=False`) when `ENRICH_PASSES[binary] == ()` and rebuilds stale enriched `.gpr` when `ENRICH_PASSES[binary]` is non-empty.
* `cli/tests/test_ghidra_extract.py`: Test `_CachedDecompileBridge` fallback invokes callback once across multiple workers/recycles on reflection exception and does not trigger when `program` lacks `getClass`.
* `cli/tests/test_tools_check.py`: Test `tools/check_extract.py --report` on named binary (writes `.report.json` + stdout) and explicit `.sqlite` path (stdout-only), plus unknown `--bad-flag` returning exit code `2`.

#### Phase 0 Checkpoint
* Local: `./tools/check` (`ruff format --check`, `ruff check`, `basedpyright` `0` errors, `import-linter`, `pytest`, `check_docs`, `cargo clippy --all-targets --offline -- -D warnings`, `cargo test --offline`).
* Remote (regression smoke on existing Linux artifacts):
  ```bash
  ./tools/remote check analyze attila_linux_64 && ./tools/remote check extract --report attila_linux_64 && ./tools/remote check extract attila_linux_64
  ```

---

### Phase 1 (Step 1): Pure-`pefile` Shared Verification Helper (`tools/_pe32.py`)

#### Target File Allowlist (Create / Modify)
* `tools/_pe32.py` *(Create)*
* `tools/check_binaries.py` *(Modify)*
* `tools/check_analyze.py` *(Modify)*
* `cli/tests/test_tools_check.py` *(Modify)*

#### Actionable Changes
1. **`tools/_pe32.py` (Create — `tools/` only, pure `pefile`, zero `iced-x86`, never imported by `cli/`):**
   * Define frozen `slots=True` dataclasses and public entrypoints:
     * `PeSectionInfo(name: str, rva: int, va: int, virtual_size: int, raw_size: int, initialized_size: int, bss_size: int, is_read: bool, is_write: bool, is_exec: bool)` where `initialized_size = min(virtual_size, raw_size)` and `bss_size = max(0, virtual_size - raw_size)`.
     * `PeRelocEntry(slot_va: int, target_va: int, source_section: str, target_section: str, source_is_exec: bool, target_is_exec: bool, target_in_sections: bool)` (filtered strictly to `IMAGE_REL_BASED_HIGHLOW`, `type == 3`).
     * `PeRttiCol(col_va: int, td_va: int, chd_va: int, bca_va: int, type_name: str, num_base_classes: int, vtable_slot0_va: int | None)` — validates 3-hop x86-32 MSVC RTTI (`signature == 0`, `td_va` inside readable non-exec section with `.?A` name, `chd_va` inside readable non-exec section with `1 <= num_base_classes <= 256`, `bca_va` inside readable non-exec section) and resolves `vtable_slot0_va` from any non-exec `HIGHLOW` pointer to `col_va` whose adjacent `col_ptr_va + 4` holds a non-exec-to-exec `HIGHLOW` relocation (slot 0 only; no delimiter-free vtable length guessing).
     * `PeImportEntry(iat_slot_va: int, dll_name: str, import_name: str | None, ordinal: int | None)`.
     * `Pe32Info(image_base: int, entry_point_va: int, sections: tuple[PeSectionInfo, ...], exec_root_vas: frozenset[int], non_exec_export_vas: frozenset[int], tls_callback_vas: tuple[int, ...], relocs: tuple[PeRelocEntry, ...], rtti_cols: tuple[PeRttiCol, ...], imports: tuple[PeImportEntry, ...], delay_import_count: int)`.
     * `inspect_pe32_file(path: Path) -> Pe32Info`: single-pass `pefile.PE(str(path), fast_load=False)` parser completing in `<10s` per DLL.
     * Helper `pe32_census_summary(info: Pe32Info) -> dict[str, object]`: returns additive zero-CFG census counts (`exec_roots`, `non_exec_exports`, `reloc_matrix`, `out_of_section_relocs`, `rtti_valid_cols`, `rtti_slot0_count`, `iat_import_count`, `delay_import_count`).
2. **`tools/check_binaries.py` (Modify):**
   * Import `inspect_pe32_file` and `pe32_census_summary` from `_pe32`.
   * Replace duplicate PE section/reloc/RTTI parsing and remove all hardcoded section-name filters (`".text"` at `L258`, `(".rdata", ".data")` at `L258`/`L272`, `".rdata"` at `L290`).
   * Preserve every existing baseline key in `inspect_pe32(path)` (`0` diffs on all 4 binaries) while appending additive `pe32_census` summary keys under `--report`.
3. **`tools/check_analyze.py` (Modify):**
   * Delegate offline PE32 reloc/section/root parsing to `inspect_pe32_file` from `_pe32`.
4. **`cli/tests/test_tools_check.py` (Modify):**
   * Update `_load_tool_module` (`test_tools_check.py:44-52`) to ensure `str(_TOOLS_DIR)` is present on `sys.path` before `spec.loader.exec_module(module)` so sibling `import _pe32` inside `tools/check_*.py` works under `pytest` (`cwd=cli/`) without breaking existing `test_check_binaries_*` or `test_check_analyze_*` tests.

#### Phase 1 Unit Test Plan
* `cli/tests/test_tools_check.py`: Unit-test `tools/_pe32.py` on synthetic minimal PE32 binaries covering permission-flag section classification, `.data` initialized vs. `BSS` tail separation, executable vs. non-executable exports (including `attila_windows_32`-style data exports), out-of-section `HIGHLOW` relocations, valid vs. broken 3-hop MSVC RTTI chains + slot 0 extraction, named/ordinal IAT entries, and `delay_import_count`.

#### Phase 1 Checkpoint
* Local: `./tools/check` (`0` errors).
* Remote:
  ```bash
  ./tools/remote check binaries && ./tools/remote check binaries --report
  ```
  Verify `0` diffs on existing baseline keys across all 4 staged binaries and record `<10s` zero-CFG census counts (including `delay_import_count`) for all 3 Windows DLLs.

---

### Phase 2 (Step 2): Raw `attila_windows_32` Baseline, `@analyze_rule` Gates & Profile Tuning

#### Target File Allowlist (Modify Only)
* `tools/check_analyze.py`
* `cli/src/twdll/_ghidra/profiles.py`
* `cli/tests/test_analyze.py`
* `cli/tests/test_tools_check.py`
* `docs/re/attila_windows_32/analysis.md`
* `docs/re/rome2_windows_32/analysis.md`
* `docs/re/tob_windows_32/analysis.md`

#### Actionable Changes
1. **`tools/check_analyze.py`:**
   * Print parsed `Analysis Times.Times` in `_print_report_summary` (~5 lines).
   * After inspecting the raw `attila_windows_32` baseline `.gpr`, align PE32 `_extract_binary_sections` / `_collect_section_parity` with Ghidra 12.2's observed `PeLoader` memory blocks (including `.data` initialized + `BSS` splits).
   * Register explicit `@analyze_rule` gates:
     * `pe32_reloc_table_parity` (`arch=BinaryArch.PE32`, `requires_program=True`): 1:1 set equality of `(slot_va, mem.getInt(addr) & 0xFFFFFFFF)` for `reloc.getType() == 3` against `tools/_pe32.py`.
     * `pe32_exec_roots` (`arch=BinaryArch.PE32`, `requires_program=True`): every `exec_root_vas` entry is an exact Ghidra function entry point.
     * `pe32_rtti_slot0` (`arch=BinaryArch.PE32`, `requires_program=True`): every non-null `rtti_cols.vtable_slot0_va` is an exact Ghidra function entry point.
     * `pe32_reloc_data_to_text_defined` (`arch=BinaryArch.PE32`, `requires_program=True`): every non-exec-to-exec `HIGHLOW` relocation target has `listing.getInstructionAt(addr) is not None` and `fm.getFunctionContaining(addr) is not None`.
     * `pe32_direct_branch_closure` (`arch=BinaryArch.PE32`, `requires_program=True`): iterate Ghidra's decoded `Instruction` units via `check_analyze.py`'s existing `iced_x86` import; direct `CALL` lands on a function entry (excluding `call $+5` where `target == next_ip`); direct `JMP`/`Jcc` lands on a defined instruction inside a function body. (Scoped to `PE32` so `attila_linux_64`'s `52` documented post-`__cxa_throw` unreachable `jmp` tails stay unaffected.)
     * `pe32_ret_imm16_boundary_consistency` (`arch=BinaryArch.PE32`, `requires_program=True`): iterate `fn.getBody().getAddressRanges()` with `iced_x86` and fail if any function contains `> 1` distinct non-zero `RET imm16` immediate values.
     * Cross-arch (`arch=None`, `requires_program=True`): promote existing `overlapping_body_pairs == 0`, `null_target_thunks == 0`, `exec_mismatches == 0`, and zero functions outside initialized executable sections (excluding uninitialized synthetic `EXTERNAL` blocks via `not block.isInitialized()`, preserving `attila_linux_64`).
2. **Remote Baseline Execution & Profile Tuning (`cli/src/twdll/_ghidra/profiles.py`):**
   * Run raw default Ghidra 12.2 (`_WINDOWS_32_PROFILE.analyzer_options == ()`) on `attila_windows_32`.
   * Run bounded A/B experiments disabling only built-in analyzers that either cause `> 0` `@analyze_rule` failures or error bookmarks, or consume `>= 5%` of total analysis time with `0` net recovered valid functions.
   * Populate `_WINDOWS_32_PROFILE.analyzer_options` from those measurements and cross-check on `rome2_windows_32` and `tob_windows_32`; add per-binary overrides only if a shared option produces a failure or error bookmark on one binary.
   * Inspect `attila_windows_32.gpr` directly (via a read-only `/tmp` snippet) to record RTTI `symbols` coverage, relocation `xrefs` coverage, and IAT external-symbol representation (settling Open Question 3).
3. **`cli/tests/test_analyze.py` & `cli/tests/test_tools_check.py`:**
   * If `_WINDOWS_32_PROFILE.analyzer_options` becomes non-empty, update `test_analyze_pe32_keeps_dwarf_option_untouched` (`test_analyze.py:208-228`) to assert the locked Windows options are applied while `"DWARF"` remains untouched.
   * Unit-test `pe32_direct_branch_closure` (including `call $+5` exemption) and `pe32_ret_imm16_boundary_consistency` (single `RET imm16`, `0xC3` + `RET imm16`, conflicting `RET imm16`) in `test_tools_check.py`.
4. **Baseline Documentation:**
   * Record `SHA256`-backed Step 2 baseline timings, analyzer A/B deltas, loader parity results, and measured gaps in `docs/re/attila_windows_32/analysis.md`, `docs/re/rome2_windows_32/analysis.md`, and `docs/re/tob_windows_32/analysis.md`.

#### Phase 2 Checkpoint
* Local: `./tools/check` (`0` errors).
* Remote Linux regression gate (`0` violations required):
  ```bash
  ./tools/remote check analyze attila_linux_64
  ```
* Remote Windows baseline measurement (records exact baseline counts and any remaining PE32 gaps that feed Step 3):
  ```bash
  ./tools/remote run analyze --force attila_windows_32 && ./tools/remote check analyze --report attila_windows_32 && ./tools/remote check analyze attila_windows_32
  ```
  Repeat cross-check on `rome2_windows_32` and `tob_windows_32`.

---

### Post-Baseline Phases (Steps 3–5): Decision Gates Before Coding

No production files for Steps 3–4 are created or modified until Phase 2 completes and produces real numbers on `.twdll/analyze/attila_windows_32.gpr`:

1. **Step 3 (`[B3]` — Conditional on Phase 2 PE32 gaps):**
   * Write a brief post-Step-2 addendum locking exact pass filenames (`cli/src/twdll/_ghidra/analyze_passes/*.py`), `AnalyzePassName(StrEnum)` in `cli/src/twdll/domain.py`, algorithms, round caps, and `import-linter` contract (added only when `>= 2` submodules exist under `analyze_passes/`).
   * Prototype each pass in `/tmp` via `open_ghidra_program_copy`, ship one isolated pass + gate per session, and verify `./tools/remote check analyze <target>` reaches `0` violations across `attila_windows_32`, `rome2_windows_32`, and `tob_windows_32` plus `attila_linux_64`.
2. **Step 4 (`[B4]` — Gated on Phase 2 Question 3 & `/tmp` Pilot):**
   * Run a disposable `/tmp` script calling `extract_passes.iter_pseudocode` on `attila_windows_32` (top-N largest + stratified slice + cached vs. uncached comparison) to measure peak RAM, retry timeout (`90s` vs. `600s`), `BADSPACEBASE`, and `ok_ratio`.
   * Write a brief post-Step-2 addendum locking:
     * `database.init_extract_staging_db(staging_path: Path, *, spec: BinarySpec) -> None` and migration of all 12 existing call sites (`extract.py:279, 311`, 10 calls + `test_core_only_ddl_and_staging_writer_roundtrip` in `cli/tests/test_database.py`, and `_seed_valid_extract_db` in `cli/tests/test_tools_check.py:55-128`).
     * Exact `PE_EXTRACT_DDL` tables, `@dataclass(frozen=True, slots=True)` row classes with `Address` types in `domain.py`, writer batch methods in `database.py`, and isolated 1-file extract passes scheduled *before* `run_pseudocode` in `extract_passes/__init__.py`.
     * Separate SQL check inside `tools/check_extract.py:_rule_function_section_bounds` asserting zero rows match `s.name != 'EXTERNAL' AND (s.is_exec = 0 OR s.is_initialized = 0)`, plus empirically calibrated PE32 `@extract_rule` gates (verifying raw-byte `iced-x86` checks only on contiguous functions `end_address - address + 1 == byte_size` while checking row conservation and constraints across all rows).
3. **Step 5 (`[B5]` — Full 3-Game Production Run & Closeout):**
   * Run full remote analysis, extraction, and verification across all three Windows targets:
     ```bash
     ./tools/remote run analyze --force attila_windows_32 rome2_windows_32 tob_windows_32
     ./tools/remote check analyze --report attila_windows_32 rome2_windows_32 tob_windows_32
     ./tools/remote check analyze attila_windows_32 rome2_windows_32 tob_windows_32
     ./tools/remote run extract --force attila_windows_32 rome2_windows_32 tob_windows_32
     ./tools/remote check extract --report attila_windows_32 rome2_windows_32 tob_windows_32
     ./tools/remote check extract attila_windows_32 rome2_windows_32 tob_windows_32
     ./tools/remote check extract attila_linux_64
     ```
   * Record `SHA256`-backed results in `docs/re/attila_windows_32/analysis.md`, `docs/re/rome2_windows_32/analysis.md`, and `docs/re/tob_windows_32/analysis.md`, delete completed `[B1]`–`[B5]` lines from `PLAN.md`, and verify `./tools/check` passes locally.

---

### Post-Step-2 Addendum: Empirical Baseline & Locked Step 3 Pass Spec

#### Settled Empirical Measurements (`attila_windows_32`, `SHA256: 8a40cbcf...`, Ghidra 12.2)
* **Default `_WINDOWS_32_PROFILE` (`analyzer_options=()`):** Completed in `1075.5s` (`1053.1s` Ghidra analysis). Zero built-in analyzers consumed `>= 5%` with `0` net valid functions; zero overlaps, zero null thunks, zero `RET imm16` conflicts, `92/92` RTTI COLs and vtables named in `symbols`, `58/58` exec roots and `92/92` RTTI slot-0 entries present, `482,184/482,184` (`100%`) `HIGHLOW` relocation parity with `tools/_pe32.py`. `_WINDOWS_32_PROFILE.analyzer_options` remains `()`.
* **`PeLoader` Memory Blocks:** Ghidra 12.2 maps all `9/9` PE sections rounded up to `SectionAlignment` (`4096` B) as initialized blocks plus synthetic `Headers` (`0x10000000`) and `tdb` (`0xffdff000`); `tools/check_analyze.py` aligns PE32 parity keys to `SectionAlignment`.
* **Measured Baseline Gaps:** `23,550/37,050` non-exec-to-exec `HIGHLOW` code targets lacked a Ghidra function (`20,671` loose instructions + `2,879` un-disassembled; `2` targets at `0x10001000`/`0x10001070` are embedded pointer-table relocation slots themselves and excluded by PE physics), `1` direct `CALL` (`0x11a384bc -> 0x11a37850`) was blocked by a 1-byte `undefined1` data unit, `38,659` direct `JMP`/`Jcc` instructions lacked closure (`38,657` inside loose instructions + `2` inside functions), and `8,438/138,252` non-exec-to-exec relocation slots lacked `DATA` xrefs.
* **Settled Open Question 3 Inputs for Step 4:** `delay_import_count == 0` across all 3 Windows DLLs; `92/92` RTTI COLs/vtables already reside in `symbols` (no `pe_rtti_cols` table needed); `682/682` PE IAT slots carry Ghidra `ExternalReference`s (`lib` + name or `Ordinal_*`) while `core_tables.py` drops non-memory external references (confirming `pe_imports` value in Step 4).

#### Locked Step 3 Pass (`pe32_reloc_recovery`)
* **Module & Registration:** `cli/src/twdll/_ghidra/analyze_passes/pe32_reloc_recovery.py` (`AnalyzePassName.PE32_RELOC_RECOVERY = "pe32_reloc_recovery"`), registered in `ANALYZE_PASSES` for `ATTILA_WINDOWS_32`, `ROME2_WINDOWS_32`, and `TOB_WINDOWS_32` (`ATTILA_LINUX_64` remains `()`). Zero `pefile` or `tools/` imports.
* **Algorithm (single transaction, `max_rounds = 4`):**
  1. Read `IMAGE_REL_BASED_HIGHLOW` (`type == 3`) relocations from `program.getRelocationTable()` and initialized executable block bytes from `program.getMemory()`; filter non-exec-to-exec targets excluding VAs that are themselves `HIGHLOW` relocation slots.
  2. Round 1: clear generic `undefined*` data blocking `d2e` targets, batch-disassemble via `DisassembleCommand`, and create missing functions via `CreateFunctionCmd` in sorted VA order.
  3. Rounds `1..max_rounds`: scan direct near `CALL` (excluding `call $+5`) and `JMP`/`Jcc` instructions via `iced_x86`; clear generic `undefined*` data blocking `CALL` targets, batch-disassemble missing targets, and create missing functions until a round produces `0` mutations.
  4. Add missing `RefType.DATA` (`SourceType.ANALYSIS`) memory references for all non-exec-to-exec `HIGHLOW` code-pointer slots.
* **Prototype Measurement (`attila_windows_32.gpr` copy):** Converged in `3` rounds (`42.72s`), raising `ram_functions` from `86,295` to `113,969` (`+27,674`), `.text` function coverage from `86.91%` to `95.34%`, `undefined_non_pad` from `450,691` B to `51,600` B, adding `8,438` `DATA` xrefs, and passing **`8/8` `@analyze_rule` gates (`0` violations)**.

#### Locked Step 4 Additive PE32 SQLite Tables (`PE_EXTRACT_DDL`)
* **Gating:** `database.init_extract_staging_db(staging_path, *, spec: BinarySpec)` applies `PE_EXTRACT_DDL` strictly when `spec.arch == BinaryArch.PE32` (`CORE_EXTRACT_DDL` and `attila_linux_64.sqlite` untouched).
* **Tables (`STRICT`):**
  1. `pe_imports(iat_slot_address PK, dll_name, import_name, ordinal)` — exact IAT slots from Ghidra non-exec `ExternalReference`s (`Ordinal_<N>` parsed into `ordinal`).
  2. `pe_function_exits(function_address PK FK -> functions, ret_count, callee_pop_bytes, has_ret_zero, has_ret_imm16, has_tail_jump, has_int3_or_ud2)` — raw `iced_x86` exit mechanics per memory function (`functions.calling_convention` untouched).
  3. `pe_reloc_code_ptrs(slot_address PK, target_address, source_section, target_function_address FK -> functions)` — flat non-exec-to-exec `HIGHLOW` pointer table rows (excluding targets that are themselves `HIGHLOW` slots; zero vtable grouping heuristics).
* **Pass Schedule & Gates:** `cli/src/twdll/_ghidra/extract_passes/pe32_metadata.py` (`ExtractPassName.PE32_METADATA`) runs after `run_core_tables` and before `run_pseudocode`. `tools/check_extract.py` enforces non-`EXTERNAL` `is_exec = 1 AND is_initialized = 1` in `function_section_bounds` plus `pe32_tables_and_physics` (1:1 IAT parity, 1:1 `pe_reloc_code_ptrs` parity, and independent raw-byte `iced_x86` verification of `callee_pop_bytes` on contiguous functions).

--------------------------------------------------------------------------------

*Drafted with EGM*
