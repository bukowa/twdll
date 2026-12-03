# Reverse-Engineering Pipeline Plan (`analyze`, `extract` & `sql`)

- **Status:** Active
- **References:** [docs/re/binaries.md](../re/binaries.md), [docs/re/attila_linux_64/analysis.md](../re/attila_linux_64/analysis.md), [docs/re/rome2_windows_32/analysis.md](../re/rome2_windows_32/analysis.md), [docs/plans/derive.md](derive.md)
- **Scope:** `cli/src/twdll/{analyze,extract,database}.py`, `cli/src/twdll/_ghidra/`, `tools/twdll-dwarf/`, `tools/check*.py`, and post-extract read-only `twdll sql`.

---

## 1. Pipeline Decisions

- **Patch-Resilient Checks:** Never leave verification logic as one-off `/tmp` scripts; every binary-physics and byte-coverage check lives permanently in `./tools/check` so future game patches re-run end-to-end. Subsystem notes in `docs/re/<binary>/` record structural query anchors alongside `SHA256`-tagged VAs.
- **Pass 4 Stack Locals + `PRE` Comments Only (`Variant B`):** Rejected CPU-register `LocalVariableImpl` (`Variant A` collided on `1,161` functions under `-O2`).
- **Skip External Linux `.so` Imports:** Retail Steam `.so` files are stripped and `92.3%` (`37,030 / 40,108`) of unmatched `.plt` calls hit 5 C++/ABI runtime helpers; uninitialized `EXTERNAL` stubs return `DecompileStatus.SKIPPED`.
- **Post-Extract Query Interface (`twdll sql`):** Immediately after Queue A (64-bit) and Queue B (32-bit) pass `./tools/check`, ship a single read-only `twdll sql` command (CLI + MCP) attaching all completed `.twdll/extract/*.sqlite` files via `?mode=ro`. Cross-binary automated matching (`twdll derive`) is tracked in [docs/plans/derive.md](derive.md).

---

## 2. Status / Done

- **Phase A & B (`09bd835`, `265c0c6`, `47dfa4e`, `d1b395e` — Tasks 1–6):**
  - Built deterministic `./tools/check analyze` and `./tools/check extract` gates and deleted legacy `tools/ghidra-audit/` (`-4,212` lines).
  - Fixed Itanium virtual-inheritance `_ZTV*` header shift (`+0x18` on `767` classes), `-fno-rtti` Wwise primary/secondary vtables (`255` classes, `29` secondary), and `.bss` `SHT_NOBITS` copy-reloc skipping (`11` symbols) in `tools/twdll-dwarf/src/vtable.rs`.
  - Fixed deep `typedef`/`const`/`volatile` parameter alignment (`24` functions) and `12B` `std::tuple` empirical `RDI` return triviality (`pass3.sig_apply_err: 4 -> 0`) in `tools/twdll-dwarf/src/dwarf.rs`.
  - Raised `DecompileOptions.setMaxPayloadMBytes` floor to `512 MiB` (fixing `0x420280` & `0x1170730`), skipped uninitialized `EXTERNAL` stubs (`DecompileStatus.SKIPPED`, eliminating `434/434` bogus `halt_baddata` bodies), and dropped Pass 4 register-local injection (`0` `Unable to merge symbol` warnings, `0` Pass 1–4 errors).
  - Recovered template & local `_ZTV*` vtables via exact Itanium mangled class key `P` (`_ZTVN{P}E`/`_ZTV{P}` `<->` `DW_AT_linkage_name`) + unique destructor fallback + strict `1:1` canonical `vtable_address` (`11,801 / 11,846` [`99.62%`] readable `_ZTV*` linked, `+4,239` incl. `4,192` templates and `28` `_ZTVZ*` classes; `null_vt_poly`: `4,946 -> 753`).
- **Refactoring Slices 1–4 (`3b2caf5`, `960e905`, `08bddcf`, `2570bd7`):**
  - **Slice 1:** Removed `Decompiler.IDA`, restructured `_ghidra/` into `runtime.py`, `profiles.py`, `analyze_passes/`, `enrich_passes/`, `extract_passes/`, added uniform `PassStats`, locked 10 `import-linter` contracts, and split `test_ghidra_dwarf.py` into per-pass test files + `cli/tests/fixtures/ghidra_fakes.py`.
  - **Slice 2:** Hardened all 19 tables in `cli/src/twdll/database.py` and 12 DWARF tables in `tools/twdll-dwarf/src/db.rs` with `STRICT`, 29 boolean `CHECK`s, domain `CHECK`s, 24 `DEFERRABLE INITIALLY DEFERRED` FKs, `ExtractStagingWriter.transaction()`, and `PRAGMA foreign_key_check`.
  - **Slice 3:** Added `pefile` + `pyelftools`, implemented `./tools/check binaries [--report]`, replaced manual `struct.unpack_from` parsers in `check_analyze.py`/`check_extract.py`, and added `schema_strict_and_foreign_keys`.
  - **Slice 4:** Synchronized `AGENTS.md`, `PLAN.md`, `docs/plans/*`, and `docs/re/*`.

---

## 3. Open

### Queue A — 1-by-1 64-Bit Pipeline Sign-Off (`attila_linux_64`)

- [ ] **A1. Inspect fresh `attila_linux_64.sqlite` & enforce Conservation Accounting in `check_extract.py`:**
  - Read `meta['dwarf_injection_report']` and `pseudocode` status distribution from the extracted `attila_linux_64.sqlite`.
  - Tighten `tools/check_extract.py` so `COUNT(pseudocode) == COUNT(functions)`, `status = 'skipped'` occurs exclusively on `is_initialized = 0` sections, `status IN ('timeout', 'error')` is `0` (unless explicitly allowlisted by `(binary_sha256, address)` for proven upstream Ghidra defects), and account item-by-item for the remaining `45 / 11,846` unlinked `_ZTV*` symbols, `753` `null_vt_poly` classes, and Pass 1–4 skip/fallback counters.
- [ ] **A2. Re-audit existing 64-bit passes 1-by-1 (eliminate fallback guessing & benchmark Ghidra 12.2 wins):**
  - Remove silent heuristic fallbacks one pass per session:
    - `dwarf_types.py`: audit `_SIZE_FALLBACK_TYPES`, `unresolved_fallback -> void*`, and string-affix `is_sentinel_enumerator_name`.
    - `dwarf_signatures.py`: remove arbitrary free-register guessing (`INT_FALLBACK_REGS` / `FLOAT_FALLBACK_REGS`) when `storage_kind == 'none'` under `-O2` IPA-RA, and audit name-prefix `noreturn` heuristics.
    - `dwarf_layouts.py` & `dwarf_locals.py`: audit `member_oob`, `member_overlap_skip`, `sec_vtbl_skipped_overlap`, and `local_stack_oob` against exact ABI rules.
  - Benchmark unapplied Ghidra 12.2 performance/readability options before adopting (`toggleSyntaxTree(False)`, `setMaxUndos(0)` + `clearUndo(False)` on disposable copies, `DecompileOptions` flags, Windows `shutil.rmtree` `WinError 32` retry).
- [ ] **A3. Final `attila_linux_64` sign-off:** Pass `./tools/check all`, `./tools/check analyze attila_linux_64`, and `./tools/check extract attila_linux_64` with `0` violations under full conservation accounting.

### Queue B — Patch-Resilient 32-Bit Windows PE32 Pipeline (`rome2_windows_32`, `attila_windows_32`, `tob_windows_32`)

> **Implementation Reuse Guidance:** When building Queue B passes, inspect the working 32-bit Ghidra/PE32 analysis scripts in `/home/buk/repos/aeterna-roma/scripts/` (`RecoverGapFunctions.java`, `AnalyzeUndefinedCode.java`, `ClassifyUndefinedRuns.java`, `RepairOneSwitch.java`, `AnalyzeIndirectCalls.java`, `ExportCanonicalDecompiled.java`, and `.reloc` + `_initterm` + `CALL` discovery in `scripts/lift/live_extra.py`) and port **only** their deterministic, address-free binary-physics mechanics into `twdll` PyGhidra pass slots. Strictly discard hardcoded build VAs, byte-prologue guessing (`isStrong`/`isWeak`), mnemonic float-return guessing, hardcoded `pop_bytes = 0`, per-function markdown dumps, middleware hand-RE, and `decomp_fn_*` renaming.

- [ ] **B1. Raw PE32 baseline & full `check_analyze.py` gate hardening (before writing passes):**
  - Measure default Ghidra auto-analysis on a staged PE32 DLL.
  - Upgrade `tools/check_analyze.py` so PE32 function coverage checks all three physical reachability channels dynamically from the PE image:
    1. PE entry point (`AddressOfEntryPoint`), exports (`IMAGE_DIRECTORY_ENTRY_EXPORT`), and TLS callbacks.
    2. **All** `IMAGE_REL_BASED_HIGHLOW` `.reloc` targets pointing into `.text` — covering both non-executable data sections (`.rdata`, `.data`, `_RDATA`, `.rodata`, including CRT `_initterm`/`_initterm_e` initializer tables) **and** `.text` instruction `imm32` callback/SEH-handler operands (excluding intra-function `.reloc`-backed `switch` jump-table case targets and interior bytes of 4B `.reloc` slots).
    3. Transitive direct control-flow closure (`CALL rel32` and inter-function `JMP rel32`/`rel8`).
  - Enforce `0` overlapping function bodies, verify that `.rdata` vtable/initializer `.reloc` targets land on function **entry points** (not swallowed inside oversized preceding function bodies or split across `switch` labels), and emit a deterministic `.text` byte-accounting census (`size(.text) == function_bytes + cc_nop_padding_bytes + classified_data_or_dead_gaps`).
- [ ] **B2. Evaluate Windows 32-bit `ANALYZER_PROFILES`:** Empirically benchmark disabling slow/harmful analyzers (`Call Convention ID`, `Non-Returning Functions - Discovered`, `Stack`, `PDB Universal` / `PDB`) while keeping `Windows x86 PE RTTI Analyzer`, `Decompiler Switch Analysis`, `X86 Function Callee Purge`, `Windows x86 PE Exception Handling`, and `Demangler Microsoft`.
- [ ] **B3. Deterministic PE32 function & `.reloc` switch-table recovery pass(es) (`_ghidra/analyze_passes/`):**
  - Port address-free `.reloc` + `_initterm` + `.text` operand + transitive `CALL` function recovery and `.reloc`-backed `switch` jump-table repair (`JMP [reg*4 + disp32]` vs benign `JMP [reg+off]`/`JMP [iat]` tail jumps), achieving `0` violations in `./tools/check analyze` across all 3 PE32 targets.
- [ ] **B4. PE32 physical fact extractors & `@extract_rule` gates:**
  - Prototype and settle 100% single-binary PE32 physical extractors (e.g. `.reloc`-backed `.rdata` vtables referenced by constructor `*this = &vtbl` stores, machine `C2 imm16` `callee_pop_bytes`, and exact function exit kinds `ret` / `tail_jmp_*` / `int3`), paired with `@extract_rule` checks (`C2 imm16` stack-purge consistency, `0` `halt_baddata` in `.text`, full `pseudocode` conservation).
- [ ] **B5. Full 3-game PE32 extraction & per-binary empirical census:** Run `analyze` + `extract` + `./tools/check` (`0` violations) across `attila_windows_32`, `rome2_windows_32`, and `tob_windows_32`, and record exact `SHA256`-backed counts in `docs/re/<binary>/analysis.md`.

### Queue C — Read-Only Multi-Binary Query Interface for LLMs (`twdll sql`)

- [ ] **C1. Design & ship read-only `twdll sql` (`cli/src/twdll/query.py` + CLI + MCP):**
  - Open an in-memory `:memory:` SQLite connection (`uri=True`) attaching all completed `.twdll/extract/<binary>.sqlite` databases via `file:...?mode=ro` (`attila_linux_64`, `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`).
  - Enforce physical read-only safety: `PRAGMA query_only = ON`, strict `sqlite3.Connection.set_authorizer` allowlist (`SELECT` / `READ` / safe SQL functions only; block writes, `ATTACH`/`DETACH`, mutating `PRAGMA`s, and `load_extension`), `set_progress_handler` query timeout, and row-limit truncation (`SqlQueryResult` in `domain.py`).
  - Validate on real cross-binary RE queries (including Stage 3 Milestone 0 hook discovery) before starting [docs/plans/derive.md](derive.md) or unfreezing [docs/plans/plugin_sdk.md](plugin_sdk.md).
