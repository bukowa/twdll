# Reverse-Engineering Pipeline Plan (`analyze` & `extract`)

- **Status:** Active
- **References:** [SPEC.md](../../SPEC.md), [docs/re/binaries.md](../re/binaries.md), [docs/re/abi_elf64.md](../re/abi_elf64.md), [docs/re/abi_pe32.md](../re/abi_pe32.md)
- **Scope:** `cli/src/twdll/{analyze,extract,database}.py`, `cli/src/twdll/_ghidra/`, `tools/twdll-dwarf/`, and `tools/check*.py`.

---

## 1. Decisions

- **Ghidra-Only + Native Binary Physics:** Dropped dead `Decompiler.IDA`, `--decompiler`, `--ida-dir`, `.i64`, and `ghidra_` artifact prefixes. `twdll init` provisions portable Ghidra 12.2 + Temurin JDK 25 + Rust 1.95 automatically.
- **`Thin Closed Core + Modular Pass Slots`:** `analyze.py`, `extract.py`, `_ghidra/runtime.py`, and `tools/check.py` remain closed; arch-specific logic lives in `_ghidra/profiles.py` and isolated 1-file pass slots under `_ghidra/{analyze,enrich,extract}_passes/`, enforced by 10 `import-linter` contracts.
- **19-Table `STRICT` + `DEFERRABLE FK` Schema First:** Hardened all 7 core + 12 `dwarf_*` tables before adding any speculative PE32 or derivation tables.
- **Zero-Token Deterministic Gates:** `./tools/check [all|py|rust|binaries|analyze|extract]` replaces LLM-swarm auditing (`tools/ghidra-audit/`, `golden_set.json`).
- **Pass 4 Stack Locals + `PRE` Comments Only (`Variant B`):** Rejected CPU-register `LocalVariableImpl` (`Variant A` collided on `1,161` functions under `-O2`).
- **Skip External Linux `.so` Imports:** Retail Steam `.so` files are stripped and `92.3%` (`37,030 / 40,108`) of unmatched `.plt` calls hit 5 C++/ABI runtime helpers; uninitialized `EXTERNAL` stubs return `DecompileStatus.SKIPPED`.
- **Keep Real C++ Names in SQLite:** Do not copy `aeterna-roma`'s `decomp_fn_<addr>` renaming; `twdll` keys tables by integer `address` and keeps human/AI-readable C++ names in `c_code`.
- **Pause Full 64-Bit Re-Extraction Until Queue A Pass Re-Audit:** `.twdll/analyze/` and `.twdll/extract/` were wiped cleanly in Slice 3; full 30-minute `attila_linux_64` extraction runs after Queue A audits settle any pass improvements.

---

## 2. Status / Done

- **Phase A & B (`09bd835`, `265c0c6`, `47dfa4e`, `d1b395e` — Tasks 1–6):**
  - Built deterministic `./tools/check analyze` and `./tools/check extract` gates and deleted legacy `tools/ghidra-audit/` (`-4,212` lines).
  - Fixed Itanium virtual-inheritance `_ZTV*` header shift (`+0x18` on `767` classes), `-fno-rtti` Wwise primary/secondary vtables (`255` classes, `29` secondary), and `.bss` `SHT_NOBITS` copy-reloc skipping (`11` symbols) in `tools/twdll-dwarf/src/vtable.rs`.
  - Fixed deep `typedef`/`const`/`volatile` parameter alignment (`24` functions) and `12B` `std::tuple` empirical `RDI` return triviality (`pass3.sig_apply_err: 4 -> 0`) in `tools/twdll-dwarf/src/dwarf.rs`.
  - Raised `DecompileOptions.setMaxPayloadMBytes` floor to `512 MiB` (fixing `0x420280` & `0x1170730`), skipped uninitialized `EXTERNAL` stubs (`DecompileStatus.SKIPPED`, eliminating `434/434` bogus `halt_baddata` bodies), and dropped Pass 4 register-local injection (`0` `Unable to merge symbol` warnings, `0` Pass 1–4 errors).
  - Recovered template & local `_ZTV*` vtables via exact Itanium mangled class key `P` (`_ZTVN{P}E`/`_ZTV{P}` `<->` `DW_AT_linkage_name`) + unique destructor fallback + strict `1:1` canonical `vtable_address` (`11,801 / 11,846` [`99.62%`] readable `_ZTV*` linked, `+4,239` incl. `4,192` templates and `28` `_ZTVZ*` classes; `null_vt_poly`: `4,946 -> 753`).
- **Refactoring Slices 1–4:**
  - **Slice 1:** Removed `Decompiler.IDA`, restructured `_ghidra/` into `runtime.py`, `profiles.py`, `analyze_passes/`, `enrich_passes/`, `extract_passes/`, added uniform `PassStats`, locked 10 `import-linter` contracts, and split `test_ghidra_dwarf.py` into per-pass test files + `cli/tests/fixtures/ghidra_fakes.py`.
  - **Slice 2:** Hardened all 19 tables in `cli/src/twdll/database.py` and 12 DWARF tables in `tools/twdll-dwarf/src/db.rs` with `STRICT`, 29 boolean `CHECK`s, domain `CHECK`s, 24 `DEFERRABLE INITIALLY DEFERRED` FKs, `ExtractStagingWriter.transaction()`, and `PRAGMA foreign_key_check`.
  - **Slice 3:** Added `pefile` + `pyelftools`, implemented `./tools/check binaries [--report]`, replaced manual `struct.unpack_from` parsers in `check_analyze.py`/`check_extract.py`, added `schema_strict_and_foreign_keys` rule, and ran `./twdll clean analyze && ./twdll clean extract`.
  - **Slice 4:** Synchronized `AGENTS.md`, `SPEC.md`, `PLAN.md`, `docs/plans/*`, `docs/re/*`, and deleted obsolete docs.

---

## 3. Open

### Queue A — 1-by-1 Re-Audit & Full Sign-Off of Existing 64-Bit Pipeline (`attila_linux_64`)

- [ ] **A1. Audit `twdll-dwarf` residual gaps & conservation:** Inspect the remaining `45 / 11,846` unlinked readable `_ZTV*` symbols, `753` `null_vt_poly` classes, and Pass 1–4 skip counters (`unresolved_fallback`, `member_oob`, `member_overlap_skip`, `sec_vtbl_skipped_overlap`, `no_ghidra_func`, `local_stack_oob`). Decide whether to keep JSON telemetry or add relational conservation reporting (`APPLIED | EXCLUDED_BY_ABI | DEFECT`).
- [ ] **A2. Re-audit existing 64-bit passes 1-by-1 & evaluate Ghidra 12.2 wins:** Audit `dwarf_types`, `dwarf_layouts`, `dwarf_signatures`, `dwarf_locals`, `core_tables`, and `pseudocode` one pass per session. Benchmark unapplied Ghidra 12.2 internals research notes before adopting:
  - `decomp.toggleSyntaxTree(False)` in `_DecompileWorker.__init__` (skips `<ast>`/`<highlist>` IPC XML while preserving identical `getC()` output; note `ParallelDecompiler` is incompatible with `jpype.JProxy` because `DecompilerCallback<R>` is an abstract class).
  - `program.getDBHandle().setMaxUndos(0)` + `program.clearUndo(False)` on opened disposable `ProgramDB` copies (eliminates 50-checkpoint `BufferMgr` undo bloat during Pass 1–4).
  - `DecompileOptions` readability flags (`setNullToken(True)`, `setInplaceTokens(True)`, `setMaxWidth(100)`, `setAnalyzeForLoops(True)`).
  - Brief retry loop on `shutil.rmtree` inside `ghidra_temp_dir` teardown on Windows for transient `WinError 32` while JVM releases `RandomAccessFile` handles.
  - Known ceiling: `DataTypeManagerDB`/`FunctionManagerDB` hardcode `DbCache(10)` sharing `ProgramDB.lock`, capping single-JVM throughput at ~37–55 funcs/s (4–8 workers saturate the lock).
- [ ] **A3. Full `attila_linux_64` analyze + extract sign-off:** Run `./twdll analyze attila_linux_64` -> `./tools/check analyze attila_linux_64` -> `./twdll extract attila_linux_64` -> `./tools/check extract attila_linux_64` (`0` violations across all 7 rules).

### Queue B — Empirical 32-Bit Windows PE32 Pipeline (`rome2_windows_32`, `attila_windows_32`, `tob_windows_32`)

- [ ] **B1. Raw PE32 baseline:** Run default `./twdll analyze` on one staged PE32 DLL and measure exact `.reloc` data->`.text` function gap via `./tools/check analyze <binary>`.
- [ ] **B2. Evaluate `ANALYZER_PROFILES[BinaryArch.PE32]`:** Research candidate from Ghidra 12.2 internals (unapplied — verify empirically before adopting):
  - *Keep enabled:* `Windows x86 PE RTTI Analyzer`, `Decompiler Switch Analysis`, `X86 Function Callee Purge`, `Windows x86 PE Exception Handling`, `Demangler Microsoft`.
  - *Disable:* `Call Convention ID` (slow bottom-up decompile), `Non-Returning Functions - Discovered` (false positives destroy valid disassembly), `Stack` (heavy DB churn), `PDB Universal` / `PDB` (no retail PDBs).
- [ ] **B3. PE32 `.reloc` missing-function recovery pass (`_ghidra/analyze_passes/`):** Scan 4-byte-aligned `.rdata`/`.data` `IMAGE_REL_BASED_HIGHLOW` pointers targeting undefined `.text` addresses, filter out intra-function `switch` jump-table labels via non-overlapping flow bounds, and create clean functions (closing the ~22% / ~18k vtable-method gap; verify `0` overlaps via `./tools/check analyze`).
- [ ] **B4. PE32 physical fact extractors & `@extract_rule` gates:** Prototype and settle schema/passes for `.reloc`-backed `.rdata` vtables, `C2 imm16` `callee_pop_bytes`, calling convention/exit classification, and `FS:[0]` SEH / switch recovery, paired with `@extract_rule` checks (`C2 imm16` purge consistency, `0` `halt_baddata` in `.text`).
  - *Traps from `aeterna-roma` NOT to repeat:* never dump per-function markdown reports (keep per-entity facts in SQLite), never hand-RE middleware exports (`OC3Ent::Face`, `libcurl`, CRT), never hardcode pre-recovery function counts in unit tests, and avoid slow symbolic Java `ResolveIndirectCalls` inside Ghidra.
- [ ] **B5. Settle `docs/re/abi_pe32.md` empirical census:** Measure actual function counts, vtable counts, calling-convention splits, and warning breakdowns on the current staged `rome2_windows_32.dll`, `attila_windows_32.dll`, and `tob_windows_32.dll`.

### Deferred Post-Extract Options (Options Raised, None Chosen — To Discuss After Queue A & B)

- **Read-only `twdll sql` (`query.py`):** `:memory:` `uri=True` connection with `PRAGMA query_only = ON`, read-only `?mode=ro` attachment of completed `.twdll/extract/<binary>.sqlite` databases, allowlist `set_authorizer`, and `set_progress_handler` timeout (`SqlQueryResult` already exists in `domain.py`).
- **Cross-binary `twdll derive` (`.twdll/derive/`):** Match stripped PE32 functions/vtables to `attila_linux_64` via string/constant anchors, `.reloc` vtable topologies, callgraphs, and `callee_pop_bytes`, with explicit `[VERIFIED]` vs `[HYPOTHESIS]` provenance.
- **Convenience query commands (`search`, `show`) & multi-JVM decompiler scaling:** Only if direct SQL and single-JVM throughput prove insufficient.
