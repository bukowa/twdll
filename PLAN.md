# `twdll` Master Roadmap & Active Queue

> Open tasks live below; when a task `[ID]` finishes, delete its line here, record verified engine facts in `docs/re/` with binary `SHA256`, and reference `[ID]` in the commit message.

## 1. Project Stages

- **Stage 1–2 (Frozen Baseline):** Existing C++/Lua extender (`src/`, `CMakeLists.txt`, root `tests/`, LDoc under `docs/{attila,rome2,lua}/`, `docs/CMakeLists.txt`, `docs/engine_tweakers_inventory.md`). Frozen until Stage 2.5 extraction is complete.
- **Stage 2.5 (Active Local RE Pipeline):** Cross-platform Ghidra-only Python 3.12+ CLI (`cli/`), Rust ELF64 DWARF exporter (`tools/twdll-dwarf/`), and deterministic verification gates (`./tools/check`).
- **Stage 3 (Shelved Until Post-Extract):** Universal early loader (`winmm.dll`), pure-C 3-game Plugin SDK, and Campaign AI telemetry hooks.

## 2. Active Stage 2.5 Queue

- [ ] **[A1]** Inspect fresh `attila_linux_64.sqlite` and enforce conservation accounting in `tools/check_extract.py` (`COUNT(pseudocode) == COUNT(functions)`, `skipped` only on `is_initialized = 0`, `0` unallowlisted `timeout`/`error`, full accounting of remaining unlinked `_ZTV*`, `null_vt_poly`, and Pass 1–4 counters).
- [ ] **[A2]** Audit existing 64-bit enrich passes 1-by-1 (`dwarf_types`, `dwarf_signatures`, `dwarf_layouts`, `dwarf_locals`) to eliminate heuristic fallbacks and benchmark Ghidra 12.2 options.
- [ ] **[A3]** Pass `./tools/check`, `./tools/check analyze attila_linux_64`, and `./tools/check extract attila_linux_64` with `0` violations.
- [ ] **[B1]** Measure raw PE32 Ghidra baseline and harden `tools/check_analyze.py` across all 3 physical reachability channels (exports/entry/TLS, data + `.text` `IMAGE_REL_BASED_HIGHLOW` `.reloc` targets landing on function entry points, transitive `CALL`/`JMP` closure, `0` overlaps, and `.text` byte accounting).
- [ ] **[B2]** Empirically benchmark Windows 32-bit `ANALYZER_PROFILES`.
- [ ] **[B3]** Implement address-free PE32 function and `.reloc` `switch` jump-table recovery pass(es) in `_ghidra/analyze_passes/` passing `./tools/check analyze` across all 3 PE32 targets.
- [ ] **[B4]** Implement single-binary PE32 physical extractors (`.reloc` vtables, `C2 imm16` `callee_pop_bytes`, function exit kinds) paired with `@extract_rule` gates.
- [ ] **[B5]** Run full 3-game PE32 `analyze` + `extract` + `./tools/check` (`0` violations) and record `SHA256`-backed censuses in `docs/re/<binary>/analysis.md`.
- [ ] **[C1]** Ship read-only `twdll sql` (CLI + MCP) attaching completed `.twdll/extract/<binary>.sqlite` files via `?mode=ro` with `PRAGMA query_only = ON`, `set_authorizer` SELECT-only allowlist, timeout, and row cap.

## 3. Shelved Post-Extract Plans (`docs/plans/`)

| Plan | Status | Scope |
| :--- | :--- | :--- |
| [docs/plans/derive.md](docs/plans/derive.md) | **Shelved (post-extract)** | Structural fingerprinting and cross-binary symbol porting (`DeriveContext` + 1-file `derive_passes/` across `ELF64 -> PE32` and game patches) |
| [docs/plans/plugin_sdk.md](docs/plans/plugin_sdk.md) | **Shelved (post-extract)** | Brainstorm seed for 3-game early loader, pure-C Plugin SDK, 32-bit lifecycle test host, and `MESSAGE_REPORTER` hook candidates |

## 4. Verified RE Knowledge Base (`docs/re/`)

| Document | Scope |
| :--- | :--- |
| [docs/re/binaries.md](docs/re/binaries.md) | 4-binary `SHA256`, header, section, export, import, `.reloc`, and RTTI baseline + `SHA256` Drift Protocol |
| [docs/re/attila_linux_64/analysis.md](docs/re/attila_linux_64/analysis.md) | `attila_linux_64` compiler, Itanium/SysV ABI, DWARF v4, Ghidra 12.2 facts & verified non-bugs |
| [docs/re/attila_linux_64/battle_message_reporter.md](docs/re/attila_linux_64/battle_message_reporter.md) | DWARF-anchored `EMPIREBATTLE::MESSAGE_REPORTER` & `ENTITY_HIT_MESSAGE` layout and dispatch facts |
| [docs/re/rome2_windows_32/analysis.md](docs/re/rome2_windows_32/analysis.md) | `rome2_windows_32` MSVC `14.21` x86, `.reloc`, `FS:[0]` SEH, RTTI & Ghidra analysis facts |
| [docs/re/attila_windows_32/analysis.md](docs/re/attila_windows_32/analysis.md) | `attila_windows_32` binary, RTTI, SEH & Ghidra analysis facts |
| [docs/re/tob_windows_32/analysis.md](docs/re/tob_windows_32/analysis.md) | `tob_windows_32` binary, RTTI, SEH & Ghidra analysis facts |

## 5. Decisions That Still Hold

1. **Ghidra-Only Toolchain:** No IDA support (`--decompiler`, `.i64`); `twdll init` provisions portable Ghidra 12.2, Temurin JDK 25, and Rust 1.95 automatically.
2. **19-Table `STRICT` SQLite Schema:** 7 core + 12 `dwarf_*` tables enforce `STRICT`, domain `CHECK`s, `PRAGMA foreign_keys = OFF` during staging bulk loads, and atomic `PRAGMA foreign_key_check` before promotion. No speculative tables until empirically driven.
3. **Zero-Token Verification:** `./tools/check [all|py|rust|docs|binaries|analyze|extract]` is the sole definition of done.

## 6. Rejected Paths (Do Not Revisit Without New Evidence)

- **Git-ref / orphan-branch agent memory & pub/sub event streams** (`beads`, `git-bug`, JSONL cursors, daemons): unnecessary infrastructure; plain Markdown and Git commits suffice.
- **LLM-swarm decompiler auditing** (`tools/ghidra-audit/`, `golden_set.json`): produced ~35–45 false positives per ~134 findings; replaced by `<12s` deterministic `./tools/check`.
- **Monolithic always-on `.agents/rules/binary-physics.md`:** burned ~2.5k tokens/turn and mixed immutable facts with Ghidra internals; replaced by on-demand `docs/re/`.
- **Pass 4 CPU-register local injection (`Variant A`):** `-O2` compiler temporaries collide in `1,161` (`32%`) functions; stack locals + inline `PRE` comments (`Variant B`) yield `0` SSA merge errors.
- **Importing external stripped Linux `.so` libraries into Ghidra:** `92.3%` of unmatched `.plt` calls hit 5 C++/ABI helpers and retail `.so` binaries are stripped.
- **Multi-decompiler `IDA` abstraction & `Quint` formal verification:** YAGNI for pre-release `twdll`.
