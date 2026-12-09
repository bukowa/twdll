# `twdll` Master Roadmap & Active Queue

> Open tasks live below; when a task `[ID]` finishes, delete its line here, record verified engine facts in `docs/re/` with binary `SHA256`, and reference `[ID]` in the commit message.

## 1. Project Stages

- **Stage 1–2 (Active C++/Lua Extender):** Existing 32-bit Attila C++/Lua extender (`src/`, `CMakeLists.txt`, root `tests/`, LDoc under `docs/attila/`, `docs/CMakeLists.txt`, `CHANGELOG.md`). Rome 2 (`src/rome2/`, `tests/rome2/`, `docs/rome2/`) remains frozen.
- **Stage 2.5 (Shipped Local RE Pipeline):** Cross-platform Ghidra-only Python 3.12+ CLI (`cli/`), Rust ELF64 DWARF exporter (`tools/twdll-dwarf/`), read-only SQLite Knowledge Base query engine (`twdll sql`), and deterministic verification gates (`./tools/check`).
- **Stage 3 (Shelved Post-Extract Plans):** Universal early loader (`winmm.dll`), pure-C 3-game Plugin SDK, and structural cross-binary symbol porting (`twdll derive`).

## 2. Active Stage 2.5 Queue

*(Empty — all Stage 2.5 extraction and read-only SQL query milestones are shipped; next milestones live in `docs/plans/` below.)*

## 3. Shelved Post-Extract Plans (`docs/plans/`)

| Plan | Status | Scope |
| :--- | :--- | :--- |
| [docs/plans/derive.md](docs/plans/derive.md) | **Shelved (post-extract)** | Structural fingerprinting and cross-binary symbol porting (`DeriveContext` + 1-file `derive_passes/` across `ELF64 -> PE32` and game patches) |
| [docs/plans/plugin_sdk.md](docs/plans/plugin_sdk.md) | **Shelved (post-extract)** | Brainstorm seed for 3-game early loader, pure-C Plugin SDK, 32-bit lifecycle test host, and `MESSAGE_REPORTER` hook candidates |

## 4. Verified RE Knowledge Base (`docs/re/`)

| Document | Scope |
| :--- | :--- |
| [docs/re/binaries.md](docs/re/binaries.md) | 4-binary `SHA256`, header, section, export, import, `.reloc`, and RTTI baseline + `SHA256` Drift Protocol |
| [docs/re/querying.md](docs/re/querying.md) | Read-only `twdll sql` agent playbook, UDF reference, verified SQL recipes, and schema gotchas |
| [docs/re/attila_linux_64/analysis.md](docs/re/attila_linux_64/analysis.md) | `attila_linux_64` compiler, Itanium/SysV ABI, DWARF v4, Ghidra 12.2 facts & verified non-bugs |
| [docs/re/attila_linux_64/battle_message_reporter.md](docs/re/attila_linux_64/battle_message_reporter.md) | DWARF-anchored `EMPIREBATTLE::MESSAGE_REPORTER` & `ENTITY_HIT_MESSAGE` layout and dispatch facts |
| [docs/re/rome2_windows_32/analysis.md](docs/re/rome2_windows_32/analysis.md) | `rome2_windows_32` MSVC `14.21` x86, `.reloc`, `FS:[0]` SEH, RTTI & Ghidra analysis facts |
| [docs/re/attila_windows_32/analysis.md](docs/re/attila_windows_32/analysis.md) | `attila_windows_32` binary, RTTI, SEH & Ghidra analysis facts |
| [docs/re/tob_windows_32/analysis.md](docs/re/tob_windows_32/analysis.md) | `tob_windows_32` binary, RTTI, SEH & Ghidra analysis facts |

## 5. Decisions That Still Hold

1. **Ghidra-Only Toolchain:** No IDA support (`--decompiler`, `.i64`); `twdll init` provisions portable Ghidra 12.2, Temurin JDK 25, and Rust 1.95 automatically.
2. **`STRICT` SQLite Schema (7 Core + 12 `dwarf_*` + 3 `pe_*`):** All tables enforce `STRICT`, domain `CHECK`s, `PRAGMA foreign_keys = OFF` during staging bulk loads, and atomic `PRAGMA foreign_key_check` before promotion. No speculative tables until empirically driven.
3. **Zero-Token Verification:** `./tools/check [all|py|rust|docs|binaries|analyze|extract]` is the sole definition of done.

## 6. Rejected Paths (Do Not Revisit Without New Evidence)

- **Git-ref / orphan-branch agent memory & pub/sub event streams** (`beads`, `git-bug`, JSONL cursors, daemons): unnecessary infrastructure; plain Markdown and Git commits suffice.
- **LLM-swarm decompiler auditing** (`tools/ghidra-audit/`, `golden_set.json`): produced ~35–45 false positives per ~134 findings; replaced by `<12s` deterministic `./tools/check`.
- **Monolithic always-on `.agents/rules/binary-physics.md`:** burned ~2.5k tokens/turn and mixed immutable facts with Ghidra internals; replaced by on-demand `docs/re/`.
- **Pass 4 CPU-register local injection (`Variant A`):** `-O2` compiler temporaries collide in `1,161` (`32%`) functions; stack locals + inline `PRE` comments (`Variant B`) yield `0` SSA merge errors.
- **Importing external stripped Linux `.so` libraries into Ghidra:** `92.3%` of unmatched `.plt` calls hit 5 C++/ABI helpers and retail `.so` binaries are stripped.
- **Multi-decompiler `IDA` abstraction & `Quint` formal verification:** YAGNI for pre-release `twdll`.
