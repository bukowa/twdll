# `twdll` Master Roadmap & Plan Index

> Each open item lives in one plan under `docs/plans/`; this file holds the top-level roadmap, architectural decisions that still hold, rejected paths, and the index of active/shelved plans. Verified engine facts live in `docs/re/`.

## 1. Project North Star & Stages

`twdll` enables Total War modders (`rome2`, `attila`, `tob`) and AI agents to reverse-engineer Warscape game internals locally into verified SQLite databases and build a shared C++ SDK, Lua script extender (`twdll.dll`), and coexisting DLL plugins without manual RE boilerplate.

- **Stage 1–2 (Frozen Baseline):** Existing C++/Lua extender (`src/`, `CMakeLists.txt`, root `tests/`, LDoc under `docs/{attila,rome2,lua}/`, `docs/CMakeLists.txt`, `docs/engine_tweakers_inventory.md`). Frozen until Stage 2.5 extraction is complete.
- **Stage 2.5 (Active — Local RE Pipeline):** Cross-platform Ghidra-only Python 3.12+ CLI (`cli/`), Rust ELF64 DWARF exporter (`tools/twdll-dwarf/`), and deterministic verification gates (`./tools/check`). See [docs/plans/pipeline.md](docs/plans/pipeline.md).
- **Stage 3 (Shelved Until Post-Extract):** Universal early loader (`winmm.dll`), pure-C 3-game Plugin SDK, and Campaign AI telemetry hooks.

## 2. Workstream Plans (`docs/plans/`)

| Plan | Status | Scope |
| :--- | :--- | :--- |
| [docs/plans/pipeline.md](docs/plans/pipeline.md) | **Active** | Queue A (`attila_linux_64` conservation gate + 1-by-1 pass audit), Queue B (patch-resilient 32-bit PE32 full `.reloc` + `CALL` + `.text` byte-accounting pipeline), and next step: read-only `twdll sql` (CLI + MCP) |
| [docs/plans/derive.md](docs/plans/derive.md) | **Shelved (post-extract)** | Framework seed for Structural Fingerprinting & Symbol Porting (`DeriveContext(source_db, target_db)` + 1-file `derive_passes/` across `ELF64 -> PE32` and game updates like Rome II *Pantheon Update*) |
| [docs/plans/plugin_sdk.md](docs/plans/plugin_sdk.md) | **Shelved (post-extract)** | Loose brainstorm seed for 3-game early loader, pure-C Plugin SDK, 32-bit lifecycle test host, and `MESSAGE_REPORTER` hook candidates |
| [docs/plans/cai_telemetry.md](docs/plans/cai_telemetry.md) | **Shelved (post-extract)** | 5-stage Campaign AI decision telemetry grammar, occupation action enum, and SEH/zero-alloc C++ hook rules |

## 3. Verified RE Knowledge Base (`docs/re/`)

| Document | Scope |
| :--- | :--- |
| [docs/re/binaries.md](docs/re/binaries.md) | 4-binary `SHA256`, header, section, export, import, `.reloc`, and RTTI baseline + `SHA256` Drift Protocol |
| [docs/re/abi_elf64.md](docs/re/abi_elf64.md) | `attila_linux_64` ELF64 / SysV AMD64 / Itanium C++ ABI / DWARF v4 physics & verified compiler non-bugs |
| [docs/re/abi_pe32.md](docs/re/abi_pe32.md) | `empire.retail.dll` PE32 / MSVC `14.21` x86 / `.reloc` / `FS:[0]` SEH / `RET imm16` physics & Rome II baseline |
| [docs/re/attila_linux_64/battle_message_reporter.md](docs/re/attila_linux_64/battle_message_reporter.md) | DWARF-anchored `EMPIREBATTLE::MESSAGE_REPORTER` & `ENTITY_HIT_MESSAGE` layout and dispatch facts |
| `docs/re/{attila_windows_32,rome2_windows_32,tob_windows_32}/` | Per-binary 32-bit RE fact sheets (each links `Reference: ../attila_linux_64/<topic>.md` when anchored) |

## 4. Decisions That Still Hold

1. **Ghidra-Only Toolchain:** No IDA support (`--decompiler`, `.i64`); `twdll init` provisions portable Ghidra 12.2, Temurin JDK 25, and Rust 1.95 automatically.
2. **19-Table `STRICT` SQLite Schema:** 7 core + 12 `dwarf_*` tables enforce `STRICT`, domain `CHECK`s, and `PRAGMA foreign_key_check` before promotion. No speculative tables until empirically driven by Queue A/B.
3. **Zero-Token Verification:** `./tools/check [all|py|rust|binaries|analyze|extract]` is the sole definition of done.
4. **Flat 4-Surface Documentation Model:** `AGENTS.md`, `PLAN.md`, `docs/plans/*.md`, and `docs/re/`. No `SPEC.md`, `CLAUDE.md`, `proposals/`, `.agents/handoffs/`, or `.agents/prompts/`.

## 5. Rejected Paths (Do Not Revisit Without New Evidence)

- **Git-ref / orphan-branch agent memory & pub/sub event streams** (`beads`, `git-bug`, JSONL cursors, daemons): unnecessary infrastructure; plain Markdown and Git commits suffice.
- **LLM-swarm decompiler auditing** (`tools/ghidra-audit/`, `golden_set.json`): produced ~35–45 false positives per ~134 findings; replaced by `<12s` deterministic `./tools/check`.
- **Monolithic always-on `.agents/rules/binary-physics.md`:** burned ~2.5k tokens/turn and mixed immutable facts with Ghidra internals; replaced by on-demand `docs/re/`.
- **Pass 4 CPU-register local injection (`Variant A`):** `-O2` compiler temporaries collide in `1,161` (`32%`) functions; stack locals + inline `PRE` comments (`Variant B`) yield `0` SSA merge errors.
- **Importing external stripped Linux `.so` libraries into Ghidra:** `92.3%` of unmatched `.plt` calls hit 5 C++/ABI helpers and retail `.so` binaries are stripped.
- **Multi-decompiler `IDA` abstraction & `Quint` formal verification:** YAGNI for pre-release `twdll`.
