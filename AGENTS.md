**DO NOT BE OBSEQUIOUS**

# `twdll` Agent Rules

`twdll` consists of two tightly coupled parts in one repository:
1. **C++/Lua Script Extender (`src/`, `tests/`, `docs/{attila,rome2}/`):** A 32-bit MSVC DLL injected into Total War: Attila's Lua engine (`rome2/` is preserved and inactive — do not modify `rome2/` without explicit intent to resume it).
2. **Reverse-Engineering CLI & Knowledge Base (`cli/`, `tools/twdll-dwarf/`, `docs/re/`):** A cross-platform Python + Rust + Ghidra 12.2 toolchain that builds verified, read-only SQLite Knowledge Bases for Warscape Total War binaries (`attila_linux_64`, `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`) so agents query ground-truth symbols, DWARF types, xrefs, and decompiled pseudocode instead of guessing.

Verification gates: `./tools/check` (format, lint, typecheck, import boundaries, docs graph, Python & Rust tests), `./tools/check binaries|analyze|extract` (real-binary physics & SQLite integrity), and CMake/MSVC `twdll` + `tw-test` for the C++ DLL. Use `"grill me"` (one question at a time) before starting new features or architectural changes.

---

## Context Routing (Load On Demand)

| Task | Read First |
| :--- | :--- |
| Roadmap, shelved post-extract plans, rejected paths | [PLAN.md](PLAN.md) (`-> docs/plans/*.md`) |
| Staged binary `SHA256`, headers, sections, exports, imports, `.reloc`, RTTI | [docs/re/binaries.md](docs/re/binaries.md) |
| Querying `.twdll/extract/*.sqlite` (`twdll sql` recipes, UDFs, schema gotchas) | [docs/re/querying.md](docs/re/querying.md) |
| Per-binary analysis, compiler, ABI, DWARF, and Ghidra facts | `docs/re/<binary>/analysis.md` |
| Per-binary subsystem RE fact sheets | `docs/re/<binary>/<topic>.md` (`attila_linux_64` first) |
| Remote compute host (optional SSH offload & DB pull) | [.agents/rules/remote.md](.agents/rules/remote.md) |

---

## Universal Operating Rules

- **Approval & state safety:** Before editing repository files (especially `tw_types.h`, `.cpp` files, or `CMakeLists.txt`), state the exact files/diff and scope and wait for explicit approval ("ok"). Never edit/delete live `.twdll/`, `twdll.toml`, add dependencies, or run heavy `twdll analyze|extract`, `clean`, or `git commit` / `tag` / `push` without explicit approval.
- **Prefer simple, direct solutions — no tool-call loops:** Stop searching once you have a verified answer. Avoid sprawling tool chains, redundant re-reads, or silent retry loops on build/test failures.
- **English only:** All repo files, code, comments, LDoc docstrings, log messages, and CLI output must be in English.
- **Git Commit Conventions (Conventional Commits):** `<type>(<scope>): <short description in lowercase>` (`feat`, `fix`, `docs`, `refactor`, `test`, `chore`; e.g. `feat(character): implement TransferToFaction method`, `fix(sql): reject unqualified multi-DB tables`). Include `[ID]` when closing a `PLAN.md` task.
- **Flag conflicting or counterproductive instructions:** If any rule here conflicts with another or forces pointless work, call it out at the end of the turn and propose a concrete edit to fix the root rule.

---

## Reverse-Engineering CLI & Knowledge Base (`cli/`, `tools/`, `docs/re/`)

### Cold-Start Bootstrap & Daily Commands

- **Zero-dependency wrappers:** Always invoke `./twdll` (Linux/macOS) or `twdll.cmd` (Windows) — on a fresh checkout without `.twdll/`, the wrapper automatically bootstraps portable `uv`, managed Python 3.13, and `.twdll/uv/venv/`.
- **User-run prerequisite (`init`, `analyze`, `extract`):** Always check readiness with `./twdll status --json` first. **Never run `./twdll init` yourself** — it runs an interactive setup wizard, scans local Steam libraries outside the workspace, and downloads the portable toolchain over the network (which hangs or fails inside sandboxed agent shells). If `twdll.toml`, `.twdll/init/tools/`, staged binaries, or `.twdll/extract/*.sqlite` are missing, stop and instruct the user to run `./twdll init` (complete the wizard), `./twdll analyze`, and `./twdll extract` (or `./tools/remote pull-db all`) directly in their own terminal before continuing.
- **Full setup sequence (run by the user in a regular terminal):**
  1. `./twdll init` — interactive wizard that creates `twdll.toml`, auto-discovers Steam binaries (or reads explicit paths from `twdll.toml`), stages them into `.twdll/init/binaries/`, downloads portable Ghidra 12.2 + Temurin JDK 25 + Rust 1.95 (plus MinGW C toolchain on Windows), and builds `tools/twdll-dwarf/` into `.twdll/init/tools/`.
  2. `./twdll status [--json]` — checks workspace, toolchain, staged binaries, and exact Steam `download_depot` commands for any missing binaries.
  3. `./twdll analyze [binary...]` and `./twdll extract [binary...]` (or offload via `./tools/remote run ...` when a remote SSH compute host is configured; pull finished SQLite DBs locally with `./tools/remote pull-db all`).
  4. `./twdll sql --schema` / `./twdll sql ...` — read-only SQL queries against `.twdll/extract/*.sqlite` (read [docs/re/querying.md](docs/re/querying.md) first).
  5. `./tools/check` (after `.twdll/uv/venv/` exists) and `./tools/check binaries|analyze|extract` (or `./tools/remote check ...`).

### CLI Architecture & Binary Physics

- **Closed core, open pass slots:** Do not put arch/binary logic in `analyze.py`, `extract.py`, `_ghidra/runtime.py`, or `tools/check.py`. Plug into `_ghidra/profiles.py` or a 1-file pass slot in `_ghidra/{analyze,enrich,extract}_passes/` paired with an `@analyze_rule` / `@extract_rule` check.
- **One pass per session & binary physics:** Measure the empirical baseline first, prototype in `/tmp` against `./tools/check`, and ship one isolated pass at a time using exact ELF/PE/ABI keys (`.symtab` `<->` `DW_AT_linkage_name`, PE `.reloc`, `.eh_frame`, `RET imm16`, `offset_to_top`) — never string/prologue/mnemonic heuristics, unaligned opcode byte-scanning, `[lo, hi)` interval shadowing, Ghidra-on-Ghidra circular validation, silent skips, fake-Ghidra mock harnesses, or hardcoded build VAs/counts.
- **Repo-local tools only:** Use only `.twdll/uv/venv/` (`pefile`, `pyelftools`, `iced-x86`, `sqlite3 ?mode=ro`, `twdll._ghidra.start_ghidra` + `open_ghidra_program_readonly`) and `.twdll/init/tools/*` — never host `PATH` RE binaries, `XDG_*` redirects, or `LD_LIBRARY_PATH` hacks. Keep `.twdll/extract/*.sqlite` strictly single-binary facts (`PRAGMA foreign_keys = OFF` during staging bulk loads; atomic `PRAGMA foreign_key_check` before promotion).
- **Plan hygiene & `SHA256` provenance:** [PLAN.md](PLAN.md) and `docs/plans/*.md` hold open tasks (`- [ ] **[ID]**`) only — never `- [x]` changelogs. When a task `[ID]` finishes, delete its line from `PLAN.md`, record durable verified engine facts in `docs/re/` tagged with binary `SHA256` and verification method (mark unproven claims `ASSUMPTION / To settle`), and include `[ID]` in the commit message. If binary bytes contradict `docs/re/`, stop and report `(binary, SHA256, address, raw bytes)`.
- **Simplicity & cross-platform:** Never add `schema_version` or migration shims. Keep `WorkspaceContext` (`domain.py`) as the single source of workspace paths/enums, keep `cli.py` wrapping typed step functions, use no hardcoded machine paths or `shell=True`, and run `./tools/check` before finishing.
- **RE tooling feedback:** When RE tasks hit recurring `twdll sql` boilerplate (3+ queries), output/schema friction, or missing KB tables, report the friction and propose a minimal CLI/UDF/pass improvement.

---

## C++/Lua Script Extender (`src/`, `tests/`, `docs/attila/`, `CHANGELOG.md`)

Active C++ development targets **Total War: Attila** only (`src/rome2/`, `tests/rome2/`, `docs/rome2/` are frozen).

### Feature Development Loop

Run these steps in order — never skip steps 1, 3, or 6:
1. **Identify & Outline:** Present a concise proposal of the Lua API shape, candidate methods, and plan. Wait for approval ("ok") before launching deep RE queries.
2. **Targeted Research:** Verify offsets, vtables, and struct layouts against local SQLite Knowledge Bases (`./twdll sql`, starting from `attila_linux_64` DWARF and mapping onto `attila_windows_32`) and `docs/re/`. Never guess offsets.
3. **Propose Code Diff:** Show exact struct/offset additions and C++ implementation diff. Wait for "ok" before editing files.
4. **Implement:** Structs + `TW_ASSERT_OFFSET` in `tw_types.h`, methods in `.cpp`, registration in `src/main.cpp`.
5. **Build:** Compile `twdll` (see Building below). If a build fails, show the compiler error and propose one fix — do not retry in a loop.
6. **Test:** Add cases to `tests/shared/testing.lua` asserting verified values (not just `not nil`). Leave `tw-test` (launches the real game) to the user unless asked.
7. **Docs:** Add LDoc comments, list the source in `TWDLL_DOC_SOURCES` (`docs/CMakeLists.txt`), regenerate HTML docs, and verify signatures.
8. **Changelog:** Add concise user-facing bullets under `## [Unreleased]` in `CHANGELOG.md`.
9. **Finish:** Report status; commit/push only on explicit user request.

### Test Failure & Investigation Gate

When an in-game test fails, crashes, or returns unexpected values:
1. **Do not launch autonomous search loops** across binaries or SQL queries.
2. **Stop and report:** Observed result (exact log/symptom), diagnosis/hypothesis (check parent pointer first — diagnose leaf vs. trunk before redesigning access paths), and the exact struct/function/offset to inspect next.
3. **Wait for explicit user permission ("ok")** before running the research pass.

When a deep pointer chain or runtime layout stays ambiguous statically, prefer one targeted diagnostic memory probe in-process over guessing — and strip all diagnostic probes, ad-hoc validation loops, and speculative fallbacks before shipping production code.

### Warscape Built-in ABI Ground Truth

- **`CA::String` / `CA_STD::string`:**
  - **32-bit:** `+0x0: uint32_t length`, `+0x4: uint32_t capacity`, **`+0x8: const char* buffer`** (12B / `0xC`). Never read a pointer at `+0x0`.
  - **64-bit:** `+0x0: uint64_t length`, `+0x8: uint64_t capacity`, **`+0x10: const char* buffer`** (24B / `0x18`).
- **`SAFE_PTR<T>`:** `+0x0: vtable`, `+0x4: T* object` (32-bit, 8B) / `+0x8: T* object` (64-bit, 16B).
- **`CA_STD::VECTOR<T>`:** `+0x0: start*`, `+0x4: finish*`, `+0x8: end_of_storage*` (32-bit, 12B).

### C++ & Lua API Conventions

- **Structured types over raw arithmetic:** Model every engine struct, sub-object, container (`CA_STD::VECTOR` / `TW_VectorNcc<T>`), and entity link (`ONE_TO_ONE_LINK<T>`, `ONE_TO_MANY_LINK<T>`) as typed structs/templates in `tw_types.h` guarded by `TW_ASSERT_OFFSET`. Never define `TW_*` structs locally in `.cpp`, put game-specific structs in `common/`, use raw byte arithmetic (`ptr + 0x...`), hardcode offsets, or chain `reinterpret_cast` (reserve `reinterpret_cast` for external C ABIs like MinHook/OS APIs and address logging).
- **Property accessors & signature resolution:** Use the provided `Property` / `Getter` templates (no macros; no raw memory helpers outside diagnostic Lua functions). Resolve every native engine function via a unique byte signature in `game_sigs.cpp` using `g_empire_module` — never hardcode RVA arithmetic.
- **Strict Engine Lifecycle & State Rollback:** Every global engine write (`tw_write` / `OFFSET_*`), opcode patch, or MinHook detour must snapshot the vanilla state before first write and restore it cleanly on Lua teardown (`l_twdll_gc_cleanup` -> `uninstall_*_hook()`). Global data in `empire.retail.dll` persists across campaign reloads.
- **Naming conventions:**
  - Internal install-time machinery (hook install/uninstall helpers, trampolines, byte patches): `snake_case`; global singletons: `g_<thing>`.
  - Lua-exposed API & MinHook naked stubs (`Hooked<Ctor>`): **canonical `PascalCase` only** — never register unrequested `snake_case` aliases or duplicate wrappers.
  - List-returning methods (`*_LIST_SCRIPT_INTERFACE`): always `Get<Thing>List` (e.g. `GetReligionList`, `GetPoliticalPartyList`), never bare plurals.
  - **Explicit Dual-Path API (Custom In-Memory vs. DB Localisation Keys):** Never guess via string prefixes (`"names_"`). Provide symmetric pairs `Set<Property>` (UTF-8 custom value) and `Set<Property>Key` (DB localisation key), documented in LDoc with `@usage` and save/load behavior.
- **Registration discipline:** Never register an untested module in `main.cpp`, and never write LDoc for unregistered functions.

### Building

- **Windows (CLion / MSVC 32-bit x86):** From CLion's MSVC shell:
  ```powershell
  & "C:\Program Files\JetBrains\CLion 2026.2\bin\cmake\win\x64\bin\cmake.exe" --build build\attila
  ```
  From a plain PowerShell session (initialize x86 MSVC env first; use `--target twdll` to skip `docs/lua/`):
  ```powershell
  cmd /c "call `"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat`" -arch=x86 && `"C:\Program Files\JetBrains\CLion 2026.2\bin\cmake\win\x64\bin\cmake.exe`" --build build\attila --target twdll"
  ```
  Deployment/test CMake targets (`tw-pack`, `tw-install`, `tw-run`, `tw-test`) go through `tools/twdll.ps1`.
- **Linux cross-compile:** Clang (`clang-cl`, `lld-link`) + Ninja + `xwin` (`cmake/clang-cross-x86.cmake`, see [README.md](README.md)).

### Documentation

- Every registered Lua module must be listed in `TWDLL_DOC_SOURCES` in `docs/CMakeLists.txt` and have LDoc comments (`@function`, `@tparam`, `@treturn`) for every exposed function.
- On script interface methods (`obj:Method()`), the receiver is implicit and must **not** be listed as `@tparam`.
- Keep docstrings accurate whenever signatures or behavior change. After any Lua API change, regenerate docs via `cmake --build build/attila --target docs` (in an MSVC shell) and verify the generated `docs/attila/modules/*.html` pages.

### Changelog

- Update `CHANGELOG.md` under `## [Unreleased]` (`### Added` / `### Changed` / `### Fixed` / `### Removed`) on every user-facing Lua API change.
- User-facing modder descriptions only — no memory offsets, byte signatures, structs, or engine internals.
- **Strict Parameter Fidelity:** Every bullet must strictly match the real C++ binding signature, argument types, and behavior (cross-check C++ and LDoc; never generalize unsupported targets/parameters).

### Testing

- **Source of truth:** Edit only `tests/shared/testing.lua` — never edit `tests/attila/pack/shared/testing.lua` (auto-copied by `tools/twdll.ps1` on `tw-pack`/`tw-test`).
- **Running:** `cmake --build --preset attila --target tw-test` (launches the real game with `tests.save`; results appear in `twdll.log`).
- **Assertions & logging:** Wire every test case into `report(name, condition)` (in both pass and fail branches) or `record_skip()`, and log via `twdll.core.Log` (not raw `io.write`).
- **Manual / Scriptum snippets:** Base visual/interactive checks on `tests/manual/manual_test_template.lua`. In Scriptum, never call `package.loadlib` directly (DLL is already loaded) — use `twdll = _G.script_env and _G.script_env.twdll or package.loadlib('twdll', "luaopen_twdll")()`.
