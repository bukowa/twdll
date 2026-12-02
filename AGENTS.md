**DO NOT BE OBSEQUIOUS**

# `twdll` Agent Governance & Project Rules

`twdll` is a C++ modding SDK, core Lua script extender (`twdll.dll`), and plugin ecosystem for Warscape Total War (`rome2`, `attila`, `tob`). Users build a local SQLite Knowledge Base via `./twdll` / `twdll.cmd` using `attila_linux_64` (ELF64 + DWARF v4 semantic anchor) and stripped 32-bit Windows `empire.retail.dll` PE32 targets (`attila_windows_32`, `rome2_windows_32`, `tob_windows_32`).

## Task-Based Context Routing (Load On Demand)

| Task | Read First |
| :--- | :--- |
| Roadmap, active/shelved plans, rejected paths | `PLAN.md` -> `docs/plans/<topic>.md` |
| As-built CLI, Ghidra `Core + Profiles + Passes`, 19-table SQLite schema, `./tools/check` | `SPEC.md` |
| Staged binary `SHA256`, headers, sections, exports, imports, `.reloc`, RTTI | `docs/re/binaries.md` |
| `ELF64` / SysV AMD64 / Itanium ABI / DWARF v4 rules & compiler non-bugs | `docs/re/abi_elf64.md` |
| `PE32` / MSVC 14.21 x86 / `.reloc` / SEH / `RET imm16` physics | `docs/re/abi_pe32.md` |
| Per-binary subsystem RE fact sheets | `docs/re/<binary>/<topic>.md` (`attila_linux_64` first; 32-bit notes cite `Reference: ../attila_linux_64/<topic>.md`) |
| Remote Windows host (`bukdevice`) | `.agents/rules/bukdevice.md` |

## Four Hard Governance Rules

1. **Closed Core vs. Pass Slots:** Keep `analyze.py`, `extract.py`, `_ghidra/runtime.py`, and `tools/check.py` thin and closed. Add arch/binary logic strictly via declarative `_ghidra/profiles.py` entries or isolated 1-file pass slots in `_ghidra/{analyze,enrich,extract}_passes/` paired with `@analyze_rule`/`@extract_rule` checks.
2. **Research != Adoption:** External research, third-party tools, or brainstorms are never copied blindly into `SPEC.md` or code; settle decisions via `"grill me"` in `docs/plans/<topic>.md` first.
3. **Baseline & Prototype First — One Pass Per Session:** Measure the empirical baseline first, prototype one isolated pass in `/tmp` or `/var/tmp` against `./tools/check`, and ship one pass per session—zero speculative passes or schema tables.
4. **Never Overwrite Raw Facts & `SHA256` Provenance:** `docs/re/` holds 100% empirically verified descriptive engine truth tagged with binary `SHA256` and verification method (0% modding/hook code, 0% task lists). Unproven claims must be labeled `ASSUMPTION / To settle`. If binary bytes contradict `docs/re/`, stop and report `(binary, SHA256, address, raw bytes)`.

## Frozen vs. Active Tree

- **FROZEN (do not edit):** `src/`, root `CMakeLists.txt`, root `tests/` (C++/Lua), and legacy LDoc (`docs/CMakeLists.txt`, `docs/engine_tweakers_inventory.md`, `docs/lua/`, `docs/attila/`, `docs/rome2/`).
- **ACTIVE:** `cli/`, `tools/`, `AGENTS.md`, `PLAN.md`, `SPEC.md`, `docs/plans/`, `docs/re/`, and `.agents/` (all agent/MCP configs live under `.agents/`, e.g. `.agents/mcp.json`).

## Workflow, Architecture & Quality Guardrails

- **Grill Me & Step-by-Step Gate:** Question assumptions one question at a time on decisions, CLI flags, dependencies, and schemas. Before editing repository files, state the exact file(s) and scope and wait for explicit user approval. Stay strictly within the assigned task; report unrelated issues at the end without unasked edits.
- **Binary Physics & Exact Identity:** Always use exact binary/ABI keys (ELF/PE headers, exact Itanium mangled `.symtab` `<->` `DW_AT_linkage_name`, PE `.reloc` `HIGHLOW`, `.eh_frame` CFA, `DW_AT_location` registers, `RET imm16`, `offset_to_top`) over string/demangling heuristics.
- **Ghidra-Only CLI & MCP Discipline (`cli/`):**
  - Closed commands: `init`, `status`, `clean`, `analyze`, `extract`, `mcp`. Root-only overrides (`--ghidra-dir`, `--java-home`) live exclusively on the root `twdll` callback.
  - Data-driven `WorkspaceContext`: construct via `WorkspaceContext.from_root(root)`, override with `dataclasses.replace`, and pass `ctx` everywhere (never unpack). Keep all enums (`StrEnum`), `NewType`s, paths, and dataclasses in stdlib-only `domain.py`; never hardcode workspace directory names, target names, or artifact suffixes outside `domain.py`.
  - Dual-transport zero duplication: `cli.py` and `mcp.py` wrap the same typed step entrypoints; omit `slots=True` on MCP result dataclasses (keep `slots=True` on SQLite row dataclasses).
  - **Pre-Release Zero-Versioning:** Never add `schema_version`, version-bump invalidation, or backward-compatibility migration shims to `.meta.json`, SQLite `meta`, or config files.
- **Verification & Safety:**
  - Pass `./tools/check` (`ruff format`, `ruff check`, `basedpyright` strict, `lint-imports` 10 contracts, `pytest`, `cargo clippy -D warnings`, `cargo test`) and `./tools/check binaries|analyze|extract` (`0` violations). Never weaken linter/typechecker configs (`cli/pyproject.toml`, `.githooks/`) or add `# noqa` / `# type: ignore` / `# pyright: ignore`.
  - Never edit/delete live `.twdll/`, `twdll.toml`, or run `clean` / git commit / tag / push without explicit user permission. Isolate all tests in `tmp_path` across `[HostOS.LINUX, HostOS.WINDOWS]`, use `pathlib.Path` (no `shell=True`, no hardcoded machine paths), and keep all repository files, code, comments, and CLI output in English.
