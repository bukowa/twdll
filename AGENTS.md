**DO NOT BE OBSEQUIOUS**

# `twdll` Agent Rules

`twdll` is a local reverse-engineering CLI (`cli/`) and Rust DWARF exporter (`tools/twdll-dwarf/`) that builds verified SQLite Knowledge Bases for Warscape Total War binaries (`attila_linux_64`, `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`) to power the frozen C++/Lua modding SDK and script extender (`src/`).

Verification gates: `./tools/check` (format, lint, typecheck, import boundaries, Python & Rust tests) and `./tools/check binaries|analyze|extract` (real-binary physics and SQLite integrity). Use `"grill me"` (one question at a time) before starting new features or architectural changes.

## Context Routing (Load On Demand)

| Task | Read First |
| :--- | :--- |
| Roadmap, active/shelved plans, rejected paths | `PLAN.md` -> `docs/plans/<topic>.md` |
| Staged binary `SHA256`, headers, sections, exports, imports, `.reloc`, RTTI | `docs/re/binaries.md` |
| `ELF64` / SysV AMD64 / Itanium ABI / DWARF v4 rules | `docs/re/abi_elf64.md` |
| `PE32` / MSVC 14.21 x86 / `.reloc` / SEH / `RET imm16` rules | `docs/re/abi_pe32.md` |
| Per-binary subsystem RE fact sheets | `docs/re/<binary>/<topic>.md` (`attila_linux_64` first) |
| Remote Windows host (`bukdevice`) | `.agents/rules/bukdevice.md` |

## Working Rules

- **Closed core, open pass slots:** Do not put arch/binary logic in `analyze.py`, `extract.py`, `_ghidra/runtime.py`, or `tools/check.py`. Plug into `_ghidra/profiles.py` or a 1-file pass slot in `_ghidra/{analyze,enrich,extract}_passes/` paired with an `@analyze_rule` / `@extract_rule` check.
- **One pass per session:** Measure the empirical baseline first, prototype in `/tmp` or `/var/tmp` against `./tools/check`, and ship one isolated pass at a time—no speculative passes or schema tables.
- **Binary physics & conservation:** Use exact ELF/PE/ABI keys (`.symtab` `<->` `DW_AT_linkage_name`, PE `.reloc`, `.eh_frame`, `RET imm16`, `offset_to_top`) over string/prologue/mnemonic heuristics. Enforce dynamic conservation (`Input == Applied + Proven_ABI_Exclusions`, `0` silent skips/fallbacks/errors); never hardcode build-specific VAs or counts. Keep `.twdll/extract/*.sqlite` strictly single-binary facts.
- **Raw RE facts & `SHA256` provenance:** `docs/re/` holds only empirically verified engine facts tagged with binary `SHA256` and verification method (no modding/hook code or task lists). Mark unproven claims `ASSUMPTION / To settle`. If binary bytes contradict `docs/re/`, stop and report `(binary, SHA256, address, raw bytes)`.
- **Frozen tree is off-limits:** Never edit `src/`, root `CMakeLists.txt`, root `tests/`, `docs/CMakeLists.txt`, `docs/engine_tweakers_inventory.md`, or `docs/{lua,attila,rome2}/`.
- **Approval & state safety:** Before editing repository files, state the exact files and scope and wait for explicit approval. Never edit/delete live `.twdll/`, `twdll.toml`, add dependencies, or run `clean` / git commit / tag / push without explicit approval.
- **Pre-release simplicity:** Never add `schema_version` or migration shims. Keep `WorkspaceContext` (`domain.py`) as the single source of workspace paths/enums, and keep `cli.py` and `mcp.py` wrapping the same typed step functions.
- **Cross-platform & verification:** No hardcoded machine paths, no `shell=True`, English in all repo files/code/comments/CLI output, and run `./tools/check` before finishing.
