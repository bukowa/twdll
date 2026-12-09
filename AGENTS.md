**DO NOT BE OBSEQUIOUS**

# `twdll` Agent Rules

`twdll` is a local reverse-engineering CLI (`cli/`) and Rust DWARF exporter (`tools/twdll-dwarf/`)
that builds verified SQLite Knowledge Bases for Warscape Total War binaries (`attila_linux_64`,
`attila_windows_32`, `rome2_windows_32`, `tob_windows_32`) to power the frozen C++/Lua modding
SDK and script extender (`src/`). Verification gates: `./tools/check` (format, lint, typecheck,
import boundaries, docs graph, Python & Rust tests) and `./tools/check binaries|analyze|extract`
(real-binary physics and SQLite integrity). Use `"grill me"` (one question at a time) before
starting new features or architectural changes.

## Context Routing (Load On Demand)

| Task | Read First |
| :--- | :--- |
| Roadmap, active/shelved plans, rejected paths | [PLAN.md](PLAN.md) (`-> docs/plans/*.md`) |
| Staged binary `SHA256`, headers, sections, exports, imports, `.reloc`, RTTI | [docs/re/binaries.md](docs/re/binaries.md) |
| Querying `.twdll/extract/*.sqlite` (`twdll sql` recipes, UDFs, schema gotchas) | [docs/re/querying.md](docs/re/querying.md) |
| Per-binary analysis, compiler, ABI, DWARF, and Ghidra facts | `docs/re/<binary>/analysis.md` |
| Per-binary subsystem RE fact sheets | `docs/re/<binary>/<topic>.md` (`attila_linux_64` first) |
| Remote compute host (optional SSH offload) | [.agents/rules/remote.md](.agents/rules/remote.md) |

## Working Rules

- **Closed core, open pass slots:** Do not put arch/binary logic in `analyze.py`, `extract.py`,
  `_ghidra/runtime.py`, or `tools/check.py`. Plug into `_ghidra/profiles.py` or a 1-file pass slot
  in `_ghidra/{analyze,enrich,extract}_passes/` paired with an `@analyze_rule` / `@extract_rule`
  check.
- **One pass per session & binary physics:** Measure the empirical baseline first, prototype in
  `/tmp` against `./tools/check`, and ship one isolated pass at a time using exact ELF/PE/ABI keys
  (`.symtab` `<->` `DW_AT_linkage_name`, PE `.reloc`, `.eh_frame`, `RET imm16`, `offset_to_top`)—
  never string/prologue/mnemonic heuristics, unaligned opcode byte-scanning, `[lo, hi)` interval
  shadowing, Ghidra-on-Ghidra circular validation, silent skips, fake-Ghidra mock harnesses, or
  hardcoded build VAs/counts. Use only repo-local `.twdll/` tools (`.twdll/uv/venv/` `pefile`,
  `pyelftools`, `iced-x86`, `sqlite3 ?mode=ro`, `twdll._ghidra.start_ghidra` +
  `open_ghidra_program_readonly`, and `.twdll/init/tools/*`)—never host `PATH` RE binaries,
  `XDG_*` redirects, or `LD_LIBRARY_PATH` hacks. Keep `.twdll/extract/*.sqlite` strictly
  single-binary facts (`PRAGMA foreign_keys = OFF` during staging bulk loads; atomic `PRAGMA
  foreign_key_check` before promotion).
- **Plan hygiene & `SHA256` provenance:** `PLAN.md` and `docs/plans/*.md` hold open tasks
  (`- [ ] **[ID]**`) only—never `- [x]` changelogs. When a task `[ID]` finishes, delete its line
  from `PLAN.md`, record durable verified engine facts in `docs/re/` tagged with binary `SHA256`
  and verification method (never transient pre-fix defect counts; mark unproven claims
  `ASSUMPTION / To settle`), and include `[ID]` in the commit message. If binary bytes contradict
  `docs/re/`, stop and report `(binary, SHA256, address, raw bytes)`.
- **Frozen tree is off-limits:** Never edit `src/`, root `CMakeLists.txt`, root `tests/`,
  `docs/CMakeLists.txt`, `docs/engine_tweakers_inventory.md`, or `docs/{lua,attila,rome2}/`.
- **Approval & state safety:** Before editing repository files, state the exact files and scope
  and wait for explicit approval. Never edit/delete live `.twdll/`, `twdll.toml`, add dependencies,
  or run heavy `twdll analyze|extract`, `clean`, or git commit / tag / push without explicit
  approval.
- **Simplicity & cross-platform:** Never add `schema_version` or migration shims. Keep
  `WorkspaceContext` (`domain.py`) as the single source of workspace paths/enums, keep `cli.py`
  wrapping the typed step functions, use no hardcoded machine paths or `shell=True`,
  keep English in all repo files/code/comments/CLI output, and run `./tools/check` before finishing.
- **RE tooling feedback:** When RE tasks hit recurring `twdll sql` boilerplate (3+ queries),
  output/schema friction, or missing KB tables, explicitly report the friction and propose a
  minimal CLI/UDF/pass improvement in your reply or finding report.
