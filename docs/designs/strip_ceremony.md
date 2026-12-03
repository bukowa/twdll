# Stripping Ceremony in `twdll`

*   **Author:** Bukowa
*   **Status:** Proposed
*   **Date:** 2026-12-02

--------------------------------------------------------------------------------

## Overview

`twdll` is a single-author, local reverse-engineering CLI and knowledge-base builder for Warscape Total War binaries (`attila_linux_64`, `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`). Its core job is to run Ghidra and `twdll-dwarf` against real game binaries, emit verified `.sqlite` knowledge bases, and support modding/RE queries.

Today, the repository's tooling, tests, and documentation impose unnecessary overhead on a small local CLI: strict `basedpyright` across both source and tests, tight Ruff complexity caps, 624 lines of fake-Ghidra test harnesses, a 234-line code-mirroring `SPEC.md`, and write-time OLTP foreign-key machinery on throwaway `.sqlite.staging` files. This design defines a bounded, one-pass cleanup that cuts that active friction while keeping the 10 `import-linter` boundary contracts, real-binary verification (`./tools/check binaries|analyze|extract`), and `docs/re/` binary facts intact.

## The Problem

Finishing the `extract` step has stalled across roughly 20 iterations because the repository's own guardrails and documentation repeatedly pull LLM sessions into plumbing refactors instead of reverse-engineering progress:

1. **Wrong verification layer:** Heavy unit-test mocking (`ghidra_fakes.py`) and SQLite-engine unit tests pass offline while real-binary extraction fails (for example, commit `960e905` enabled `PRAGMA foreign_keys = ON` with 24 `DEFERRABLE INITIALLY DEFERRED` foreign keys, passing 771 lines of database unit tests while hanging in $O(N^2)$ full-table scans on `attila_linux_64`).
2. **Additive workarounds to satisfy brittle tests:** When real-binary failures happen, follow-up sessions add state machines (such as toggling `PRAGMA foreign_keys` off and on inside `ExtractStagingWriter.transaction()`) to preserve existing unit tests instead of removing the unneeded mechanism.
3. **Static-analysis and doc-sync tax:** Strict complexity caps (`max-args = 5`, `max-complexity = 8`), `test_architecture.py`, and duplicating internal details across `AGENTS.md`, `SPEC.md`, `PLAN.md`, and `docs/plans/pipeline.md` force multi-file ceremony on every small edit. Queue `A0` in `docs/plans/pipeline.md` also schedules adding an 11th `import-linter` contract ahead of inspecting `attila_linux_64.sqlite`.

**Proposed solution:** Strip active ceremony in one bounded pass—removing `test_architecture.py`, Ruff complexity caps, `SPEC.md`, `ghidra_fakes.py` mock pass tests, write-time FK pragma toggling, and Queue `A0`, and relaxing `basedpyright` to `standard` on `cli/src/` only—while keeping the existing 10 `import-linter` contracts, `./tools/check binaries|analyze|extract`, `docs/re/`, Rust `twdll-dwarf` checks, and working `cli/src/` code untouched.

## Goals

*   Remove mechanical gates and doc-sync rules that trigger plumbing refactors during `extract` and PE32 pass work.
*   Keep 100% of real-binary physics verification (`./tools/check binaries`, `./tools/check analyze`, `./tools/check extract`) and `docs/re/` `SHA256` provenance rules intact.
*   Eliminate write-time OLTP foreign-key enforcement (`PRAGMA foreign_keys = ON`, `DEFERRABLE INITIALLY DEFERRED`, and pragma toggling) on `.sqlite.staging` while preserving a single `PRAGMA foreign_key_check` gate before promoting any `.sqlite` file.
*   Reduce the test suite to fast, non-mock checks (CLI/config/path/DB-roundtrip/`tools/check` + Rust `twdll-dwarf` tests) and delete `ghidra_fakes.py` and fake-Ghidra pass tests.
*   Delete `SPEC.md` and slim `AGENTS.md` / `PLAN.md` / `docs/plans/pipeline.md` so each rule lives in one place and directs sessions toward reverse-engineering outcomes.
*   Complete the entire cleanup in a single bounded pass without rewriting working `cli/src/` code.

## Non-Goals

*   Rewriting working `cli/src/` modules (including explicit domain enums in `domain.py` or existing analyze/enrich/extract passes).
*   Removing or modifying the existing 10 `import-linter` contracts in `cli/pyproject.toml` (only Queue `A0`'s planned 11th contract is cancelled).
*   Weakening `./tools/check binaries|analyze|extract` or removing `PRAGMA foreign_key_check` validation on promoted `.sqlite` files.
*   Modifying frozen Stage 1–2 C++/Lua files (`src/`, root `CMakeLists.txt`, root `tests/`, legacy LDoc).
*   Removing Rust unit tests or `cargo clippy -D warnings` in `tools/twdll-dwarf/`.
*   Adding new `extract` passes, PE32 passes, or `twdll sql` in this cleanup pass.

## Open Questions

None at this stage; all design decisions (`SPEC.md` deletion, `ghidra_fakes.py` + mock test deletion, `basedpyright` `standard` on `cli/src/` only, keeping all 10 `import-linter` contracts, and the `warscape_community_editor` `AGENTS.md` + `PLAN.md` hard-rules pattern) are resolved.

## Critical User Journeys (CUJs)

### CUJ 1: Adding or Fixing a Ghidra Pass Without Plumbing Churn

*   **Given**: A developer or LLM needs to fix an `extract` bug or add a new PE32 pass in `cli/src/twdll/_ghidra/`.
*   **When**: They edit the pass file and run `./tools/check` followed by `./tools/check analyze <binary>` and `./tools/check extract <binary>`.
*   **Then**: `./tools/check` passes in seconds without failing on complexity caps, `test_architecture.py`, or fake-Ghidra mock drift (while still enforcing the 10 `import-linter` layer contracts); no `SPEC.md` sync is needed; real-binary accuracy is verified directly by `./tools/check analyze|extract`.

### CUJ 2: Bulk-Extracting a Real Binary Without FK Hangs or Orphan Rows

*   **Given**: `twdll extract` creates `.sqlite.staging` and runs `twdll-dwarf` plus Python extract passes on a full retail binary (~170k+ functions, ~200k+ DWARF types with forward references).
*   **When**: All rows are bulk-inserted with `PRAGMA foreign_keys = OFF` and `finalize_extract_staging_db` runs before promotion.
*   **Then**: Bulk inserts run in linear time with zero $O(N^2)$ deferred-FK scans, `PRAGMA foreign_key_check` verifies all 24 `REFERENCES` constraints atomically before `.sqlite.staging` is promoted to `.sqlite`, and any orphan row aborts promotion.

### CUJ 3: Starting a Fresh LLM Session on `twdll`

*   **Given**: A new agent session opens `/home/buk/repos/twdll` and reads `AGENTS.md` and `PLAN.md`.
*   **When**: The user asks to advance Queue `A1` (`attila_linux_64`) or Queue `B1` (`PE32`).
*   **Then**: The agent sees concise safety and binary-physics rules with zero `SPEC.md` sync or Queue `A0` linter tasks, and immediately starts working on the binary instead of refactoring the CLI.

## Technical Plan (Architecture)

The cleanup shifts enforcement from internal Python micromanagement to **artifact-boundary verification**, while leaving working `cli/src/` behavior and the 10 `import-linter` module-layer contracts intact.

```text
+-----------------------------------------------------------------------+
|                       Development & CI Loop                           |
+-----------------------------------------------------------------------+
|  1. Fast Local Gate (./tools/check)                                   |
|     - ruff format + ruff check (bug/format rules; no C90/PLR caps)    |
|     - basedpyright standard (cli/src/ only; cli/tests/ excluded)      |
|     - lint-imports (existing 10 layer & library-isolation contracts)  |
|     - pytest (non-mock CLI/config/DB-roundtrip/tools-check tests)     |
|     - cargo clippy -D warnings + cargo test (tools/twdll-dwarf)       |
|                                                                       |
|  2. Real-Binary Oracle (./tools/check binaries | analyze | extract)   |
|     - ELF64 / PE32 headers, SHA256, .symtab / .reloc coverage         |
|     - SQLite STRICT + PRAGMA foreign_key_check + ABI/DWARF rules      |
+-----------------------------------------------------------------------+

+-----------------------------------------------------------------------+
|              Write-Once Staging SQLite Integrity Flow                 |
+-----------------------------------------------------------------------+
|  init_extract_staging_db (.sqlite.staging, PRAGMA foreign_keys = OFF) |
|         |                                                             |
|         v                                                             |
|  twdll-dwarf (Rust bulk INSERT, foreign_keys = OFF)                   |
|    -> PRAGMA foreign_key_check -> COMMIT (or ROLLBACK)                |
|         |                                                             |
|         v                                                             |
|  ExtractStagingWriter (Python bulk INSERT, foreign_keys = OFF)        |
|    -> plain transaction() (commit / rollback, zero pragma toggling)   |
|         |                                                             |
|         v                                                             |
|  finalize_extract_staging_db                                          |
|    -> PRAGMA foreign_key_check (atomic gate across all 24 FKs)        |
|    -> build indexes -> WAL truncate -> Path.replace() to .sqlite      |
+-----------------------------------------------------------------------+
```

### Pillar 1: Static Analysis & Gate Configuration

*   **`cli/pyproject.toml`:** Remove Ruff complexity and size rules (`C90`, `PLR0912`, `PLR0913`, `PLR0915`, `TID`) and their `[tool.ruff.lint.*]` subsections. Keep formatting and bug-catching rule groups (`E`, `F`, `W`, `I`, `UP`, `B`, `SIM`, `PTH`, `RUF`).
*   **`basedpyright`:** Change `typeCheckingMode` from `"strict"` to `"standard"` and limit `include` to `["src"]` (excluding `tests/`). This keeps fast typo and `None`-safety checks on production code without forcing strict `object` casts in tests or untyped JPype calls.
*   **`import-linter`:** Keep all 10 existing contracts in `cli/pyproject.toml` and `lint-imports` in `tools/check.py` unchanged. Do not add Queue `A0`'s planned 11th contract.
*   **`cli/tests/test_architecture.py`:** Delete the file. Module boundaries are already enforced by `import-linter`, and banning `# type: ignore` or enforcing exact `__all__` lists adds friction without protecting binary accuracy.

### Pillar 2: Write-Once Staging Database Integrity

*   **DDL (`cli/src/twdll/database.py` and test DDL in `tools/twdll-dwarf/src/db.rs`):** Keep all 19 `STRICT` tables, `CHECK` constraints, and 24 `REFERENCES parent(col)` clauses. Remove `DEFERRABLE INITIALLY DEFERRED` from every foreign key declaration because write-time deferred tracking is no longer used.
*   **Staging writes:** Keep `PRAGMA foreign_keys = OFF` (SQLite default) across `init_extract_staging_db`, `ExtractStagingWriter.__enter__`, and `twdll-dwarf`.
*   **`ExtractStagingWriter.transaction()`:** Simplify to a plain transaction context manager (`commit()` on success, `rollback()` on exception, re-entrant guard via `self._in_transaction`). Remove `PRAGMA foreign_keys = OFF/ON` toggling and mid-extract `PRAGMA foreign_key_check`.
*   **Boundary verification:** Keep `PRAGMA foreign_key_check` in three places only: before `COMMIT` in `tools/twdll-dwarf/src/db.rs` (fail fast on bad DWARF), inside `finalize_extract_staging_db()` before promoting `.sqlite.staging` to `.sqlite`, and inside `tools/check_extract.py` (`schema_strict_and_foreign_keys`, which already relies solely on `PRAGMA foreign_key_check` and `PRAGMA table_list`).

### Pillar 3: Test Suite Boundary

*   **Delete fake-Ghidra harness and mock pass tests:** Remove `cli/tests/fixtures/ghidra_fakes.py` (624 lines), `cli/tests/fixtures/__init__.py` (1 line), and the four test modules that depend on it: `test_dwarf_types.py` (65 lines), `test_dwarf_layouts.py` (334 lines), `test_dwarf_signatures.py` (332 lines), and `test_dwarf_locals.py` (131 lines). Combined with deleting `test_architecture.py` (55 lines), this removes 1,542 lines of mock/ceremony tests.
*   **Trim SQLite-engine tests (`cli/tests/test_database.py`):** Remove unit tests that exercise SQLite's own `STRICT`/`CHECK` engine or `PRAGMA foreign_keys` rollback restoration, while keeping staging lifecycle, WAL cleanup, loader roundtrip, and `finalize_extract_staging_db` orphan-rejection tests (verifying that valid forward references promote cleanly and any orphan across the schema aborts promotion).
*   **Retain high-signal tests:** Keep `test_domain.py`, `test_init.py`, `test_analyze.py`, `test_extract.py`, `test_ghidra_extract.py`, `test_mcp.py`, `test_tools_check.py`, and all Rust tests in `tools/twdll-dwarf/`.

### Pillar 4: Governance & Documentation Surface

*   **Delete `SPEC.md`:** Remove `SPEC.md` completely and remove all references to it in `AGENTS.md` and `PLAN.md`. Code and `./tools/check` serve as the as-built reference.
*   **Rewrite `AGENTS.md` using the `warscape_community_editor` pattern (40–50 lines of absolute working rules):** Lead with a short project identity covering the two-phase architecture (`init -> analyze -> extract -> [sql/derive]` -> frozen `src/` C++ SDK & plugins), exact check/gate commands (`./tools/check`, `./tools/check binaries|analyze|extract`), and `"grill me"` before features; follow with a `## Working rules` section of explicit, non-negotiable invariants (closed core + open extension slots, absolute binary physics & conservation, `docs/re/` `SHA256` raw-fact provenance, frozen tree off-limits, live `.twdll/`/`twdll.toml`/git safety, no new dependencies without asking, simplest direct implementation with no fake-Ghidra mocks or write-time OLTP staging tricks, no machine paths, English-only). Leave linter/typechecker mechanics in `cli/pyproject.toml` rather than repeating them in `AGENTS.md`.
*   **Deduplicate `PLAN.md` and `docs/plans/pipeline.md`:** Remove repeated architectural decision blocks and delete Queue `A0` from `docs/plans/pipeline.md` so Queue `A1` (`attila_linux_64`) and Queue `B1` (`PE32`) are the immediate next items.

## Alternatives Considered

### Alternative A: Full Codebase Collapse ("Scorched Earth")

*   **Pros**: Would shrink `cli/src/` line count by flattening `domain.py` enums and simplifying `database.py` row mappers.
*   **Cons**: Burns 3–5 sessions rewriting working `cli/src/` code instead of finishing `extract` and PE32, and loses explicit domain types (`FileSuffix`, `WorkspaceName`, `NewType`s) that make domain boundaries visible in code.
*   **Reason for Rejection**: Rejected by author: explicit domain enums make domain concepts visible right away, and rewriting working `cli/src/` turns cleanup into another plumbing refactor instead of shipping RE outcomes.

### Alternative B: Status Quo + Chat Prompting Only

*   **Pros**: Zero repository edits required.
*   **Cons**: Mechanical gates (`basedpyright strict`, Ruff `C901`/`PLR0913`, `test_architecture.py`, fake-Ghidra unit tests, and `SPEC.md` rules) override chat prompts and force every future LLM session back into plumbing churn.
*   **Reason for Rejection**: Rejected by author: chat discipline alone cannot stop mechanical gates from forcing over-engineered workarounds.

### Alternative C: Remove or Trim `import-linter` Contracts

*   **Pros**: Zero `pyproject.toml` contract updates when adding new top-level modules (`query.py`, `derive.py`).
*   **Cons**: Removes mechanical protection against circular imports, pass-to-pass coupling, and stray `sqlite3`/`jpype`/`typer`/`mcp` imports outside their owning modules.
*   **Reason for Rejection**: Rejected by author: `import-linter` guards the module import lifecycle without causing `extract` bugs or plumbing rewrites, so keeping all 10 existing contracts intact (while cancelling Queue `A0`'s planned 11th contract) preserves high-value architectural guardrails at zero immediate cost.

### Alternative D: Shrink `SPEC.md` to a ~60-Line Overview

*   **Pros**: Retains a single short entry document for CLI commands and pipeline stages.
*   **Cons**: Duplicates what is already readable directly in `cli.py`, `PLAN.md`, and `docs/re/`, and invites future LLM sessions to re-expand it into an as-built mirror.
*   **Reason for Rejection**: Rejected by author: deleting `SPEC.md` completely removes the doc-sync tax and leaves `AGENTS.md`, `PLAN.md`, `docs/re/`, and the code itself as the single sources of truth.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Performance & Latency:** Eliminates SQLite's $O(N^2)$ deferred-FK full-table-scan hang on self-referencing tables (`dwarf_types`, `functions`) during real-binary bulk extraction, and reduces `./tools/check` runtime by removing 1,542 lines of fake-Ghidra and architecture tests plus excluding `cli/tests/` from `basedpyright`.
*   **Data Integrity:** Zero loss of referential integrity on promoted `.sqlite` artifacts. Every promoted `.sqlite` still passes `PRAGMA foreign_key_check` across all 24 `REFERENCES` constraints in `finalize_extract_staging_db()` and `./tools/check extract`, plus pre-commit `PRAGMA foreign_key_check` in `tools/twdll-dwarf`.
*   **Rollout & Rollback:** Delivered as a single bounded cleanup pass with no breaking changes to `.twdll/` layout, `.sqlite` table/column structure, or CLI/MCP commands. Fully reversible via `git revert`.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

All changes below execute in a single bounded cleanup pass with no rewrites to working `cli/src/` logic or `tools/check*.py`.

### Target Files to Create, Modify, or Delete

#### 1. `cli/pyproject.toml` (Modify)

*   **Type / Scope**: Python tooling & linter configuration
*   **Proposed Changes**:
    *   In `[tool.ruff.lint].select`, remove `"C90"`, `"TID"`, `"PLR0912"`, `"PLR0913"`, `"PLR0915"`. Keep `"E"`, `"F"`, `"W"`, `"I"`, `"UP"`, `"B"`, `"SIM"`, `"PTH"`, `"PT"`, `"RUF"`, `"C4"`, `"PIE"`, `"RET"`.
    *   Delete the `[tool.ruff.lint.mccabe]`, `[tool.ruff.lint.pylint]`, and `[tool.ruff.lint.flake8-tidy-imports.banned-api]` sections.
    *   In `[tool.basedpyright]`, change `typeCheckingMode = "strict"` to `typeCheckingMode = "standard"` and change `include = ["src", "tests"]` to `include = ["src"]`.
    *   Leave `[tool.importlinter]` and all 10 `[[tool.importlinter.contracts]]` entries completely untouched.
*   **Rationale**: Removes complexity/size caps and strict test-typechecking friction while preserving bug-catching Ruff rules, `standard` type checking on production code, and all 10 `import-linter` boundary contracts. (`tools/check.py` invokes `basedpyright` and `lint-imports` via `pyproject.toml` defaults and requires no edits.)

#### 2. `cli/src/twdll/database.py` (Modify)

*   **Type / Scope**: SQLite staging DDL and writer
*   **Proposed Changes**:
    *   In `CORE_EXTRACT_DDL` and `DWARF_EXTRACT_DDL`, strip `DEFERRABLE INITIALLY DEFERRED` from all 24 `REFERENCES` foreign-key declarations, keeping plain `REFERENCES parent(col)` and all `STRICT` / `CHECK` clauses intact.
    *   In `init_extract_staging_db` and `ExtractStagingWriter.__enter__`, remove `PRAGMA foreign_keys = ON`.
    *   Simplify `ExtractStagingWriter.transaction()` to a plain transaction context manager: keep the re-entrant `self._in_transaction` guard, `conn.commit()` on normal exit, and `conn.rollback()` on exception; remove `conn.in_transaction` checks, `PRAGMA foreign_keys = OFF/ON` toggling, and mid-extract `PRAGMA foreign_key_check`.
    *   Keep `PRAGMA foreign_key_check` in `finalize_extract_staging_db()` unchanged as the single Python-side referential integrity gate before promoting `.sqlite.staging` to `.sqlite`.
*   **Rationale**: Eliminates write-time OLTP FK tracking and pragma-toggling complexity on a write-once staging artifact while preserving atomic pre-promotion FK enforcement.

#### 3. `tools/twdll-dwarf/src/db.rs` (Modify)

*   **Type / Scope**: Rust DWARF SQLite writer test DDL
*   **Proposed Changes**:
    *   In the unit-test DDL constant (`DDL_12_TABLES`), strip `DEFERRABLE INITIALLY DEFERRED` from foreign-key declarations to stay in parity with `cli/src/twdll/database.py`.
    *   Keep `PRAGMA foreign_keys = OFF;` during bulk insert and `conn.verify_foreign_keys()` (`PRAGMA foreign_key_check;`) before `COMMIT` unchanged.
*   **Rationale**: Keeps Rust test DDL aligned with `database.py` while retaining fail-fast pre-commit FK verification for `twdll-dwarf`.

#### 4. `cli/tests/test_database.py` (Modify)

*   **Type / Scope**: Database unit tests
*   **Proposed Changes**:
    *   Remove SQLite-engine and pragma-toggling unit tests: `test_all_19_tables_enforce_strict_mode`, `test_strict_rejects_wrong_column_types`, `test_check_constraints_reject_invalid_values`, `test_writer_transaction_allows_forward_thunk_and_rejects_orphans`, and `test_writer_transaction_rollback_leaves_zero_rows_and_restores_fk_pragma`.
    *   Keep staging lifecycle, WAL cleanup, core/DWARF loader roundtrips, `test_core_enum_check_constraints_match_domain_enums`, and `test_finalize_rejects_foreign_key_violations_before_promotion`.
    *   Ensure `test_finalize_rejects_foreign_key_violations_before_promotion` (or a sibling test) also verifies that valid forward-referenced thunks commit and promote cleanly through `finalize_extract_staging_db`.
*   **Rationale**: Stops testing SQLite's C engine and deleted pragma-toggling internals while verifying the real promotion contract (valid forward refs promote; any orphan aborts promotion).

#### 5. `cli/tests/test_architecture.py` (Delete)

*   **Type / Scope**: Architecture ceremony test
*   **Proposed Changes**: Delete the file.
*   **Rationale**: Module import boundaries are already enforced by `import-linter`; banning `# type: ignore` and asserting exact `__all__` lists add friction without protecting binary accuracy.

#### 6. `cli/tests/fixtures/ghidra_fakes.py` and `cli/tests/fixtures/__init__.py` (Delete)

*   **Type / Scope**: Fake-Ghidra test harness
*   **Proposed Changes**: Delete both files (and empty `cli/tests/fixtures/` directory).
*   **Rationale**: Drops 625 lines of fake Ghidra/JPype object reimplementation that cannot catch real Ghidra runtime bugs.

#### 7. `cli/tests/test_dwarf_types.py`, `cli/tests/test_dwarf_layouts.py`, `cli/tests/test_dwarf_signatures.py`, `cli/tests/test_dwarf_locals.py` (Delete)

*   **Type / Scope**: Fake-Ghidra enrich-pass unit tests
*   **Proposed Changes**: Delete all four files (the only callers of `fixtures.ghidra_fakes`, removing 862 lines).
*   **Rationale**: Real-binary `./tools/check analyze` and `./tools/check extract` are the authoritative verification oracle for Ghidra enrich passes.

#### 8. `SPEC.md` (Delete)

*   **Type / Scope**: As-built specification document
*   **Proposed Changes**: Delete `SPEC.md`.
*   **Rationale**: Removes the 234-line code-mirroring document that caused doc-sync overhead on every internal change; code and `./tools/check` are the source of truth.

#### 9. `AGENTS.md` (Modify)

*   **Type / Scope**: Repository agent governance and hard working rules (modeled on `warscape_community_editor/AGENTS.md`)
*   **Proposed Changes**:
    *   Remove all references to `SPEC.md` and strip linter/dataclass/`slots=True`/zero-`# noqa` micromanagement (those mechanics live in `cli/pyproject.toml`, not `AGENTS.md`).
    *   Structure `AGENTS.md` in the same compact (~45-line), high-signal format as `warscape_community_editor/AGENTS.md`:
        1. **Project guidance header (1 short paragraph):** Two-phase architecture (`init -> analyze -> extract -> [sql / derive]` building the SQLite Knowledge Base that later powers the frozen `src/` C++ SDK, Plugin SDK, plugins, and script extender), target binaries, check/gate commands (`./tools/check`, `./tools/check binaries|analyze|extract`), and `"grill me"` before feature implementation.
        2. **Compact Task Routing table:** Points to `PLAN.md`, `docs/re/*`, and `.agents/rules/bukdevice.md`.
        3. **`## Working rules` (explicit, non-negotiable invariants—not soft guidelines):**
           - **Closed core, open extensions:** Never rewrite core step runners (`analyze.py`, `extract.py`, `_ghidra/runtime.py`, `tools/check.py`) to add binary/arch logic; plug into `_ghidra/profiles.py` or a 1-file pass slot in `_ghidra/{analyze,enrich,extract}_passes/` paired with a `./tools/check` rule.
           - **Binary physics & conservation are absolute:** Exact ELF/PE/ABI keys only—never string/prologue/mnemonic heuristics, silent skips, or hardcoded VAs/counts. Every promoted `.sqlite` must pass `PRAGMA foreign_key_check` and `./tools/check extract` with `0` violations.
           - **Raw RE facts & `SHA256` provenance:** `docs/re/` holds only empirically verified engine facts tagged with binary `SHA256` and verification method (never modding/hook code or task lists); unproven claims must be marked `ASSUMPTION / To settle`.
           - **Frozen tree is off-limits:** Never edit `src/`, root `CMakeLists.txt`, root `tests/`, or legacy LDoc until the KB pipeline is complete.
           - **User state, dependencies & git safety:** Never edit/delete live `.twdll/`, `twdll.toml`, add dependencies, or run `clean`/git commit/tag/push without explicit approval.
           - **Simplest direct implementation:** No speculative abstractions, no fake-Ghidra unit test harnesses, and no write-time OLTP staging tricks (`PRAGMA foreign_keys = OFF` during staging bulk loads; single `PRAGMA foreign_key_check` before promotion).
           - **Cross-platform & formatting:** No hardcoded machine paths, `pathlib.Path` only, English in all repo files/code/comments/CLI output, run `./tools/check` before finishing.
*   **Rationale**: Replaces vague guidelines and the deleted 234-line `SPEC.md` with hard, unambiguous invariants modeled on `warscape_community_editor/AGENTS.md`—giving agents the full architectural picture and strict boundaries without polluting their context with linter trivia.

#### 10. `PLAN.md` (Modify)

*   **Type / Scope**: Active roadmap (modeled on `warscape_community_editor/PLAN.md`)
*   **Proposed Changes**:
    *   Remove references to `SPEC.md` (lines 10 and 38) and update the documentation model note to `AGENTS.md` + `PLAN.md` + `docs/plans/*.md` + `docs/re/` + `docs/designs/` (matching `warscape_community_editor`'s no-`SPEC.md` layout).
    *   Keep the Status summary, the Plans table (`docs/plans/*.md`), and a concise `## Decisions that still hold` section, removing any bullets already stated as hard rules in `AGENTS.md` or `docs/plans/pipeline.md`.
*   **Rationale**: Eliminates broken `SPEC.md` links and cross-document duplication while giving `PLAN.md` one clear role.

#### 11. `docs/plans/pipeline.md` (Modify)

*   **Type / Scope**: Active pipeline plan
*   **Proposed Changes**:
    *   Remove the `SPEC.md` reference on line 4 and Slice 4 note.
    *   Delete Queue `A0` (the planned 11th `import-linter` contract, `# noqa` ban, and pass-registration lint task) so Queue `A1` (`attila_linux_64` real-binary audit) is the first actionable item.
    *   Remove duplicated architectural bullets already stated in `AGENTS.md`.
*   **Rationale**: Unblocks Queue `A1` and Queue `B1` directly instead of scheduling another static-guardrail detour.

#### 12. `docs/plans/derive.md` (Modify)

*   **Type / Scope**: Shelved post-extract plan
*   **Proposed Changes**: Remove `[SPEC.md](../../SPEC.md)` from the `References` header line.
*   **Rationale**: Prevents a dangling documentation link after deleting `SPEC.md`.

### Verification Plan

*   **Static Analysis, Formatting & Architecture Gate**: Run `./tools/check` and confirm exit code `0` across `ruff format --check`, `ruff check`, `basedpyright` (`standard` on `cli/src/`), `lint-imports` (all 10 contracts passing), `pytest` (remaining non-mock tests passing), `cargo clippy -D warnings`, and `cargo test`.
*   **Real-Binary Regression Gate**: Run `./tools/check binaries` and (where staged `.sqlite` exists locally) `./tools/check extract attila_linux_64` to confirm `schema_strict_and_foreign_keys` and all physics rules pass with `0` violations.
*   **Link Sanity Check**: Grep the active tree for `SPEC.md` and `ghidra_fakes` to verify zero remaining dangling references outside historical design notes (`docs/designs/strip_ceremony.md`).

--------------------------------------------------------------------------------

*Drafted with EGM*
