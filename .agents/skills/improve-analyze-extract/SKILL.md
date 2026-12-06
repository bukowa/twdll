---
name: improve-analyze-extract
description: >-
  Use when auditing `.twdll/analyze/` or `.twdll/extract/` outputs, triaging
  `./tools/check analyze --report` or `./tools/check extract` anomalies, or
  proving ELF64/PE32 binary-physics claims via adversarial Prover and Falsifier
  subagents to drive verified improvements to `analyze` and `extract`.
disable-model-invocation: true
---

# Improve `analyze` & `extract` via Verified Claims

## End Goal

Stage 2.5 converges when deterministic `./tools/check analyze` and `./tools/check extract` (`0` violations, zero LLM tokens) are exhaustive enough to **guarantee** that `.twdll/extract/<binary>.sqlite` faithfully captures every binary's sections, reachable functions, boundaries, vtables/jump tables, ABI/stack conventions, xrefs, and pseudocode — ready for cross-binary `twdll derive` and the 3-game Windows PE32 C/Lua SDK (`rome2_windows_32`, `attila_windows_32`, `tob_windows_32`, using DWARF-rich `attila_linux_64` as the semantic/topological reference).

Each run of this skill closes **one** unverified blind spot or anomaly across `analyze`, `extract`, or `tools/check_{analyze,extract}.py`: `.twdll/analyze/<binary>.{gpr,rep}` matters solely insofar as it affects `.sqlite`, and **truth beats closure** — exposing an unguarded defect or refuting a weak assumption is a win, never a failure to hide.

## Orchestrator Boundaries

1. **Thin Orchestrator Only:** Hold repository context (`PLAN.md`, `docs/re/`, `.report.json`) and talk to the user. **Never write or run scratch verification scripts in the main agent** — delegate all empirical probing and byte verification to the `Prover` and `Hostile Falsifier` subagents so main context stays clean and unbiased.
2. **Zero Pipeline Code Edits:** Never edit `cli/` or `tools/twdll-dwarf/` in this skill. Sessions produce falsifier-audited facts, `tools/check_{analyze,extract}.py` gates, or `PLAN.md` task specs — never pass or profile implementations.
3. **Upstream-First (`analyze` -> `extract`):** Because `extract` copies `.gpr`/`.rep` read-only, resolve upstream `analyze` corruption on a binary before chasing downstream `extract` symptoms, and assign every defect to the **earliest pipeline slot** where state diverges from binary physics.

## Workflow

1. **Quick triage and pick ONE high-value claim (Main Agent):**
   - **Local vs. Remote PC (`.agents/rules/remote.md`):** Remote offload is active when `TWDLL_REMOTE_HOST`, `.twdll/remote.toml`, or `~/.config/twdll/remote.toml` is set (note: SSH and reading `~/.config/` require `BypassSandbox: true`). If `<binary>` lacks `.twdll/analyze/` or `.twdll/extract/` outputs — or they predate pipeline code changes — **do not run heavy `twdll analyze` or `twdll extract` automatically**; stop, ask the user, and recommend running `./tools/remote run analyze|extract <binary>` on the remote PC rather than the local notebook.
   - **Read deterministic checks:** Reuse `.twdll/analyze/<binary>.report.json` when newer than `.meta.json` and `tools/check_analyze.py`; otherwise run `check analyze --report <binary>` (via `./tools/remote check` when remote holds the DB, reading `.report.json` over SSH without pulling `.gpr`/`.rep`; or locally with `BypassSandbox: true` if JVM/Ghidra hits sandbox limits — never redirect `XDG_*` env vars). When `.sqlite` exists, also run `check extract <binary>`.
   - **Goal-first triage (before launching heavy subagents):** Read `PLAN.md`, `docs/re/binaries.md`, `docs/re/<binary>/analysis.md`, and `cli/src/twdll/_ghidra/profiles.py` to skip already-queued `[ID]` tasks and deliberate analyzer settings. Prioritize defects that **actually corrupt `.sqlite` (`functions`, `xrefs`, `pseudocode`, `dwarf_*`) or block `derive` / PE32 SDK** over raw `.gpr`/`.report.json` cosmetics. If a quick read shows the issue is purely a reporting blindspot in `tools/check_analyze.py` or a deliberate profile tradeoff, skip heavy subagents and present a direct decision table to the user.
   - Unless the user named a target claim, pick **one** falsifiable claim with the highest downstream impact on `.sqlite` integrity (or ask the user if multiple candidates tie).

2. **Build executable proof & draft dossier (`Prover` Subagent):**
   - Invoke `self` subagent (`Role: "Empirical Claim Prover"`) with: target `<binary>`, exact falsifiable claim, target pair `tools/verify/verify_<topic>.py` + `tools/verify/verify_<topic>.md`, gitignored output dir `tools/verify/.out/`, and instructions to read and follow [references/prover.md](references/prover.md).
   - Require `Prover` to keep `tools/verify/verify_<topic>.py` (clean, `ruff`-compliant, relative repo root — no hardcoded machine paths), its JSON summary under `tools/verify/.out/`, and the initial Markdown dossier `tools/verify/verify_<topic>.md` stamped `Status: UNVERIFIED (Prover Draft)` on disk for audit.
   - If `Prover` returns `BLOCKED_MISSING_TOOL`, **stop immediately**, relay the missing capability and proposed cross-platform local tool/package to the user, and wait for approval before adding it.

3. **Attempt falsification & finalize dossier (`Hostile Falsifier` Subagent — max 1 revision):**
   - Invoke a fresh `self` subagent (`Role: "Hostile Proof Falsifier"`) with: the claim, `tools/verify/verify_<topic>.py`, `tools/verify/verify_<topic>.md`, `tools/verify/.out/`, and instructions to read and follow [references/falsifier.md](references/falsifier.md).
   - `Falsifier` appends its `## Falsifier Audit` section to `tools/verify/verify_<topic>.md` and updates the header to `Status: SURVIVED | SCRIPT_FLAW | FALSIFIED_BY_BINARY` (leaving every other file read-only).
   - If `Falsifier` reports `BLOCKED_MISSING_TOOL`, stop and relay to the user as above.
   - If `Falsifier` reports `SCRIPT_FLAW`, message `Prover` for **at most 1 revision** (updating `verify_<topic>.py` + refreshing the Prover sections of `verify_<topic>.md` back to `UNVERIFIED`) and re-run `Falsifier` once.
   - If `Falsifier` reports `FALSIFIED_BY_BINARY`, **never force 100% consensus** — partition the claim into proven sub-populations + proven counterexamples/defects.

4. **Present verdict, Decision Table & STOP gate, and wait for approval (Main Agent):**
   - Report: *(1)* Claim & Target `<binary>` (`SHA256`), *(2)* Independent Oracle Used, *(3)* Exact Population Partition (`N == sum(buckets)`), *(4)* `Falsifier` Verdict, *(5)* **Decision Table** (plain language, one row per distinct finding/bucket):
     `| Finding | Real Impact on .sqlite / Goal | What Fixing Delivers (+ Cost / Risk) | Verdict (FIX / REPORT-ONLY / STOP) |`
     and *(6)* Exact Proposed File Edits (or explicit **STOP — accept as-is, no pipeline changes needed**). **Stop and wait for explicit user approval.**
   - **Explicit STOP Permission:** Concluding `STOP` (recording durable facts in `docs/re/` and moving on without adding a `PLAN.md` task or new analyzer pass) is a **first-class successful outcome** whenever fixing a finding would add complexity, RAM/time cost, or cross-ABI `xrefs` noise without clear `.sqlite`/`derive`/PE32 value.
   - After user approval, apply strictly non-overlapping side effects:
     - **`FIX` (real high-value pipeline defect):** Add/refine one `- [ ] **[ID]**` in `PLAN.md` holding **transient pre-fix counts**, target `<binary>`, earliest owning slot (`_ghidra/profiles.py`, `_ghidra/analyze_passes/<name>.py`, `tools/twdll-dwarf/`, `_ghidra/enrich_passes/<name>.py`, or `_ghidra/extract_passes/<name>.py`), and target `@analyze_rule` / `@extract_rule` (`0` violations). Link `docs/plans/<topic>.md` from `PLAN.md` only if multi-pass design choices remain. In `docs/re/<binary>/analysis.md`, record **only durable binary/ABI/Ghidra causal mechanics** (`SHA256` + oracle method) — **never write transient pre-fix defect counts** into `analysis.md`.
     - **`STOP` (benign binary / ABI / deliberate-profile tradeoff / YAGNI):** Record the durable fact and rationale (`SHA256` + oracle method) in `docs/re/<binary>/analysis.md`, remove any settled `ASSUMPTION / To settle`, and promote lightweight checks into `@analyze_rule` or `@extract_rule` only when regression-worthy. Do **not** add `PLAN.md` churn.
     - **`REPORT-ONLY` (check or `--report` blindspot only):** Update `tools/check_analyze.py` or `tools/check_extract.py` directly without creating `PLAN.md` churn.
     - **Binary bytes contradict existing `docs/re/` or check rules:** Hard **STOP** and report `(binary, SHA256, address, raw bytes)`.
   - Clean up temporary dumps under `tools/verify/.out/` once finished. Do **not** leave giant one-off `tools/verify/verify_<topic>.{py,md}` scripts committed in the repository by default — after promoting durable facts into `docs/re/` and any reusable checks into `tools/check_{analyze,extract}.py`, ask the user whether to delete or archive them. Run `./tools/check` plus the affected `check analyze|extract <binary>` gate (via `./tools/remote check` when the DB lives on the remote PC).
