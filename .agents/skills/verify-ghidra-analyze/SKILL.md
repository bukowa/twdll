---
name: verify-ghidra-analyze
description: >-
  Use when auditing an analyzed Ghidra `.gpr` database, generating or reading
  `./tools/check analyze --report`, or verifying RE hypotheses and existing
  `analyze` checks against raw binary/ABI ground truth before editing passes or `docs/re/`.
disable-model-invocation: true
---

# Verify Ghidra Analyze Hypotheses

## Workflow

1. **Read or refresh the deterministic report first:**
   - If `.twdll/analyze/<binary>.report.json` is missing or older than `.meta.json`, run `./tools/check analyze --report <binary>` (or `./tools/remote check analyze --report <binary>` when remote is configured). If it is already newer than `.meta.json`, reuse it instead of re-running Ghidra.
   - Read the saved `.report.json`, `docs/re/binaries.md`, `docs/re/<binary>/analysis.md`, and `PLAN.md` so settled facts and already-queued tasks are not re-investigated.

2. **Isolate ONE falsifiable hypothesis or check claim:**
   - Pick a single anomaly from `.report.json` (e.g., `exec_mismatches`, `ram_outside_physical_exec`, `error_samples_in_physical_exec`, `undefined_non_pad_bytes`), an `ASSUMPTION / To settle` item, or an existing rule in `tools/check_analyze.py`.
   - State the claim in falsifiable form (e.g., *"All N uncovered runs in `.text` are referenced by `.eh_frame` / `.gcc_except_table`"*).

3. **Verify 100% of the population against an independent oracle:**
   - Prefer fast offline oracles first (`.report.json`, raw ELF64/PE32 bytes, `.twdll/extract/*.sqlite` via `?mode=ro`).
   - When Ghidra program data is required, write a read-only script in `/tmp` using `.twdll/uv/venv/bin/python` (or `./tools/remote shell` when remote) opening the project via `twdll._ghidra.open_ghidra_program_readonly` (zero-copy, no `.lock`, transactions rejected). **Dump the needed Ghidra slice once to `/tmp/*.json` and run all follow-up classification iterations offline against raw binary bytes.**
   - **Never sample 5 items and extrapolate.** Measure all `N` items.
   - **Never verify a pass or check with the same heuristic that produced it.** Cross-check against independent binary physics: raw ELF64/PE32 bytes, `.symtab`, `.eh_frame`, `.gcc_except_table`, `.reloc`, exports, `C2 imm16`, or `dw_ranges` / `.twdll/extract/*.sqlite`.

4. **Record outcomes and hand off fixes cleanly (never mix audit and pass implementation):**
   - **Falsified:** discard the hypothesis (or delete the `ASSUMPTION / To settle` entry).
   - **Partially accounted / unresolved exceptions:** keep or add an `ASSUMPTION / To settle` note in `docs/re/<binary>/analysis.md` with exact counts, `binary_sha256`, and the verification method.
   - **100% proven — benign invariant / compiler physics (non-bug):**
     - Record the invariant binary/Ghidra fact in `docs/re/<binary>/analysis.md` tagged with `SHA256` and verification method — **never write `"fixed"` status in Markdown**.
     - If it prevents regression, encode the invariant as an `@analyze_rule` in `tools/check_analyze.py`.
   - **100% proven — real analysis defect/gap requiring a code, profile, or pass fix:**
     - **Stop before implementing the fix** in this verification session (one pass per session; never leave defects only in chat footnotes).
     - Record the verified root-cause census (`SHA256`, exact counts, oracle proof) in `docs/re/<binary>/analysis.md`.
     - Add one open `- [ ] **[ID]**` task to `PLAN.md` (or refine an existing open `[ID]` if it already covers the same scope — never write `- [x]`) specifying:
       1. target `<binary>` / arch,
       2. exact target slot (`_ghidra/profiles.py`, `_ghidra/analyze_passes/<name>.py`, or `tools/check_analyze.py`),
       3. measured empirical baseline counts from the oracle, and
       4. exact `@analyze_rule` / `./tools/check analyze <binary>` acceptance gate (`0` violations).
     - Only if the fix spans multiple passes or open design choices, create a linked `docs/plans/<topic>.md` referenced from `PLAN.md` (so `./tools/check docs` stays green); for a single 1-file pass or profile change, the `PLAN.md` line alone suffices.
     - **Implementation handoff (separate session):** execute one `[ID]` in its target slot + `@analyze_rule`, verify `./tools/check` and `./tools/check analyze <binary>` (`0` violations), delete the completed `- [ ] **[ID]**` line from `PLAN.md`, update `docs/re/<binary>/analysis.md` with post-fix facts (no `"fixed"` labels), and reference `[ID]` in the commit message.

5. **Clean up `/tmp` scripts and verify:**
   - Remove all `/tmp` scripts and JSON dumps created during verification.
   - Run `./tools/check py`, `./tools/check docs` (if `PLAN.md` or `docs/` changed), and `./tools/check analyze <binary>` (if `tools/check_analyze.py` changed).
