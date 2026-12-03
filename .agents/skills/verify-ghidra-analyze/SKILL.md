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

1. **Generate and read the deterministic report first:**
   - Run `./tools/check analyze --report <binary>` (or without `<binary>` for all analyzed targets).
   - This writes a gitignored snapshot to `.twdll/analyze/<binary>.report.json` alongside `.meta.json`.
   - Read the saved `.report.json`, the relevant `docs/re/` sheet (`binaries.md`, `abi_elf64.md` or `abi_pe32.md`, `docs/re/<binary>/*.md`), and `docs/plans/pipeline.md` so settled facts are not re-investigated.

2. **Isolate ONE falsifiable hypothesis or check claim:**
   - Pick a single anomaly from `.report.json` (e.g., `exec_mismatches`, `ram_outside_physical_exec`, `error_samples_in_physical_exec`, `undefined_non_pad_bytes`), an `ASSUMPTION / To settle` item, or an existing rule in `tools/check_analyze.py`.
   - State the claim in falsifiable form (e.g., *"All N uncovered runs in `.text` are referenced by `.eh_frame` / `.gcc_except_table`"*).

3. **Verify 100% of the population against an independent oracle:**
   - Write a read-only verification script in `/tmp` using `.twdll/uv/venv/bin/python` (open Ghidra projects via `twdll._ghidra.open_ghidra_program_copy` so `.twdll/analyze/` is never mutated).
   - **Never sample 5 items and extrapolate.** Measure all `N` items.
   - **Never verify a pass or check with the same heuristic that produced it.** Cross-check against independent binary physics: raw ELF64/PE32 bytes, `.symtab`, `.eh_frame`, `.gcc_except_table`, `.reloc`, exports, `C2 imm16`, or `dw_ranges` / `.twdll/extract/*.sqlite`.

4. **Record outcomes without creating stale status docs:**
   - **Falsified:** discard the hypothesis (or delete the `ASSUMPTION / To settle` entry).
   - **Partially accounted / unresolved exceptions:** keep or add an `ASSUMPTION / To settle` note in the target `docs/re/` file with exact counts, `binary_sha256`, and the verification method.
   - **100% proven:**
     - Record the invariant binary/Ghidra fact in `docs/re/` tagged with `SHA256` and verification method — **never write `"fixed"` status in Markdown**.
     - If it prevents regression, encode the invariant as an `@analyze_rule` in `tools/check_analyze.py` (where `./tools/check analyze` serves as the live PASS/FAIL source of truth).

5. **Clean up `/tmp` scripts and verify:**
   - Run `./tools/check py` (and `./tools/check analyze <binary>` if `tools/check_analyze.py` changed).
