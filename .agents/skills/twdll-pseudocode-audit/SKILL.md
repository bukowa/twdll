---
name: twdll-pseudocode-audit
description: Run the automated 100%-binary Ugliness Radar + parallel Flash observation swarm on twdll 64-bit C pseudocode, then synthesize a plain-language audit report and recommendation.
disable-model-invocation: true
---

# Pseudocode Audit (`/twdll-pseudocode-audit`)

Run an automated, repeatable audit of 64-bit Ghidra C pseudocode quality anchored to 1-to-1 C++ source reconstruction.

## Architecture & Strict Division of Labor
1. **Python Radar (`tools/ghidra-audit/radar.py`):** Scans 100% of extracted functions in `.twdll/extract/ghidra_attila_linux_64.sqlite` (0 LLM tokens), computes the whole-binary scoreboard + automatic delta vs. the previous run, and builds targeted + blind gameplay chunks with `/* DWARF-FACTS */` headers.
2. **Parallel Flash Swarm (`tools/ghidra-audit/pseudocode_audit_workflow.py`):** Runs parallel `flash` workers strictly as **eyes and catalogers**—they report verbatim 2–4 line C snippets and visible symptoms ONLY. They NEVER propose pipeline fixes or guess internal root causes.
3. **Main Agent Synthesis (You):** After the workflow finishes, YOU read `tools/ghidra-audit/runs/latest_report.md`, evaluate the evidence with your own judgment, separate real pipeline defects from `-O2`/Ghidra compiler noise, and present a clear, jargon-free report to the user.

## Execution Procedure
1. **Launch the workflow** using `run_workflow`:
   - `ScriptPath`: `<workspace_root>/tools/ghidra-audit/pseudocode_audit_workflow.py` (resolve `<workspace_root>` to the active `twdll` repository absolute path)
   - `Description`: `"Run 100%-binary pseudocode radar and parallel Flash observation swarm"`
   - `Args` (adjust if the user requested a larger/smaller sample or specific seed):
     - Default quick pass: `{"targeted_chunks": 8, "blind_chunks": 2, "funcs_per_chunk": 12}` (~120 functions)
     - Deep pass (if user asks for a big audit): `{"targeted_chunks": 32, "blind_chunks": 8, "funcs_per_chunk": 15}` (~600 functions)
2. **Wait for the workflow to complete**, then read `tools/ghidra-audit/runs/latest_report.md`.
3. **Synthesize in plain language (matching the user's language — Polish or English):**
   - **Scoreboard & Delta:** Show whole-binary cleanliness numbers and how they moved vs. the previous run.
   - **Worth fixing now (Top 3–5):** Ranked by how many functions across the whole game get cleaner. For each item:
     - Plain-language description of the visible ugliness
     - Concrete **Before → After** (2–4 lines of real C code from the report vs. what clean C++ should look like)
     - Scale (how many functions in the binary are affected)
   - **Compiler / Ghidra noise to ignore:** Items from the swarm that are natural `-O2` artifacts (offer to add them to `tools/ghidra-audit/noise_allowlist.json`).
   - **One Clear Recommendation:** End with a single decisive next step for the user to approve.
