# Structural Fingerprinting & Cross-Binary Symbol Porting (`twdll derive`)

- **Status:** Shelved (post-extract architecture & research seed — start only after [PLAN.md](../../PLAN.md) Queues A, B, and C `twdll sql` are complete)
- **References:** [PLAN.md](../../PLAN.md), [docs/re/binaries.md](../re/binaries.md)
- **Future Scope:** Dedicated `twdll derive` framework (`DeriveContext` + 1-file `derive_passes/` + `tools/check_derive.py`) and optional physical fingerprint tables in `extract`.

---

## 1. Core Goal & Dual Use Cases

Once `.twdll/extract/*.sqlite` databases hold 100% physically verified single-binary facts across `attila_linux_64` and the 32-bit Windows targets (`attila_windows_32`, `rome2_windows_32`, `tob_windows_32`), we need a disciplined, repeatable framework to map functions, classes, vtables, and struct fields across binaries **without manual guesswork or brittle byte-wildcard signatures**:

1. **Cross-Architecture Symbol Porting (`ELF64 DWARF -> PE32 Windows`):**
   Use `attila_linux_64.sqlite` (full C++ class, method, enum, and field names) as a semantic/topological dictionary to identify corresponding stripped functions, vtables, and subsystems in `attila_windows_32`, `rome2_windows_32`, and `tob_windows_32`.
2. **Cross-Patch Version Tracking (`Old PE32 -> Updated PE32`, e.g. Rome II *Pantheon Update*):**
   When a Steam game update shifts every virtual address in `empire.retail.dll`, run the exact same framework between `<game>_old.sqlite` and `<game>_new.sqlite` to port verified function/vtable identities automatically in seconds.

---

## 2. Hard Two-Layer Data Boundary (Never Pollute `extract`)

To preserve 100% trust in raw extracted databases, physical extraction and cross-binary matching must never share tables or mutate each other:

1. **Layer 1 — Physical Fingerprint Tables (inside `.twdll/extract/<binary>.sqlite`):**
   - Stores **exclusively 100% single-binary machine facts** measured from that binary alone (zero cross-binary names, zero hypotheses).
   - Candidate physical fingerprint tables to evaluate empirically during future research (adding only what proves high-signal and deterministic):
     - **Vtables, MI Thunks & Slots:** `.reloc`-backed vtable addresses, slot count, ordered slot function addresses, shared/inherited slot patterns, constructor `*this = &vtbl` write sites, and decoded x86 multiple-inheritance `this`-adjustor thunks (`add/sub ecx, imm; jmp target` -> `(primary_vtbl, secondary_vtbl, this_delta, target_fn)` mapping directly onto `dwarf_secondary_vtables` / `_ZThn*` without RTTI). Exclude MSVC `/OPT:ICF` and trivial/purecall stubs (`ret`, `xor eax,eax; ret`, `_purecall`) before slot-overlap or hierarchy matching to avoid false class merges.
     - **Object Allocation & Constant Call-Site Args:** Intra-procedural `esp`-tracked backward CFG recovery of constant call-site arguments (`custom_malloc(size)` preceding `*obj = &vtbl`, `lua_pushcclosure(L, fn, nup)`, enum/option constants) alongside `.reloc`-backed `{str_ptr, fn_ptr}` static registration arrays (`luaL_Reg`, `lualibs[]`, `protocols[]`).
     - **Function Exit, Interface & Stack Physics:** Machine `C2 imm16` `callee_pop_bytes`, exit kind (`ret`, `tail_jmp_rel32`, `tail_jmp_indirect`, `tail_jmp_iat`), instruction/basic-block counts (iterating exact disjoint multi-range function bodies, never `[min, max)`), direct call out-degree/in-degree, and co-invoked virtual-slot + `RET imm16` interface signatures `{(slot_offset, callee_pop_bytes)}` for string-less functions.
     - **Anchor Literals, Middleware Closure & Field Accesses:** Referenced string literals, non-trivial scalar/float/enum constants, imported API calls, `[reg + disp]` struct-offset read/write patterns, and middleware-cluster isolation via outbound external-callee closure (statically linked Lua / `libcurl` / `zlib` / FaceFX blocks whose direct callees stay strictly within CRT/IAT/ICF stubs).

2. **Layer 2 — Derived Mapping Database (inside `.twdll/derive/<source>__<target>.sqlite`):**
   - Stores **cross-binary matches and ported metadata** produced from two read-only `extract` databases.
   - Every derived row must carry explicit provenance:
     - `source_binary`, `source_sha256`, `source_address` (or `type_id`),
     - `target_binary`, `target_sha256`, `target_address`,
     - `pass_name` (which 1-file pass produced the match),
     - `confidence_tier` (`EXACT_ANCHOR` for unique physical invariants vs. `PROPAGATED` for callgraph/vtable neighborhood propagation),
     - `evidence_json` (exact matched strings, vtable slot topology, constants, or caller/callee anchors).

---

## 3. Symmetric Framework Architecture (`Core + Passes + Check Gates`)

`twdll derive` must mirror the exact closed-core architecture of `twdll analyze` and `twdll extract` so agents cannot introduce ad-hoc monolithic matching scripts:

```text
DeriveContext(source_db [ro], target_db [ro], staging_writer)
    │
    ├──► derive_passes/pass_01_unique_string_anchors.py   ──► PassStats
    ├──► derive_passes/pass_02_vtable_shape_anchors.py    ──► PassStats
    ├──► derive_passes/pass_03_callgraph_propagation.py   ──► PassStats
    └──► finalize_derive_db() + tools/check_derive.py (@derive_rule)
```

- **Closed Core Runner (`derive.py`):** Opens both `source_db` and `target_db` strictly read-only (`?mode=ro`), initializes an atomic `.sqlite.staging` output with `STRICT` + `DEFERRABLE FK` tables, executes registered `DERIVE_PASSES` in order, records `PassStats`, and promotes atomically only after `PRAGMA foreign_key_check`.
- **Isolated 1-File `derive_passes/`:** Each matching technique lives in one independent module (`import-linter` independence contract) taking `DeriveContext` and emitting structured matches + telemetry—zero cross-pass imports, zero hardcoded VAs.
- **Deterministic `@derive_rule` Verification (`tools/check_derive.py`):**
  - Zero `1:N` or `N:1` ambiguity violations inside `EXACT_ANCHOR` passes (unless explicitly classified as compiler ICF/clone groups).
  - Cross-check on `attila_linux_64 -> attila_windows_32`: verify that propagated matches never contradict independent unique-string or vtable-slot anchors.
  - Item-by-item conservation of anchor candidates (`Matched + Ambiguous_Excluded + Absent_In_Target == Total_Source_Anchors`).

---

## 4. Future Research Agenda (When Stage Unfreezes After `twdll sql`)

Before writing `derive.py` or adding extra fingerprint tables to `database.py`, run a bounded research & prototyping session covering:

1. **Empirical Query Trial via `twdll sql`:** Test manual cross-binary SQL queries on the 4 completed `extract` databases (starting with Stage 3 Milestone 0 targets: `lua_State` factory, mode transitions, `MESSAGE_REPORTER`, and `CAI_INTERFACE::make_occupation_decision`) to see which physical features uniquely identify functions across `ELF64` and `PE32` vs. where `7`-table core schema falls short.
2. **Prior Art & Local Tooling Audit:** Evaluate deterministic fingerprinting techniques from industry diffing tools (*Diaphora*, *BinDiff*, Ghidra 12.2 built-in `BSim` / `Version Tracking`) and local Warscape function-ID / binary-contract experiments—filtering strictly for address-free, zero-guessing signals that survive compiler (`GCC/Clang LP64` vs. `MSVC ILP32`) and branch (`Rome II` / `Attila` / `ToB`) divergence.
3. **Incremental Schema & Pass Lock ("Grill Me"):** Settle exact `extract` fingerprint table DDL (if any beyond Queue B) and `derive` schema in this document before writing production code, shipping strictly one pass + one `@derive_rule` per session.
