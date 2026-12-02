# `PE32` Compiler, MSVC x86 ABI & Relocation Physics (`empire.retail.dll`)

- **Binaries (`SHA256`):**
  - `rome2_windows_32.dll`: `07cb2215b80591224a5f8889963344d560492f09c4d22696c988b957ca49b2b7` (`2026-04-02 UTC`)
  - `attila_windows_32.dll`: `8a40cbcff108e1cba14cc7eb6c7f4dfb054c7745b236d1bfc0fde5c85e2a353d` (`2026-04-02 UTC`)
  - `tob_windows_32.dll`: `89b7d958d2f8906d301b4be3cbe7b36fe7a544c90ce5c92c7fbaa319c1427a03` (`2023-07-04 UTC`)
- **Verification:** `pefile` (`./tools/check binaries --report`), Ghidra `x86win.cspec`, and prior empirical Rome II census (`aeterna-roma`, flagged under §4–§5 for re-verification on the 2026 builds and `attila`/`tob`).

---

## 1. Compiler, `x86win.cspec` & Exception Handling Physics (All 3 Targets)

- **Toolchain & Data Model:** MSVC Linker `14.21`, x86-32 `ILP32` (`void*` 4B, `long` 4B, `wchar_t` 2B UTF-16LE), `/O2`, `/GR-` (RTTI disabled on engine code), `/Oy` (widespread frame-pointer omission), Dinkumware STL, Win32/D3D11.
- **Addressing Convention:** `ImageBase = 0x10000000` on all 3 retail DLLs; SQLite stores virtual addresses (`VA = ImageBase + RVA`). Cross-binary comparisons normalize via RVA/section offsets rather than raw VAs.
- **Bitfields & Destructors:** Microsoft bitfield packing (`<use_MS_convention value="true"/>`). MSVC emits **1 vtable slot** for virtual destructors (`scalar deleting destructor`), unlike Itanium's 2 slots (`D1Ev` + `D0Ev`).
- **Exception Handling (`FS:[0]` SEH & `x86win.cspec` Callfixups):** 32-bit x86 PE has no table-based unwind metadata (`.pdata` is absent on x86-32; `safe_seh_handler_count = 0` in LoadConfig). Exception handling uses runtime `FS:[0]` SEH chains and MSVC `FuncInfo` (`0x19930520..22`), with `x86win.cspec` SEH/CRT callfixups for `EH_prolog`, `EH_prolog3`, `SEH_prolog4`, `__chkstk`, and `__security_check_cookie`.
- **Calling Conventions (`x86win.cspec`):**
  - `__thiscall`: `ECX = this`; `thisbeforeretpointer="true"` (hidden `sret` pointer is 1st stack arg); callee pops stack.
  - `__fastcall`: `ECX`, `EDX` register arguments.
  - **Returns:** x87 FPU `ST0` for floats (unprototyped calls emit `in_ST0`/`extraout_ST0`), joined `EDX:EAX` for 64-bit integers.
- **`RET imm16` (`C2 imm16`) Precision:**
  - Machine `C2 imm16` encodes **total** `callee_pop_bytes` (`callee_pop_bytes % 4 == 0`), not per-parameter widths.
  - Plain `C3` (`RET`) is ambiguous between 0-stack-arg `__thiscall` and `__cdecl`.
  - Tail-jump functions (`JMP rel32`, `JMP [reg+off]`, `JMP [iat]`) have no `RET` instruction.

---

## 2. PE `.reloc` (`IMAGE_REL_BASED_HIGHLOW`, Type 3) Ground Truth

- `IMAGE_REL_BASED_HIGHLOW` applies strictly to **absolute 32-bit virtual addresses** (never `E8`/`E9` `rel32` call/jump displacements).
- **Measured `HIGHLOW` Totals on Current Staged Builds:**
  - `rome2_windows_32.dll`: `492,991` total (`39,301` unique `.rdata`/`.data -> .text` VAs).
  - `attila_windows_32.dll`: `482,184` total (`37,052` unique `.rdata`/`.data -> .text` VAs).
  - `tob_windows_32.dll`: `491,367` total (`37,064` unique `.rdata`/`.data -> .text` VAs).
- **Jump-Table vs. Function-Entry Precision:** `.rdata -> .text` `HIGHLOW` targets contain **both** function entry points (virtual methods, callbacks) **and** intra-function `switch` jump-table target labels. Function discovery must filter `.reloc` targets by non-overlapping control-flow bounds so jump-table labels are never split into bogus functions.

---

## 3. Exports & MSVC RTTI (`/GR-`) Reality

- **Exports Are Predominantly Middleware:**
  - `rome2_windows_32.dll`: `522` exports = `463` FaceFX (`OC3Ent::*`) + `56` `libcurl` + `entry_point` + `2` mod-option symbols.
  - `attila_windows_32.dll`: `59` exports = `56` `libcurl` + `entry_point` + `2` `EMPIREUTILITY` tweakers.
  - `tob_windows_32.dll`: `379` exports = `322` Wwise (`AK::*`) + `56` `libcurl` + `entry_point`.
- **RTTI Covers `<1%` of Engine Vtables:**
  - Measured `CompleteObjectLocator`s on current staged builds: `92` in `rome2_windows_32.dll` (`267` `TypeDescriptor`s), `92` in `attila_windows_32.dll` (`321` `TypeDescriptor`s), `15` in `tob_windows_32.dll` (`253` `TypeDescriptor`s).
  - Never rely on MSVC RTTI or PE exports to discover Warscape engine classes or vtables; vtables must be recovered from `.reloc`-backed `.rdata` pointer arrays referenced by constructor `*this = &vtbl` writes.

---

## 4. Empirical Rome II Census (Prior Build Reference)

Measured in `aeterna-roma` against a prior Rome II `empire.retail.dll` (`28` MiB, `ImageBase = 0x10000000`, `.msvcjmc` present):

- **Default Ghidra Function Gap (`63,326 -> 81,280`, `+17,954` functions, `~22%`, `0` overlaps):**
  - Default Ghidra left `18,643` undefined instruction runs (`~2.1` MiB of `.text`, up to `49,538` B per function) outside any function because stripped x86 PE32 has no `.symtab`/`.pdata` and virtual methods lack direct `E8 CALL` xrefs.
  - Recovery breakdown: Wave 1 (`1,993`: `1,973` env-var registrars + `20` `app_init`), Wave 2 (`14,524` `.rdata`/`.data -> .text` `.reloc` targets, `13,335` preceded by `0xCC`), Wave 3 (`1,384` `5B` `JMP rel32` thunks), Wave 4 (`34` flow-decoded MSVC prologues); absorbed `1,393` bogus jump-table `data_symbols` (`4,143 -> 2,750`).
- **Vtables vs. RTTI:** `9,639` real vtables (`123,569` slots, `3,698` families, max `265` slots: `8,934` `*obj = &PTR` stores, `466` `pe_data_vtable`, `138` `pe_reloc_table`, plus `2,892` x86 MI `this`-adjustor thunks and `201` ICF/purecall stubs) vs. `15` RTTI `CompleteObjectLocator`s.
- **Calling Conventions (`81,280` functions):** `__thiscall` `50.47%`, custom/leaf `29.40%`, `__fastcall` `19.34%`, `__cdecl` `0.73%`, `__stdcall` `0.06%`.
- **Function Exits:** `ret` (`C3`/`C2 imm16`) `92.13%`, `tail_jmp_rel32` `7.07%`, `tail_jmp_indirect` `0.46%`, `tail_jmp_iat` `0.26%`, `noreturn` `36`, `trap_int3` `3`.
- **Indirect Calls (`59,079` sites):** Function recovery reduced orphaned indirect calls `5,898 -> 608` (`45,252` polymorphic virtual, `8,907` monomorphic internal, `4,147` IAT import, `476` callback).
- **Decompiler Warnings:** `97.4%` (`1,081 / 1,110`) of `jumptable_failure` warnings were benign indirect tail jumps (`691` vtable `JMP [reg+off]`, `227` IAT `JMP [abs]`, `163` `JMP reg`); only `29` warnings in `16` functions were unrecovered `.reloc` switch tables (`JMP [reg*4+table]`). `6` `readonly_write` warnings were Ghidra SSA quirks on 16B `.rdata` SSE loads (`MOVAPS`/`PAND`).

---

## 5. To Settle

- **ASSUMPTION / To settle:** Re-measure default Ghidra function gap, recovered vtable count, calling-convention distribution, exit distribution, and decompiler warning breakdown directly on the staged `2026-04-02` `rome2_windows_32.dll`, `2026-04-02` `attila_windows_32.dll`, and `2023-07-04` `tob_windows_32.dll` during Queue B (`./tools/check analyze` & `./tools/check extract`).
