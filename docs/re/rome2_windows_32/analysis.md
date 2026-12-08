# `rome2_windows_32` Analysis, Compiler & Relocation Facts

- **Binary:** `rome2_windows_32.dll` (`28,708,352` B, `ImageBase = 0x10000000`)
- **SHA256:** `07cb2215b80591224a5f8889963344d560492f09c4d22696c988b957ca49b2b7` (`2026-04-02 UTC`)
- **Verification:** `pefile`, `iced-x86`, Ghidra `x86win.cspec`, `./tools/check binaries`, `./tools/check analyze` (`10/10 PASS`), and `./tools/check extract` (`4/4 PASS`).

---

## 1. Compiler, `x86win.cspec` & Exception Handling

- **Toolchain & Data Model:** MSVC Linker `14.21`, x86-32 `ILP32` (`void*` 4B, `long` 4B, `wchar_t` 2B UTF-16LE), `/O2`, `/GR-` (RTTI disabled on engine code), `/Oy` (widespread frame-pointer omission), Dinkumware STL, Win32/D3D11, `delay_import_count = 0`.
- **Addressing Convention:** `ImageBase = 0x10000000`; SQLite stores virtual addresses (`VA = ImageBase + RVA`).
- **Bitfields & Destructors:** Microsoft bitfield packing (`<use_MS_convention value="true"/>`). MSVC emits **1 vtable slot** for virtual destructors (`scalar deleting destructor`), unlike Itanium's 2 slots (`D1Ev` + `D0Ev`).
- **Exception Handling (`FS:[0]` SEH & `x86win.cspec` Callfixups):** No `.pdata` on x86-32 (`safe_seh_handler_count = 0` in LoadConfig). Uses runtime `FS:[0]` SEH chains and MSVC `FuncInfo` (`0x19930520..22`), with `x86win.cspec` SEH/CRT callfixups for `EH_prolog`, `EH_prolog3`, `SEH_prolog4`, `__chkstk`, and `__security_check_cookie`.
- **Calling Conventions (`x86win.cspec`):**
  - `__thiscall`: `ECX = this`; `thisbeforeretpointer="true"` (hidden `sret` pointer is 1st stack arg); callee pops stack.
  - `__fastcall`: `ECX`, `EDX` register arguments.
  - **Returns:** x87 FPU `ST0` for floats (unprototyped calls emit `in_ST0`/`extraout_ST0`), joined `EDX:EAX` for 64-bit integers.
- **`RET imm16` (`C2 imm16`) Precision:**
  - Machine `C2 imm16` encodes **total** `callee_pop_bytes` (`callee_pop_bytes % 4 == 0`), not per-parameter widths.
  - Plain `C3` (`RET`) is ambiguous between 0-stack-arg `__thiscall` and `__cdecl`.
  - Tail-jump functions (`JMP rel32`, `JMP [reg+off]`, `JMP [iat]`) have no `RET` instruction.

---

## 2. `.reloc` (`IMAGE_REL_BASED_HIGHLOW`, Type 3) Ground Truth

- `IMAGE_REL_BASED_HIGHLOW` applies strictly to **absolute 32-bit virtual addresses** (never `E8`/`E9` `rel32` call/jump displacements).
- **Measured `HIGHLOW` Total:** `492,991` (`39,301` unique `.rdata`/`.data -> .text` VAs; `39,299` excluding embedded `.reloc` pointer-table slots inside `.text`).
- **Three Physical Recovery Channels (`pe32_reloc_recovery`):**
  1. **Non-exec -> exec `HIGHLOW` targets:** vtables, static initializers (`_initterm`), global callback tables (excluding targets that are themselves `.reloc` slots).
  2. **Exec -> exec `IMMEDIATE32` `HIGHLOW` targets:** function pointers embedded in instruction immediates (`push imm32`, `mov [mem], imm32`, `mov reg, imm32` callbacks and `_atexit` destructors). Physically disjoint from `MEMORY` `disp32` switch jump-table references (`jmp [reg*4 + disp32]`); targets already inside an existing function body are skipped so local SEH labels are never split.
  3. **Transitive direct near `CALL` (excluding `call $+5` PIC thunks) and `JMP`/`Jcc` closure**, plus missing `RefType.DATA` xrefs.
- **Unrecovered `.text` Switch Jump-Table Cases (Deferred):** Across the 3 PE32 DLLs, ~`32`–`53` `.text` `switch` tables (`207` targets in Rome II, `226` in Attila, `316` in ToB; `1.4%`–`2.0%` of `.text` table relocs) have case blocks outside function bodies; these are intra-function `switch` branches rather than standalone functions and are intentionally left out of function creation.

---

## 3. Exports & MSVC RTTI (`/GR-`)

- **Exports (`522`):** Predominantly middleware — `463` FaceFX (`OC3Ent::*`) + `56` `libcurl` + `entry_point` + `2` mod-option symbols (`406` executable roots).
- **RTTI Covers `<1%` of Engine Vtables:** `92` valid `CompleteObjectLocator`s (`267` `TypeDescriptor`s). Vtables are anchored offline via `pe_reloc_code_ptrs` (`1:1` non-exec -> exec `HIGHLOW` table).

---

## 4. Ghidra 12.2 Analysis, Quirks & SQLite Extract Census

Verified against `SHA256: 07cb2215b80591224a5f8889963344d560492f09c4d22696c988b957ca49b2b7` via `./tools/check analyze --report rome2_windows_32` and `./tools/check extract --report rome2_windows_32`:

- **Ghidra `PeLoader` & Profile:** `PeLoader` maps PE sections aligned to `SectionAlignment = 4096` (splitting initialized vs uninitialized `.data` BSS tails cleanly) plus `2` loader-only blocks (`Headers`, `tdb`). Default `_WINDOWS_32_PROFILE` (`analyzer_options = ()`) is empirically optimal.
- **Sections:** `8/8` exact (`0` exec mismatches, `2` Ghidra-only blocks).
- **Functions & `.text` Accounting (`24,591,872` B):** `94,467` RAM functions (`506` thunks, `0` null, `0` overlaps, `0` outside exec, `0` `RET imm16` conflicts, `0 / 39,299` missing `.rdata`/`.data -> .text` `.reloc` targets); `fn = 23,813,672` B (`96.84%`), `undef_pad_nop = 668,479` B (`2.72%`), `data_out = 85,209` B (`0.35%`), `insn_out = 7,170` B (`0.03%`), `undef_other = 17,342` B (`0.07%`).
- **SQLite KB (`385.65 MiB`):** `sections = 10`, `functions = 94,467`, `pseudocode = 94,467` (`ok = 94,467`, `err = 0`, `timeout = 0`), `symbols = 727,785`, `strings = 42,234`, `xrefs = 1,725,658`, `pe_imports = 736`, `pe_reloc_code_ptrs = 135,917`, `pe_function_exits = 94,467`.
- **Decompiler Profile & Verified Upstream Quirk:** `decompile_ms` `p50 = 4`, `p95 = 42`, `max = 307,607` (`0x1151fd90`, `29,011` B `glewContextInit`; `0x10095280`, `49,538` B `AUTO_CAMPAIGN_VARIABLE_TWEAKER` static initializer — both succeed cleanly under `retry_timeout_seconds = 600`); `BADSPACEBASE = 5`, `Unable to merge symbol = 0`, `in_stack_ = 331`.
- **Negatively-Biased 1-Based UTF-8 `switch` (`halt_baddata = 1`):** `0x1100ec60` (`137` B UTF-8 encoder; identical helper at `0x1136fda0` in Attila and `0x11349a80` in ToB) dispatches `iVar2 in {1, 2, 3, 4}` through an MSVC negatively-biased jump table (`table - 4`). Ghidra 12.2 evaluates unreachable `case 0` and emits `/* WARNING (jumptable): Sanity check requires truncation of jumptable */ ... case 0: halt_baddata();` while decompiling all real `case 1..4` branches cleanly (`status = 'ok'`).
