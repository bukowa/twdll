# `rome2_windows_32` Analysis, Compiler & Relocation Facts

- **Binary:** `rome2_windows_32.dll` (`28,708,352` B, `ImageBase = 0x10000000`)
- **SHA256:** `07cb2215b80591224a5f8889963344d560492f09c4d22696c988b957ca49b2b7` (`2026-04-02 UTC`)
- **Verification:** `pefile` (`./tools/check binaries --report`) and Ghidra `x86win.cspec`.

---

## 1. Compiler, `x86win.cspec` & Exception Handling

- **Toolchain & Data Model:** MSVC Linker `14.21`, x86-32 `ILP32` (`void*` 4B, `long` 4B, `wchar_t` 2B UTF-16LE), `/O2`, `/GR-` (RTTI disabled on engine code), `/Oy` (widespread frame-pointer omission), Dinkumware STL, Win32/D3D11.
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
- **Measured `HIGHLOW` Total:** `492,991` (`39,301` unique `.rdata`/`.data -> .text` VAs).
- **Jump-Table vs. Function-Entry Precision:** `.rdata -> .text` `HIGHLOW` targets contain **both** function entry points (virtual methods, callbacks) **and** intra-function `switch` jump-table target labels. Function discovery must filter `.reloc` targets by non-overlapping control-flow bounds so jump-table labels are never split into bogus functions.

---

## 3. Exports & MSVC RTTI (`/GR-`)

- **Exports (`522`):** Predominantly middleware — `463` FaceFX (`OC3Ent::*`) + `56` `libcurl` + `entry_point` + `2` mod-option symbols.
- **RTTI Covers `<1%` of Engine Vtables:** `92` valid `CompleteObjectLocator`s (`267` `TypeDescriptor`s). Vtables must be recovered from `.reloc`-backed `.rdata` pointer arrays referenced by constructor `*this = &vtbl` writes.

---

## 4. To Settle

- **ASSUMPTION / To settle:** Measure default Ghidra function gap, recovered vtable count, calling-convention distribution, exit distribution, and decompiler warning breakdown directly on the staged `2026-04-02` `rome2_windows_32.dll` (`SHA256: 07cb2215b80591224a5f8889963344d560492f09c4d22696c988b957ca49b2b7`) via `./tools/check analyze --report rome2_windows_32` and `./tools/check extract`.
