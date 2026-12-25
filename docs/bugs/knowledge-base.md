# Known Errors of the Windows Databases

What the pseudocode of `attila_windows_32`, `rome2_windows_32` and `tob_windows_32` still shows wrong. Check these places in
the machine code before a mod relies on them. Numbers are functions that show the error, in Attila / Rome II / Thrones.
Evidence: [audit](../reviews/2026-12-23-windows-kb-audit.md). Rarer cases: [known limits](../plans/windows-kb.md#known-limits).

Keep this file to one page: delete an entry when it is fixed, add a new one with an address.

## 1. A parameter has the wrong type, mostly `float` (about 500 per game)

- **You see:** `FUN_101c1e30(param_1,1.4013e-45,0)`, `(float)pointer`, or `0x11afde2c` where a text belongs.
- **True:** `FUN_101c1e30(param_1,1,0)`. The bits are right, the type is not: the tiny fraction is the whole number 1,
  `(float)p` passes the pointer `p` unchanged, and the table `strings` has the text of the address.
- **Cause:** `_stack_parameter_types()` in `pe32_signatures.py` stores the type that the decompiler guessed.
- **Fix:** store `float` only where the function reads the parameter with a float instruction, otherwise `undefined4`.

## 2. A tiny function has the name of an unrelated library (220 / 4,538 / 4,308)

- **You see:** `OC3Ent::Face::FxName::GetNameEntry(x)` or `AK::WriteBytesMem::Bytes(x)` in code without faces or sound.
- **True:** a function like `return *x` that hundreds of classes share. Its name and types say nothing about `x`.
- **Cause:** the linker keeps one copy of functions with the same code, and one of them is exported by name.
- **Fix:** such a function loses the exported name and types; the table `symbols` keeps the export.

## 3. The first parameter does not exist (847 / 633 / 921)

- **You see:** `void __fastcall FUN_100391e0(uint3 param_1)`, and `param_1` is only stored.
- **True:** the function has no parameter.
- **Cause:** `push ecx` that only makes room for a local variable counts as a use of ECX.
- **Fix:** count it neither as a parameter nor as an argument.

## 4. One argument too many at the end (10 / 3 / 17)

- **You see:** `FUN_1070ef90(param_2,param_3,auStackY_210 + 0x83,param_1)`.
- **True:** three arguments. The last one is room for a local variable of the caller.
- **Cause and fix:** as in 3.

## 5. A function is missing (7 / 3 / 9 known)

- **You see:** no row in `functions` for `0x1017eff0`, although three virtual tables point to it.
- **True:** the code is there: `mov al,[ecx+0x54]; ret`.
- **Cause:** not examined yet.
