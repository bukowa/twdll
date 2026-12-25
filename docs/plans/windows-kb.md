# True Call Arguments in the Windows Databases

* **Scope:** pseudocode of `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`. Three numbers in a row always mean
  Attila / Rome II / Thrones.
* **Code:** `cli/src/twdll/_ghidra/analyze_passes/`: `pe32_call_sites.py` follows the stack, `pe32_float_registers.py` finds
  functions with arguments in XMM registers, `pe32_signatures.py` writes the results into the Ghidra project.

## Goal

At every virtual call Ghidra knows whether the call passes `this` and how many bytes the callee pops. Without help it
knows neither and guesses "no" and "nothing", so `this` disappears and later `[esp+x]` operands name the wrong variable.

```c
// 0x105af2e0 without this work: the machine code reads the second parameter
iVar4 = (*(code *)**(undefined4 **)(param_1 + 0x10))();
// with both facts written at the call
iVar4 = (*(code *)**(undefined4 **)(param_2 + 0x10))(param_2 + 0x10);
```

Names, types and structures from Linux come next. A type on a wrong argument would look right and mislead more than no
type, so the arguments come first.

## Method

1. **Follow ESP and ECX through each function.** At every exit the stack must be balanced and the saved registers restored,
   and paths that meet must agree on the depth. Then what each call pushes and pops is proven. Without that proof the
   function is left alone and keeps Ghidra's guess (about 880 functions in Attila).
2. **Describe every indirect call** in the Ghidra project: `this`, the number of arguments, who removes them, and whether
   the result is a `float`.
3. **Store the signature of each function, callees first,** so a caller is decompiled with typed callees. `this` comes from
   reads of ECX, the size of the arguments from `RET N`, from the cleanup of the callers and from what the code reads.
4. **Store the result** where the decompiler shows `void` or too many bytes. Its size is the larger of what the callers
   read and what the function itself sets. At least 1% of the callers must read it: `push eax` before `fld` only makes room
   for a `float` and looks like a read (`0x100e98c0` has 1 such call among 29,384).

A pass that fails for more than one step in a thousand stops `twdll analyze` before the project is saved.

Other causes of wrong text that are fixed:

| What the text showed | Cause | Now |
|---|---|---|
| `FUN_116c4710();`, and the formula goes on with the old value | `powf`, `sinf` and others pass numbers in XMM registers, and no convention of Ghidra does (18 / 19 / 18 functions, about 900 calls per game) | `pe32_float_registers.py` finds them: `fVar9 = FUN_116c4710(0.3,...)` |
| `(**(code **)(*piVar3 + 0x34))()` | a jump to a method at the end of a function (1,096 / 882 / 1,127 jumps) | described like a call: `(piVar3,0x4efaa947,7)` |
| `(**(code **)(*piVar1 + 0x24))()` where the object is known | the caller removes a single argument with `pop ecx` instead of `add esp, 4`, so its stack did not balance (the text of 17 / 4 / 22 functions changed) | understood as cleanup where the stack does not balance otherwise: `(piVar1)` |
| `_fclose(pFStack_1d4)` for `_fclose(local_1e0)` | Ghidra's analyzer "Variadic Function Signature Override" describes `printf`-like calls without a convention and so loses the stack (9 / 20 / 131 calls) | turned off for Windows, as it already was for Linux |
| `SeekOnEvent(..., unaff_EBP)` for `param_5` | Ghidra aligns 8-byte stack parameters to 8 bytes; 32-bit Windows code does not (25 / 19 / 67 functions) | stored at their real offsets |
| `(*pcVar13)()` for `ReadFile` | Ghidra finds the target of a call after it has tracked the stack: imports called through a register, methods of local objects | described with the type of the import; stored as a direct call (152 / 113 / 143 methods) |
| `fwrite` without its buffer, `'\0'` for the buffer of a `sscanf` | the decompiler does not know the size of a parameter that is only pointed at and assumes one byte | the type is left out |
| three arguments for `printf(format)` | the callers of a variadic function disagree about its size | `...` in the signature (20 / 21 / 20 functions) |
| `(*DAT_141de8c8)(piVar4,0x8ca9,...)`: one argument too many | a pointer in a global variable leads to a plain function, here one of OpenGL, but a leftover value in ECX looked like `this` (6 / 12 / 6 calls) | `(*DAT_141de8c8)(0x8ca9,...)` |
| the end of a function is missing | Ghidra redraws some boundaries after the recovery (4 / 2 / 5 functions) | computed again at the end of `pe32_reloc_recovery` |

- **The text of a game function depends only on that function.** The decompiler is emptied after each one: otherwise
  types of globals leak into the next functions, and `if (uVar5 < 3)` becomes `if (uVar5 < (int)&uRam00000000 + 3U)`
  (`0x101fbcc0`). `attila_linux_64` keeps the cache: its functions load thousands of class types, and without the cache
  the extraction takes nine hours instead of half an hour for the same code.
- **The result does not depend on how busy the computer is.** Within Ghidra's 60 seconds, `0x10ec27d0` in Rome II lost its
  `switch` on a busy computer and fell into 48 pieces. The limit is now 30 minutes, 10 for Linux, and a function that fails
  gets a second attempt.

## Results

Of 100 calls in Attila, this many show as many arguments as the original source (Linux DWARF, 83,000 calls):

| | before | now | IDA Pro 9.5, first / third pass |
|---|---|---|---|
| All calls | 15 | 98.3 | 51 / 93 |
| Direct calls | 17 | 98.1 | 43 / 92 |
| Virtual calls | under 1 | 99.6 | 97 / 97 |

Against the machine code, before -> now:

| | Attila | Rome II | Thrones |
|---|---|---|---|
| Virtual calls with a wrong number of arguments | 43,108 -> 2 | 45,649 -> 7 | 40,350 -> 0 |
| Direct calls that show a wrong value | 5,679 -> 2 | 5,589 -> 3 | 5,241 -> 3 |
| Functions that do not show a parameter their code reads | 5,457 -> 88 | 2,293 -> 67 | 5,385 -> 111 |
| Functions without any difference | 94,727 -> 116,535 | 74,554 -> 92,424 | 96,266 -> 117,054 |

For virtual calls the expected number comes from the stack walk itself. There the comparison with the source and with IDA
carries the proof: where IDA and our database disagree about the bytes on the stack, the code right after the call or the
`RET` of the callee decides for our database 34,611 times and for IDA 109 times.

Results of functions, judged by the types of the original source (Attila, functions matched with Linux):

| | before | now |
|---|---|---|
| returns a value in the source, the text says `void` | 1,132 of 13,994 | 421 of 13,994 |
| `void` in the source, the text shows a value | 1,166 of 16,326 | 1,188 of 16,326 |
| size of the result as in the source | 83.3% of 30,320 | 94.1% |

Some places got worse: with the machine code as judge 21,680 / 17,769 / 20,627 functions became right and 11 / 11 / 13
the other way round. The seven that are mistakes of the comparison are among the 11 in Attila. The last change, `pop
ecx`, made no function wrong by this measure. Read by hand, one function of Attila is less exact: `_SetPniOperation`
(`0x11b1a08b`) returns four bytes instead of one.

`attila_linux_64` has no regression. Built again with this code, all its tables but the texts are equal, row by row, to
those of a database that the code of `master` built. 190 of 168,415 functions have another text, 174 of them only
another comment above the function. Two databases of `master`'s code differ in 180.

## How to check a change

Never use the numbers that the fix itself wrote.

1. `cli/tests/test_pe32_pipeline.py` runs a small DLL through `analyze` and `extract`.
2. `./tools/check extract` compares every game database with the machine code.
3. Read by hand every function that got worse, and these four: `0x105af2e0` (`param_2`), `0x10731bd0` (its loop),
   `0x104800d0` (virtual call with `this` and five arguments), `0x10222dc0` (two arguments).

## Known limits

- Jumps to a method whose stack arguments no caller proves show `this` only (82 / 59 / 79).
- A jump to a method that returns a `float` shows `return extraout_ST0` (8 / 11 / 7 functions). The other values
  are right.
- A variadic function with a single caller is not recognized; its call shows too few arguments. Two are known:
  `curl_formadd` in Rome II and the OpenSSL error function in Thrones (`0x11a90750`).
- When two functions share the code of a call, Ghidra keeps its description for one of them: one call in Attila and six
  in Rome II (`0x1143a700`) show no `this`.
- Some functions are stored in pieces, each as a function of its own (about 90 / 60 / 100 pieces, reached only by a
  jump). The old databases have the same pieces. A piece mostly has no proof: the parameters of the whole function show
  as `in_stack_00000034`, and calls keep Ghidra's guess (in Rome II one shows no `this`, `0x100e56a0`).
- `in_stack_ffffffe8` is a place in the function's own frame that another function filled through a pointer, mostly a
  structure passed by value (563 / 557 / 820 functions). The number of arguments is right; before, such a call showed
  none (`0x10177f80`). `register0x00000010` is a pointer that walks over local objects (`0x106c9510`).
- The linker merges tiny functions with the same code. Callers of a merged `mov al, 1` / `ret` show an argument only
  where one was prepared (`0x10a257a0`). When one of them is exported, all uses carry its name and types. In
  Thrones, callers of `mov eax, 4` / `ret` and similar ones show invented arguments: `GetPoolName(unaff_EDI)` in about
  900 calls. The functions do nothing with them, and the stack stays right.
- 16 functions in Attila and 39 in Rome II have a type from Ghidra's library that contradicts their `RET`, mostly
  because a returned structure needs a hidden pointer (26 and 299 calls). The stack stays right.
- Ghidra's conventions have room for 500 bytes of stack arguments. A function that receives a larger structure keeps its
  short signature (`0x10c24830`), because its callers would show no arguments at all.
- Cleanup that comes some instructions after the call (`0x10222dc0`) is not used as proof: it would add arguments that
  the function never reads, and it broke at least 157 right signatures to fix at most 28.
- A register that keeps its value across a call shows as `extraout_ECX` or `extraout_EAX`, and a `float` result that is
  used after other code as `extraout_ST0`. The names say so; the value is not wrong.
- A function without a stack proof keeps Ghidra's guess for its virtual calls. After such a call its variables can be
  shifted: `0x103e3090` shows a wrong formula for the distance between two points.
- An object passed by value shows as `extraout_ECX` or `in_stack_ffff...` in 1,089 / 704 / 1,112 functions. It is the
  object that the call just before built.
- About 34 small math functions per game take their arguments on the x87 stack; about 250 calls per game show none
  (`0x11936030`).
- At least 12 / 12 / 29 calls like `printf` show fewer values than their format asks for (`0x112b4900`); another method
  counts 36 / 45 / 39.
- A conditional jump to another function shows the code of that function without its name (245 / 137 / 249 functions).
  `xrefs` has the jump.
- Functions with a `switch` that Ghidra does not recover (5 / 3 / 6), other custom register conventions (about two small
  library functions per game), data-to-data xrefs, short strings.
- Parameters of one method are numbered from `param_1` or from `param_2`, depending on whether `this` counts.
- `CHARACTER::position` (Attila `0x107e4550`, Thrones `0x107ce5a0`) hands `this` on without touching it, so its 537 and
  541 calls do not show the character.
- The text of `attila_linux_64` depends a little on the order of the functions, because the decompiler keeps the types of
  the earlier ones. In 5 to 8 functions the virtual call `ACTION::target()` shows a hidden pointer that does not
  exist, and about 90 functions lack the comment with their full name.
- `DEBUG_FRONT_END_UI::draw` in `attila_linux_64` (`0x2797200`) gets its `switch` in some builds and not in others: once
  89,376 of its 101,505 bytes, once 6,337, with the same code and an analysis that took 37 and 29 minutes. It has no text
  either way, only 3,117 rows of `xrefs` depend on it. The cause is not known.
- **To be fixed,** from [an independent audit](../reviews/2026-12-23-windows-kb-audit.md), which also says how: a tiny
  function can carry the name and types of an unrelated library class (220 / 4,538 / 4,308 functions call one), a first
  parameter can be `push ecx` that only makes room (`0x100391e0`; 847 / 633 / 921 functions), 10 / 3 / 17 functions have
  one stack parameter too many (`0x1070ef90`), and in 108 / 150 / 83 functions a string shows as a bare address
  (`0x100d7170`).

## For the next topic: Linux names and types

For whoever applies them:

- Take the return type from Linux, never from the Windows text.
- Do not match parameters by position alone. First check whether `this` is there, whether a hidden pointer receives the
  result, and whether an object is passed by value.
- Never give a tiny merged function the name or type of one class: hundreds of classes share it.

## Not fixed

- `twdll clean analyze` and `twdll clean extract` delete the files of all binaries, also those of `attila_linux_64` that
  take hours to build. A single binary cannot be named.
- `./tools/remote pull-db` unpacks into an existing Ghidra project (`.rep`) and so mixes old and new files. Delete the
  local project first.
