# True Call Arguments in the Windows Databases — Plan

* **Status:** Done and measured, the new databases are installed (2026-12-23). An independent audit comes next.
* **Scope:** pseudocode of `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`.
* **Evidence:** `.twdll/research/2026-12-22-windows-kb/` (local): `reports/` the research, `review/` the review of this
  plan, `step1/` and `step2/` the measurements, `step2/ida/` the comparison with IDA Pro, `fromzero/` the runs of all
  three games.

## Goal

At every virtual call Ghidra knows whether the call passes `this` and how many bytes the callee pops. Before, it knew
neither and guessed "no" and "nothing", so `this` disappeared and later `[esp+x]` operands named the wrong variable.

```c
// 0x105af2e0, database before this work: the machine code reads the second parameter
iVar4 = (*(code *)**(undefined4 **)(param_1 + 0x10))();
// with both facts written at the call
iVar4 = (*(code *)**(undefined4 **)(param_2 + 0x10))(param_2 + 0x10);
```

This prepares the next topic: names, types and structures from Linux applied to Windows functions. A type on a wrong
argument would look right and mislead more than no type, so the arguments come first.

## The number we follow

Of 100 calls in Attila, how many show as many arguments as the original source code (Linux DWARF, 83,000 calls)?

| | old database | 2026-12-22, first try | step 1 | step 2 | from zero (step 4) | IDA Pro 9.5, first / third pass |
|---|---|---|---|---|---|---|
| All calls | 15 | 84 | 97 | 98 | 98.3 | 51 / 93 |
| Direct calls | 17 | 97 | 97 | 98 | 98.1 | 43 / 92 |
| Virtual calls | under 1 | under 1 | 99 | 99.5 | 99.6 | 97 / 97 |

It counts arguments, not their values. Values that contradict the machine code are counted per game in step 4.

## Steps

One step at a time: change, measure on a copy, show the numbers, get the user's "ok". A step that does not raise the
number, or makes any category worse, is taken out again.

- [x] **1. Describe every virtual call.** `pe32_call_sites.py` follows ESP and ECX through each function;
  `pe32_signatures` writes the result with `HighFunctionDBUtil.writeOverride` before it stores signatures.
  - *Proof:* at every exit the stack is balanced and the saved registers are restored, and paths that meet agree on the
    stack depth. Without proof the function is left alone (about 880 functions in Attila).
  - *Result:* 56,517 calls described. Of 24,167 signatures compared with the source, 23 more are right and none became
    wrong. Functions with `unaff_` variables: 2,583 -> 835; with removed code: 323 -> 261.
  - *Limits:* when one call takes the arguments that were pushed for the next one, the stack still balances: about 0.2%
    of calls in Attila. `push ecx` that only reserves a slot shows as an argument `extraout_ECX` (about 500 functions).
- [x] **2. Signatures that match the machine code.** The walk of step 1 now covers every function and also reports what
  the function itself receives.
  - *`this`* comes from reads of ECX in the machine code (663 functions gain it, for example `0x10350240`). No direct
    caller contradicts it: they prepare ECX before the call.
  - *Size of `__cdecl` arguments:* at least as far as the code reads, so a structure passed by value counts in full
    (`0x101dfa30` gets 44 bytes, the database says 8, and its caller `0x1024e5a0` loses live code). A cleanup of 0
    bytes proves nothing (`0x100ca310`). Several sizes mean a variadic function only when it takes the address of an
    argument.
  - *Popped bytes* of a function without `RET` come from its callers (`0x113c8a30` jumps to a virtual method).
  - *Result:* 23,118 of 24,167 signatures equal the source (22,838 after step 1), none became wrong. In most of the
    other 1,049 the function never touches what is missing: 553 methods do not read `this`, 184 functions do not read
    their last argument. Only names from Linux can add that.
- [x] **3. Text that depends only on the function.** The extraction kept the cache of the native decompiler between
  functions to save time. Types of global variables found in one function leaked into the next ones, and plain numbers
  became addresses: `if (uVar5 < (int)&uRam00000000 + 3U)` instead of `if (uVar5 < 3)` (`0x101fbcc0`). It now uses
  Ghidra's own call, which empties the cache.
  - *Result:* the text of 4,884 functions changed, the false addresses are gone from 324. Same speed (18.9 s and 18.6 s
    for 5,112 functions), and the same text for any order and number of workers.
  - Lines end with `\n` on every host. Databases written on Windows had `\r\n`.
- [x] **4. All three games from zero on the remote PC.** After each run the text of every function was compared with
  its machine code. That showed more causes of wrong text; they are fixed, and the numbers below are from the last run,
  made with the final code (53 minutes for the three games side by side).

  | What the text showed | Cause | Now |
  |---|---|---|
  | `FUN_116c4710();`, and the formula goes on with the old value | `powf`, `sinf` and others pass numbers in XMM registers, and no convention of Ghidra does (18 / 19 / 18 functions, about 900 calls per game) | `pe32_float_registers.py` finds them: `fVar9 = FUN_116c4710(0.3,...)` |
  | `(**(code **)(*piVar3 + 0x34))()` | a jump to a method at the end of a function (1,096 / 882 / 1,127 jumps) | described like a call: `(piVar3,0x4efaa947,7)` |
  | `_fclose(pFStack_1d4)` for `_fclose(local_1e0)` | Ghidra's analyzer "Variadic Function Signature Override" describes `printf`-like calls without a convention and so loses the stack (9 / 20 / 131 calls) | turned off for Windows, as it already was for Linux |
  | `SeekOnEvent(..., unaff_EBP)` for `param_5` | Ghidra aligns 8-byte stack parameters to 8 bytes; 32-bit Windows code does not (25 / 19 / 67 functions) | stored at their real offsets |
  | `(*pcVar13)()` for `ReadFile` | Ghidra finds the target of a call after it has tracked the stack: imports called through a register, methods of local objects | described with the type of the import; stored as a direct call (152 / 113 / 143 methods) |
  | `fwrite` without its buffer, `'\0'` for the buffer of a `sscanf` | the decompiler does not know the size of a parameter that is only pointed at and assumes one byte | the type is left out |
  | three arguments for `printf(format)` | the callers of a variadic function disagree about its size | `...` in the signature (20 / 21 / 20 functions) |
  | `(*DAT_141de8c8)(piVar4,0x8ca9,...)`: one argument too many | a pointer in a global variable leads to a plain function, here one of OpenGL, but a leftover value in ECX looked like `this` (6 / 12 / 6 calls) | `(*DAT_141de8c8)(0x8ca9,...)` |
  | the end of a function is missing | Ghidra redraws some boundaries after the recovery (4 / 2 / 5 functions) | computed again at the end of `pe32_reloc_recovery` |

  Against the machine code, database before this work -> now:

  | | Attila | Rome II | Thrones |
  |---|---|---|---|
  | Virtual calls with a wrong number of arguments | 43,108 -> 2 | 45,649 -> 7 | 40,350 -> 0 |
  | Direct calls that show a wrong value | 5,679 -> 2 | 5,589 -> 3 | 5,241 -> 3 |
  | Functions that do not show a parameter their code reads | 5,457 -> 88 | 2,293 -> 67 | 5,385 -> 111 |
  | Functions without any difference | 94,727 -> 116,535 | 74,554 -> 92,424 | 96,266 -> 117,054 |

  Compared were 117,641 / 94,148 / 119,813 functions with 737,227 / 563,769 / 736,993 direct and 55,796 / 55,081 /
  53,441 virtual calls. For 897 / 1,544 / 2,494 of the functions the comparison has no proof either. Each of the 17
  calls left in the first two rows was read: 11 are limits listed below, 6 are mistakes of the comparison itself, such
  as an 8-byte value that the text shows in two halves. In most functions of the third row the parameter is in the
  signature and the text does not need it; 3 / 0 / 14 signatures really lack one. In Attila 23,121 of 24,167
  signatures equal the source.

  Ghidra's own signs of a wrong stack went down as well, counted in functions: registers that nobody set (`unaff_`)
  2,248 -> 777 / 1,873 -> 851 / 2,835 -> 1,325, code removed as unreachable 387 -> 253 / 405 -> 252 / 444 -> 311,
  parameters outside the signature 343 -> 137 / 280 -> 120 / 394 -> 164.
- [x] **5. Install the databases** (2026-12-23) on the laptop and the remote PC, together with the Ghidra projects. They
  are the ones measured in step 4: every file in `cli/` and `tools/` of that run equals this commit, so nothing had to
  be analyzed again.
- [ ] **6. Independent audit.** Somebody who does not know these numbers looks for errors in the installed databases.

### How each step is checked

The check never uses the numbers the fix itself wrote; the first prototype did that and proved nothing.

1. The number above, for Attila, and a list of everything that got worse in any function.
2. Hidden answers, for all games: hide known `RET N` values and see whether the stack walk finds them again (99.8% of
   72,684 in Attila).
3. Four functions read by hand: `0x105af2e0` (`param_2`), `0x10731bd0` (its loop), `0x104800d0` (virtual call with
   `this` and five arguments), `0x10222dc0` (two arguments).
4. The text of every function against what its machine code puts on the stack, for all games. Calls into other DLLs and
   jumps at the end of a function were missing from this comparison at first, and hid two of the causes above. For
   virtual calls the expected number of arguments comes from the stack walk itself, so here checks 1 and 2 and the
   comparison with IDA carry the proof.
5. Every function that got worse between two runs, by hand. This found a mistake of our own newest fix: a leftover value
   in ECX looked like `this` (`0x112650c0`). For the calls it changed, OpenGL's own names and prototypes confirm the new
   text.
6. Two runs from zero, compared function by function. Only one rule changed between them, and only the functions it
   touches and their callers differ (20 / 7 / 1), plus one that depends on the time limit (see the known limits).

## Second opinion: IDA Pro 9.5

IDA analyzed the same Attila library with its default settings. In the second and third pass it knew the prototypes from
the pass before.

- Both agree on 748,755 of 795,883 calls. Where the bytes on the stack differ, the code right after the call or the
  `RET` of the callee decides: 34,611 times for our database, 109 times for IDA.
- IDA showed the mistake with `printf` (`0x117a8610`).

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
  where one was prepared (`0x10a257a0`). In Thrones four of them (`mov eax, 4` / `ret` and similar) carry the name and
  type of one Wwise function, and their callers show invented arguments: `GetPoolName(unaff_EDI)` in about 900 calls.
  The functions do nothing with them, and the stack stays right.
- 16 functions in Attila and 39 in Rome II have a type from Ghidra's library that contradicts their `RET`, mostly
  because a returned structure needs a hidden pointer (26 and 299 calls). The stack stays right.
- Ghidra's conventions have room for 500 bytes of stack arguments. A function that receives a larger structure keeps its
  short signature (`0x10c24830`), because its callers would show no arguments at all.
- Cleanup that comes some instructions after the call (`0x10222dc0`) is not used as proof: it would add arguments that
  the function never reads, and it broke at least 157 right signatures to fix at most 28.
- A register that keeps its value across a call shows as `extraout_ECX` or `extraout_EAX`, and a `float` result that is
  used after other code as `extraout_ST0`. The names say so; the value is not wrong.
- Three functions per game take a minute or more to decompile. The pass gives up after 60 seconds, so they may be
  stored without a signature, and which ones can differ between runs (`0x11847610`). Each has at most one caller.
- Functions with a `switch` that Ghidra does not recover (12), other custom register conventions (about two small
  library functions per game), functions absorbed into others, data-to-data xrefs, short strings.
- Parameters of one method are numbered from `param_1` or from `param_2`, depending on whether `this` counts.

## Found on the way, not fixed

- `twdll analyze` does not print the counts and errors that its passes report.
- `twdll clean analyze` and `twdll clean extract` delete the files of all binaries, also those of `attila_linux_64` that
  take hours to build. A single binary cannot be named.
- `./tools/remote pull-db` unpacks into an existing Ghidra project (`.rep`) and so mixes old and new files. Delete the
  local project first.
- `./tools/remote run` and `check` cannot start Python on the PC: since a Windows update, SSH sessions do not follow the
  junction that uv made. The full path works.
