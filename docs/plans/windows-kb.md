# True Call Arguments in the Windows Databases — Plan

* **Status:** Steps 1 to 9 are done (2026-12-24). All four databases come from an empty clone of the committed code and
  are installed on the laptop and the remote PC. An independent audit (step 6) and a blind review (step 9) checked the
  text; what is still wrong is under "Known limits". Steps 10 and 11 are proposals and need the user's "ok".
* **Scope:** pseudocode of `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`.
* **Evidence:** `.twdll/research/2026-12-22-windows-kb/` (local): `reports/` the research, `review/` the review of this
  plan, `step1/` and `step2/` the measurements, `step2/ida/` the comparison with IDA Pro, `fromzero/` the runs of all
  three games. The audit: `.twdll/research/2026-12-23-audit/report.md`. The tests of step 7:
  `.twdll/research/2026-12-23-results/`. The comparison of step 9: `.twdll/research/2026-12-24-review/result.md`.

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
  became addresses: `if (uVar5 < (int)&uRam00000000 + 3U)` instead of `if (uVar5 < 3)` (`0x101fbcc0`). For the games it
  now uses Ghidra's own call, which empties the cache.
  - *Result:* the text of 4,884 functions changed, the false addresses are gone from 324. Same speed (18.9 s and 18.6 s
    for 5,112 functions), and the same text for any order and number of workers.
  - *Linux keeps the cache* (corrected on 2026-12-24). The first version emptied it for `attila_linux_64` as well, and
    only the games were measured. 95% of the Linux functions use class types, and one class leads to up to thousands of
    others. Loaded again for every function, they turned 10 ms for a typical function into 935 ms, and half an hour for
    the whole database into about nine. The code of 9,004 functions is the same both ways, except for the order of the
    lines in three.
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
- [x] **6. Independent audit** (2026-12-23), by an agent that did not know these numbers and wrote its own disassembly
  checks. The session that made the databases then checked its findings again.
  - *Arguments:* right at all 90 random call sites that it read by hand. Of the parameters in 1,261 Attila functions
    matched with Linux, the number is equal in 93.6%; in most others the Windows code does not use `this`.
  - *Whole functions:* 53 of 60 random ones have no critical error. The other 7: a misleading name (4), a lost return
    value (2), an object passed by value (1, see the known limits).
  - *Tables:* imports, exports, relocated pointers and strings are right. Strings of four characters or fewer are mostly
    missing.

  | What it found | Attila | Rome II | Thrones | Example |
  |---|---|---|---|---|
  | The text says `void`, but a caller uses the result (functions, our count) | 2,582 | 1,360 | 2,872 | `0x1090de80` |
  | A tiny function carries the name and types of an unrelated library class (functions that call one) | 220 | 4,538 | 4,308 | Rome II `0x10106910`, Thrones `0x100f1b70` |
  | A first parameter that does not exist: `push ecx` only makes room (functions, mostly initializers) | 847 | 633 | 921 | `0x100391e0` |
  | One stack parameter too many (functions) | 10 | 3 | 17 | `0x1070ef90` |
  | Methods in virtual tables without a row in `functions` | 3 | 1 | 5 | Attila `0x1017eff0`, Thrones `0x117d0e90` |

  The return types of the original source (Linux) judge the first row. Where a function is matched, our script is right
  in 819 of 839 cases; the script of the audit, which counted 2,967 / 1,686 / 3,202, in 803 of 1,007. Our script only
  sees direct callers: of 13,996 matched functions that return a plain value in the source, 1,134 show `void` (8.1%),
  and it finds 630 of them.

  Our own count of the second and third row, with stricter rules: 4,830 and 4,354 (Rome II, Thrones), 440 / 362 / 456.
  The first, third and fifth kind were in the old Attila database too. The fourth is new: our step 2 caused it. The
  comparison in step 4 could not see the first two, because it only looks at arguments.
- [x] **7. Returned values** (2026-12-23, tested on a copy of the Attila project; in the databases since step 9).
  - *Cause:* the decompiler decides the return type of each function alone. A function that ends with the result of
    another one looks like `void`, and a `bool` looks like 4 bytes, of which three are garbage.
  - *Rule:* two proofs in the machine code; the larger one is the size of the result.
    1. What the callers read. The walk of step 1 also follows the code behind every direct call and notes which bytes of
       EAX, EDX:EAX or ST0 it reads before anything writes them. The function that was called gets a result of that size,
       and so does every function whose result it hands on.
    2. What the function itself sets before it returns. One exit that sets only AL proves a `bool`, also for a virtual
       method that nobody calls directly. A function that sets the whole EAX keeps its 4 bytes.

    The type is stored where the decompiler says `void` (only with a caller that reads the result) or shows too many
    bytes. A type of 1 or 2 bytes is stored even when the decompiler agrees: in about 250 functions it went back to
    4 bytes once a parameter that shares its stack slot had a type.
  - *The first version (`d582b26`) had only the first proof and was wrong.* `_fpclass` (`0x119ffb20`) returns 200h, but its
    callers test one byte, so the text said `return 0`. 63 functions lost bytes that they set on purpose. A check that
    looks for every returned number above 0xff in the text found it.
  - *At least one in a hundred:* at least 1% of the calling functions must read the result. `push eax` before `fld` only makes
    room for a `float` argument and looks like a read: `CA::custom_free` (`0x100e98c0`) has 1 such call among 29,384.
  - *Result*, judged by the return types of the original source. The test stored the types with the real pass, in its real
    order, and decompiled the changed functions and all their callers again (38,979 functions):

    | Attila, functions matched with Linux | installed | test |
    |---|---|---|
    | returns a value in the source, the text says `void` | 1,132 of 13,994 | 421 of 13,994 |
    | `void` in the source, the text shows a value | 1,166 of 16,326 | 1,188 of 16,326 |
    | size of the result as in the source | 83.3% of 30,320 | 94.1% |
    | one byte in the source, shown as one byte | 1,245 of 4,268 | 4,055 of 4,268 |
    | functions with `return CONCAT31(...)` or `& 0xffffff00`, whole game | 2,507 | 290 |

    The types of 12,406 functions change in Attila. The rule without Ghidra gives a result to 1,329 functions of Rome II
    and 3,029 of Thrones that show `void`, and a smaller type to 4,814 and 6,912.
  - *Nothing was lost.* Every one of the 38,979 functions has the same calls as before (504,797 by name, 38,246 through
    pointers), the check of the arguments gives the same numbers, and all 105 returned numbers above 0xff are still there.
    In Rome II and Thrones no returned number is too large for the type that the rule chooses. Five functions show fewer
    writes, because two equal branches became one.
  - *Worse in 31 functions, better in 3,286.* 22 of the 31 are `void` only in the source: a caller reads a result in the
    Windows code. In most of the others the pair of functions is wrong, for example one that returns a pointer in the
    source and only sets AL here.
  - *Limits:* 421 of the lost ones stay. 320 are never called directly, and for 100 no caller reads the result. A rule
    without such a caller ("the result of the last call is still in EAX") was right in 2% to 48% of the cases, so these
    wait for the types from Linux. `_isindst_nolock` (`0x11a19447`) returns 0 or 1 as an `int` and shows `bool`.
- [x] **8. `twdll asm`** (2026-12-23): `twdll asm attila_windows_32 0x1090de80`, and the MCP tool `asm`. It shows the
  machine code of the function that contains an address, read from the game file, with the names, strings and `switch`
  cases that the database knows. For the errors that remain: agents confirm arguments, offsets and results there.
  - *Why:* of 287 earlier attempts to look at machine code (`objdump` or an own script) about one in five failed.
  - *Proof:* the instructions it finds have the size that Ghidra knows for the function in 5,998 of 6,000 random
    functions of Attila and 5,989 of 6,000 of `attila_linux_64`. The two others in Attila share code with another
    function, which Ghidra counts only once.
- [x] **9. All four databases from a fresh clone** (agreed 2026-12-23, done 2026-12-24). Clone, `twdll init`, `analyze`,
  `extract` on the remote PC in a new directory, compare with the installed ones, then replace them. The three Windows
  databases before it were built from a copy of the files before the commit, and their commit number was added by hand
  afterwards. `attila_linux_64` came from code with changes that were never committed (`b024c43…-dirty`).
  - *First build* (commit `1369ab3`, all three games analyzed at the same time): in Attila only the types of step 7 differ.
    It has the same functions, calls and imports, the check of the arguments gives 0.18% as before, and the results are as
    good as in the test. Three mistakes showed up, because the result depended on how busy the computer was:
    - *Rome II:* Ghidra gives a function 60 seconds, and `0x10ec27d0` needs 70 on a busy computer. Without its `switch`
      it fell apart: 48 pieces became functions of their own, and 3 pieces of `0x10fe4e90`. Ghidra does not report a
      function that is late.
    - *Thrones:* `0x101af790` had no text. Two threads read the same string at the same moment and Ghidra threw an
      exception. Decompiled again, it was fine three times out of three.
    - *Linux:* `EMPIRECAMPAIGN::CAMPAIGN_MISSION_OBJECTIVE::parse_objective` (`0x1170730`) needs 38 of the 60 seconds on an
      idle computer. On the busy one it lost its `switch` and with it 32,368 of its 32,609 bytes.
  - *Fix:* the three steps that decompile during the analysis (Ghidra's `Decompiler Switch Analysis` and
    `Call Convention ID`, and our signatures) wait up to 30 minutes for a function; the slowest known needs 7. A function
    that fails gets a second attempt, in the analysis and in the extraction. For Linux the limit is 10 minutes.
  - *Second build* (`90a80f4`, only the games, on a PC so busy that the analysis took 112 minutes instead of 56): the three
    functions are whole and every function has a text. Attila and Thrones have the same functions as the installed
    databases. Rome II has four fewer: they were pieces of `0x10fdfb30`, which the installed database shows cut into five
    parts because of the same 60 seconds.
  - *The build that counts* (`80d757b`, 2026-12-24, 3 hours and 19 minutes): an empty directory and only the commands of a
    new user, `git clone`, `twdll init`, `twdll analyze`, `twdll extract`, for all four databases. The builds before it got
    the paths of the game files by hand and were started by a script. Every command ended without an error, and
    `./tools/check extract` passes for all four. `init` ran with `--no-build-toolchain`: the C++ tools, which only mods
    need, are not part of this test.
  - *The three games* are identical to the second build. Compared with the databases before this work, and with the
    machine code as judge, 21,680 / 17,769 / 20,627 functions became right and 11 / 11 / 13 the other way round. Of the 11
    in Attila, seven are mistakes of the comparison (it cannot read a result type like `undefined1 (*) [16]` or the
    character `'('`), and four leave out arguments that the called function never reads (`0x109246f0`).
  - *Attila against the source:* 58,042 direct calls became right and 82 wrong, 3,289 results became right and 34 wrong. 17
    of the 34 are `void` only in the source.
  - *Linux* is the same database. Of 168,415 functions 190 have another text, and in 174 of them only the comment above the
    function differs. Two databases that were both built before this work differ in 180. In the other tables only the
    rows of `DEBUG_FRONT_END_UI::draw` (`0x2797200`) changed: it needs more than 60 seconds for its `switch` and now has
    89,376 of its 101,505 bytes, before 6,337.
  - *Blind review:* three small models compared pairs of texts in random order and did not know which one was new. Of 38
    pairs from the games the new text was better in 28, the same in 8 and worse in 2; read by hand, these two are right as
    well (`0x10f60130`, `0x10f18770` in Thrones: the caller uses the result). They found 7 of 8 mistakes planted as a test.
  - *Installed* (2026-12-24) on the laptop and the remote PC, with the Ghidra projects. Every file has the same SHA-256 on
    both.
- [ ] **10. Misleading names (proposal).** The linker keeps one copy of functions with the same code, so a tiny exported
  function stands for many others. It loses the exported name and types in `functions` and in the text; `symbols` keeps
  the export.
- [ ] **11. Parameters that do not exist (proposal).** `push ecx` that only makes room counts neither as a parameter nor
  as an argument.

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
  where one was prepared (`0x10a257a0`). When one of them is exported, all uses carry its name and types (step 10). In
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
- At least 12 / 12 / 29 calls like `printf` show fewer values than their format asks for (`0x112b4900`); the audit, with
  another method, counts 36 / 45 / 39. By the first count it was 26 in the old Attila database.
- A conditional jump to another function shows the code of that function without its name (245 / 137 / 249 functions).
  `xrefs` has the jump.
- Functions with a `switch` that Ghidra does not recover (5 / 3 / 6), other custom register conventions (about two small
  library functions per game), data-to-data xrefs, short strings.
- Parameters of one method are numbered from `param_1` or from `param_2`, depending on whether `this` counts.
- `CHARACTER::position` (Attila `0x107e4550`, Thrones `0x107ce5a0`) hands `this` on without touching it, so its 537 and
  541 calls do not show the character.
- The text of `attila_linux_64` depends a little on the order of the functions, because the decompiler keeps the types of
  the earlier ones (step 3). In 5 to 8 functions the virtual call `ACTION::target()` shows a hidden pointer that does not
  exist, and about 90 functions lack the comment with their full name.

## For the next topic: Linux names and types

From the audit, for whoever applies them:

- Take the return type from Linux, never from the Windows text.
- Do not match parameters by position alone. First check whether `this` is there, whether a hidden pointer receives the
  result, and whether an object is passed by value.
- Never give a tiny merged function the name or type of one class: hundreds of classes share it.

## Found on the way, not fixed

- `twdll analyze` does not print the counts and errors that its passes report.
- `twdll clean analyze` and `twdll clean extract` delete the files of all binaries, also those of `attila_linux_64` that
  take hours to build. A single binary cannot be named.
- `./tools/remote pull-db` unpacks into an existing Ghidra project (`.rep`) and so mixes old and new files. Delete the
  local project first.
- `./tools/remote run` and `check` cannot start Python on the PC: since a Windows update, SSH sessions do not follow the
  junction that uv made. The full path works.
