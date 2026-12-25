# Independent audit of the three Windows knowledge bases (2026-12-23)

Audited: `.twdll/extract/{attila,rome2,tob}_windows_32.sqlite`
against `.twdll/init/binaries/{attila,rome2,tob}_windows_32.dll`.
Order of numbers everywhere: **Attila / Rome II / Thrones of Britannia**, unless a game is named.
"Text" = the pseudocode in the table `pseudocode`. "Machine code" = the bytes of the library, decoded with my own tools.
In machine code listings `L24` is the local variable 0x24 bytes below the entry stack pointer, `A4` the first stack argument.

How I know a claim: **[T]** tested over the whole table by a script, **[H]** read by hand against the machine code,
**[S]** estimated from a sample, **[A]** assumed.

## 0. State on 2026-12-25: what is left to fix

Sections 1 to 9 are the report as it was written, about the databases of 2026-12-23. Since then the returned values were fixed
and all databases were built again. The letters are the classes of section 4, the numbers are functions.

| class | Attila | Rome II | Thrones | state | what to do |
|---|---|---|---|---|---|
| B. a tiny function under the name of an unrelated library | 220 | 4,538 | 4,308 | **open**, misleads most | it loses the exported name and types in `functions` and in the text; `symbols` keeps the export |
| D. invented first parameter | 847 | 633 | 921 | **open** | `push ecx` that only makes room counts neither as a parameter nor as an argument |
| E. one stack parameter too many | 10 | 3 | 17 | **open, our own mistake:** the old Attila database had `0x1070ef90` and `0x10926c10` right | the same rule as D |
| J. missing functions | 7 | 3 | 9 | **open** | cause not examined; the code of `0x117d0e90` (Thrones) is counted into its neighbour |
| A. the text says `void`, but a caller uses the result | 2,582 | 1,360 | 2,872 | mostly fixed: of 13,994 Attila functions matched with the source 421 are left, before 1,132 | the rest needs the types from Linux |
| C, F, G, H, I, K, L, M | | | | known limits, see `docs/plans/windows-kb.md` | |

Found later, by comparing Attila with a database built by the code of `master`:

- **A string shows as a bare address: open, our own mistake.** 108 functions of Attila had the text before. `0x100d7170`:
  `FUN_100d9ff0(PTR_DAT_11d20b5c,"%s:%d",...)` became `FUN_100d9ff0((undefined1 ****)PTR_DAT_11d20b5c,0x11afde2c,...)`. Rome II
  and Thrones show such an address in 150 and 83 functions. On the whole Attila shows more strings than before, 84,270
  instead of 76,058.
  - *Cause:* `pe32_signatures` stores the decompiler's guess `int`, `uint` or `uint *` for a stack parameter that receives
    strings, in about 24 functions per game (`0x1010e570`, `0x100d9ff0`, `0x10d415a0`).
  - *What to do:* note during the stack walk which parameter receives the address of a string, and store `undefined4` for it.

## 1. Short answer and verdict

**How good is the text?** Calls are very good: at 90 of 90 random call sites the called function, the number, the order and the
values of the arguments are right [H], and over all 1.9 million direct calls that I could compare, fewer than 300 argument values per game
contradict the machine code [T]. In 53 of 60 random functions nothing critical is wrong [H]. The other 7 (12 %, 95 % interval 5-23 %) belong
to a few patterns that a reader can learn to recognise (section 4).

**The two weak points:** (1) a function that returns a value is often shown as `void`; (2) in Rome II and Thrones thousands of
calls carry the name and the types of an unrelated library class (`OC3Ent::Face::...`, `AK::WriteBytesMem::Bytes`).

Functions touched by at least one proven critical class (A-I, K, L; overlaps removed): 4,960 / 7,955 / 8,971 (4.2 / 8.4 / 7.4 %) [T].

| table | verdict | numbers |
|---|---|---|
| `meta`, `pe_imports`, `pe_reloc_code_ptrs`, exports in `symbols` | **trustworthy**, all three games | nothing missing, nothing extra [T] |
| `sections` | trustworthy with limits | page-rounded sizes, one section that does not exist in the file [T] |
| `functions`: start and size | trustworthy with limits | size equals my own rebuild for 99.2 / 98.8 / 99.2 % [T]; known missing functions 7 / 3 / 9; 77 / 53 / 95 invented starts |
| `functions.signature` | stack parameters **trustworthy**, return type **not** | parameters right for 99.9 % of the functions that can be proven; return type `undefined` in 99 % of the rows [T] |
| `functions.is_noreturn` | trustworthy with limits | at least 56 / 52 / 50 functions that never return are not marked [T] |
| `pe_function_exits` | trustworthy with limits | 99.7 % right [T] |
| `xrefs` | trustworthy with limits | direct calls 99.996 % complete; holes in data references, false rows from small numbers [T] |
| `strings` | trustworthy with limits | all stored texts right; most texts of 4 characters or fewer are missing [T] |
| `pseudocode`: calls, arguments, order | **trustworthy** | 0 of 90 sites wrong [H] |
| `pseudocode`: return type of the function itself | **not trustworthy when it says `void`** | at least 2,967 / 1,686 / 3,202 wrong [T] |
| `pseudocode`: names of tiny exported functions, Rome II and Thrones | **not trustworthy** | 13,888 / 10,149 calls with a misleading name [T] |

## 2. How I checked

1. Own disassembly of the raw library (iced_x86), started from the entry point, exports, relocated code pointers and
   call targets, without looking at the function list of the database.
2. Own rebuild of every function body, and own tracking of registers, stack depth and pushed arguments. The stack
   balances in 118,401 of 119,181 / 93,861 of 94,580 / 120,600 of 121,459 functions, so the tracking can be trusted there.
3. A comparison of the text with that tracking over all direct calls (constants, strings, stack addresses, number of arguments).
4. Reading by hand of a random sample that was drawn and written down (`sample.txt`, seed `20261223-<game>`) before reading.
5. For Attila, a comparison with the original source declarations in the Linux build (section 6).

## 3. The hand sample

Population: functions of 60 to 600 bytes (59,741 / 47,531 / 61,019), direct calls (748,322 / 588,596 / 773,373),
calls through a table or register (65,919 / 66,349 / 66,724). 20 functions and 30 call sites per game.
Compared: every call (callee, number, value and order of the arguments), conditions, memory writes, the returned value.

### 3.1 Functions

| | critical | of these only a wrong name | cosmetic | correct | N |
|---|---|---|---|---|---|
| Attila | 3 | 0 | 9 | 8 | 20 |
| Rome II | 2 | 2 | 5 | 13 | 20 |
| Thrones | 2 | 1 | 4 | 14 | 20 |
| all | 7 (12 %, 95 % interval 5-23 %) | 3 | 18 | 35 | 60 |

**Attila**

| function | result | reason |
|---|---|---|
| 0x1004b270 | cosmetic | float 0.1 printed as hex |
| 0x100695b0 | cosmetic | float printed as hex |
| 0x100a1d50 | cosmetic | 16-byte write split into `uRam...` |
| 0x101e0f60 | cosmetic | constant at 0x11b16380 checked in the file |
| 0x103d1090 | correct | |
| 0x1062fb70 | correct | |
| 0x106e1120 | cosmetic | int compared as `== 0.0`, one stack object split into four variables |
| 0x1090fc90 | cosmetic | a bool returned as `CONCAT31(...)` |
| 0x1137ac50 | correct | |
| 0x113e59a0 | **critical** | text `void ... FUN_119eabf0(local_1c); return;`, machine `jmp 0x119eabf0` (float to unsigned, result in EAX): the returned height is lost |
| 0x11424550 | correct | |
| 0x114e2ba0 | cosmetic | UTF-16 text shown as `DAT_...` |
| 0x11535430 | correct | unused `this` of the callee left out |
| 0x1178b950 | **critical** | object passed by value: third argument of the call through ESI is shown as `extraout_ECX`; it is a copy of `local_28` built in the pushed slot by `FUN_100df240` |
| 0x11890ac0 | cosmetic | returns a meaningless value (`return piVar4`) |
| 0x11990be0 | cosmetic | room for a local shown as `uStack_8 = this` |
| 0x119ed90f | correct | library function, name right |
| 0x11a48d30 | **critical** | returns the count (`inc eax` ... `ret`), text says `void`; a caller reads it |
| 0x11a69050 | correct | |
| 0x11ac6330 | correct | |

**Rome II**

| function | result | reason |
|---|---|---|
| 0x10029920 | cosmetic | loop counter shown as the global it is stored to |
| 0x1006b900 | correct | |
| 0x10311c50 | correct | |
| 0x107f5600 | cosmetic | 13 arguments right; two parameters have the invented type `FxActorInstance *` |
| 0x1081e1c0 | correct | |
| 0x10825830 | correct | |
| 0x1082a400 | correct | |
| 0x1094a0e0 | **critical (name)** | calls right, but one callee is named `OC3Ent::Face::FxEventManager::GetMaxNumClientEvents` and the object is typed `FxEventManager *`; the code has nothing to do with that class (class B below) |
| 0x1094e260 | cosmetic | result returned through a hidden pointer, `void` in the text |
| 0x109a1260 | correct | |
| 0x10ac5310 | correct | |
| 0x10b4b7b0 | correct | |
| 0x10c7ed60 | cosmetic | pointer parameter typed `float` |
| 0x10df16d0 | cosmetic | game strings typed `FxName` |
| 0x10e1b0e0 | **critical (name)** | the length of a string is shown as `OC3Ent::Face::FxName::GetNameEntry(...)`, four times |
| 0x10fa1990 | correct | |
| 0x11056f90 | correct | |
| 0x11346010 | correct | |
| 0x113fc2c0 | correct | |
| 0x11652cf0 | correct | |

**Thrones of Britannia**

| function | result | reason |
|---|---|---|
| 0x1005fc70 | cosmetic | four 16-byte constants checked in the file |
| 0x10090f60 | correct | |
| 0x102bb630 | cosmetic | return address shown as `uStack_4 = 0x102bb63a`; two vectors by value typed `float *` |
| 0x104b1da0 | correct | |
| 0x1072c880 | correct | |
| 0x1074bb00 | cosmetic | pointer parameter typed `float` because the slot is reused |
| 0x107b9300 | correct | |
| 0x1085c7b0 | correct | |
| 0x10a58890 | correct | |
| 0x10bad220 | correct | |
| 0x10d48240 | correct | |
| 0x10d661f0 | **critical (name)** | the text pointer of a string is shown as `AK::WriteBytesMem::Bytes(param_2)`, parameter typed `WriteBytesMem *` |
| 0x10ea6600 | correct | |
| 0x10ff0460 | correct | |
| 0x11268720 | cosmetic | a local typed `WriteBytesMem *` |
| 0x11292d00 | correct | 64-bit arithmetic, `__alldiv`, all branches checked |
| 0x11513d70 | **critical** | machine `mov ecx,edi; call 0x100e5aa0` (`xor eax,eax; ret`), text `AK::MemoryMgr::GetPoolName(unaff_EDI)`: wrong name and an argument that does not exist |
| 0x1178c950 | correct | |
| 0x11adc530 | correct | |
| 0x11bd3ba0 | correct | |

### 3.2 Call sites: 90 of 90 correct

Callee, number, order and value of the arguments agree at all 90 sites (0 of 90 wrong means: below about 3 % with 95 % confidence).
"+0x48" = call through that slot of the virtual table. In brackets: arguments in the text, `this` included.

- **Attila, direct:** 0x103b7a5a FUN_1039adf0 (6), 0x1059b5d2 FUN_100d5c20 (1), 0x107ba376 FUN_100e0e70 (3), 0x108e68be FUN_1014e5a0 (2),
  0x10a26be2 FUN_109aac00 (1), 0x10af4120 FUN_100dfe10 (2), 0x10c5dc18 FUN_109bcb40 (1), 0x10c700a3 FUN_112028b0 (1), 0x10cbd69a FUN_10d726e0 (1),
  0x10ccf553 FUN_10cc28e0 (1), 0x10fe9f97 FUN_110075f0 (2), 0x11331d5a FUN_112ef460 (2), 0x11595bfe FUN_1159d9c0 (1), 0x116c4b0e FUN_100e06f0 (1),
  0x118b4f5a FUN_118cf8d0 (1, wrong type `FILE *`).
- **Attila, indirect:** 0x102a717a +0xc8 (1), 0x1048ade6 +0x48 (3), 0x10824c2c +4 (2), 0x1094464d +0x40 (1), 0x10e29f1a PeekMessageW (5),
  0x10e93536 +0 (1), 0x11018846 +0 (1), 0x11051abc +4 (1), 0x1160006a +0 (3), 0x1163e1dd +0xf4 (2), 0x1166188e +0x10 (2), 0x11761879 +8 (1),
  0x117eaa36 wglGetProcAddress (1), 0x118eb09c +0xc0 (11), 0x1197f890 +8 (1).
- **Rome II, direct:** 0x10727f3b FUN_1072a570 (2), 0x1074c0b4 FUN_100f3470 (1), 0x108fd082 FUN_100f41f0 (2), 0x10af56b2 FUN_100f2dc0 (2),
  0x10c2be7f FUN_107b03e0 (3), 0x10deff3c FUN_100f4930 (2), 0x10e4d9e3 FUN_10ca0060 (2), 0x10e6d644 FUN_100f4230 (2), 0x10ff4f21 FUN_100f34b0 (1),
  0x11088926 FUN_100f2dc0 (2), 0x110bb54a FUN_109ffe20 (1), 0x111a553b FUN_100f2dc0 (2), 0x113de501 FUN_115832d0 (3), 0x113ea29c FUN_113e66d0 (3),
  0x11702fb4 FUN_10f4c4c0 (4).
- **Rome II, indirect:** 0x1027a264 +0x64 (1), 0x10362789 +8 (1), 0x103b4fe8 +0x10 (1), 0x10444dd7 +0x24 (1), 0x107582a5 +8 (2), 0x10c3f049 +8 (1),
  0x10e289f7 +4 (2), 0x1101c54a +0x28 (4), 0x110af784 +0x28 (1), 0x115248a4 wglGetProcAddress (1), 0x11560051 +0 (1), 0x1157f46f +4 (1),
  0x115eeac2 +0xbc (2), 0x1166cff6 EnterCriticalSection (1), 0x11714f6a QueryDepthSList (1).
- **Thrones, direct:** 0x100c560a FUN_1136e980 (2), 0x1011a6ba FUN_10109c80 (1), 0x10153244 _fprintf (2), 0x1059a120 FUN_100f6d60 (1),
  0x109d54d9 FUN_109eea80 (2), 0x10a325b6 FUN_11a7c7b1 (1), 0x10b5dc39 FUN_108fa7c0 (1), 0x10d151be FUN_101ea8f0 (1), 0x1121593a FUN_10d7ca60 (3),
  0x114b38e6 FUN_1010b0c0 (1), 0x115d50be FUN_100fd600 (2), 0x1188c597 FUN_118941c0 (2), 0x119101c5 FUN_1195cd80 (3), 0x11949b9f thunk_FUN_100fbf60 (2),
  0x119a1d40 FUN_100fd530 (2).
- **Thrones, indirect:** 0x1010186f UnmapViewOfFile (1), 0x101ece59 +0x4c (1), 0x103f3f22 +0x100 (1), 0x10434f1b +0xc (1), 0x10451c1c +0 (2),
  0x104a20fd +0xe4 (1), 0x10608c7f +0x24 (1), 0x10722ad9 +8 (2), 0x108e52f9 +0x38 (1), 0x10a0b68c +0x28 (1), 0x10db14f5 function pointer `*param_4` (2),
  0x110930c6 +4 (1), 0x11209c69 +0x10 (2), 0x115a5c01 ReadFile (5), 0x119fe204 DeleteCriticalSection (1).

Neighbours of three drawn sites do show an error (class C): FUN_10fe9620 (Attila) `FUN_10ff57c0(&fStack_100,(int)in_stack_fffffd50,...)`,
FUN_10451b50 (Thrones) `uVar6 = extraout_ECX_00; ... FUN_101b6fd0(local_20,iVar5 + 4,uVar6,uVar10)`, FUN_114b3800 (Thrones) `FUN_106be8a0(...,in_stack_ffffffc0,...)`.

## 4. Error classes in the pseudocode

Counts are functions unless something else is written. The last column says how a reader can recognise the class.

| class | kind | Attila | Rome II | Thrones | recognise it by |
|---|---|---|---|---|---|
| A. returned value lost, text says `void` | critical | 2,967 proven, about 6,900 in all | 1,686, about 4,900 | 3,202, about 7,500 | a caller writes `x = FUN_...()`: trust the caller |
| B. name and types of an exported twin | critical (misleading) | 220 | 4,538 | 4,308 | `OC3Ent::`, `AK::`, `_ReaderWriterLock` outside that library |
| C. object passed by value shown as a random register | critical | 1,089 | 704 | 1,112 | `extraout_ECX` or `in_stack_ffff...` as an argument |
| D. invented ECX parameter | critical | 847 | 633 | 921 | `__fastcall` with one parameter that is only stored |
| E. one stack parameter too many | critical | 10 | 3 | 17 | last parameter never used in the callee |
| F. arguments on the FPU stack missing or invented | critical | 262 calls | 224 calls | 263 calls | `(float10)FUN_...()` without arguments |
| G. body of another function pasted in, name hidden | critical (mild) | 245 | 137 | 249 | not visible; ask `xrefs` for type `jump` |
| H. arguments of printf-like calls missing | critical | 36 of 1,239 calls | 45 of 1,357 | 39 of 1,382 | count the `%` in the format |
| I. switch not recovered, cases missing | critical | 5 | 3 | 6 | warning `Could not recover jumptable` and `(*(code *)...[x])()` |
| J. missing functions | critical | 7 known | 3 known | 9 known | target in `xrefs` or `pe_reloc_code_ptrs` without a row |
| K. stack variables shifted after a virtual call | critical | at least 6 | at least 9 | at least 8 | variables that are read but never set, `unaff_ESI` in arithmetic |
| L. exported method that returns an object: parameters shifted by one | critical | 15 (library) | 39 | 0 | `in_stack_0000000c` in an `OC3Ent::` method |
| M. invented function inside another one | critical for the inner row | 77 | 53 | 95 | 20 bytes long, uses `in_EAX`, `unaff_EDI` |

All counts are [T], the totals "about" in class A are [S]. In A the proof is a direct caller that uses the result.

### A. The returned value is lost
- Attila FUN_1090de80. Machine: `call 0x10912fe0; ... ret` (result stays in EAX). Text: `void FUN_1090de80(int *param_1) { ... FUN_10912fe0(iVar1); return; }`.
  Its caller at 0x1087c6f7 does `cmp eax,[esp+0x14]`; the text of the caller is right: `uVar7 = FUN_1090de80(param_1); ... if (uStack_a28 <= uVar7)`.
- Attila FUN_110ae160. Machine: `push [Ac]; mov ecx,[A4]; push [A8]; call 0x1109a1c0; ret`. Text: `void ... FUN_1109a1c0(param_1,param_2,param_3); return;`.
  Caller at 0x110a588f: `call 0x110ae160; ... mov ebx,eax`, text `iVar3 = FUN_110ae160(...)`.
- Called from 41,369 / 19,799 / 43,935 places. A second method (another text uses the value) agrees for 2,292 / 1,139 / 2,556 functions.
- 35,209 / 34,062 / 34,882 more `void` functions are only called through tables, so no caller can prove anything. At the same rate
  about 3,900 / 3,200 / 4,300 of them are wrong too [S].

### B. Names and types of exported twins
The linker keeps one copy of functions with identical code. If one of them is exported, the database gives its name to every use.
- Rome II 0x10106910. Machine: `mov eax,[ecx]; ret`. Text at every call: `OC3Ent::Face::FxName::GetNameEntry(...)`. 2,009 functions call it, 1 of them near FaceFX code.
- Thrones 0x100f1b70. Machine: `mov eax,[ecx+8]; ret` (the text pointer of a string). Text: `AK::WriteBytesMem::Bytes(...)`. 3,390 functions call it, 1 near Wwise code.
- Thrones FUN_11513d70. Machine: `mov ecx,edi; call 0x100e5aa0` (`xor eax,eax; ret`). Text: `AK::MemoryMgr::GetPoolName(unaff_EDI)`, an argument that does not exist. 560 texts in Thrones show such an invented argument.
- The class type spreads to other variables: `Fx...` stands in 8,658 texts of Rome II, `WriteBytesMem` in 7,269 texts of Thrones.
- `guard_check_icall()` is an empty function (`ret`): the calls really happen and do nothing, their arguments are left out. Harmless.

### C. Objects passed by value
The compiler makes room with `push ecx`, sets `ecx = esp` and lets a constructor fill the slot. The text shows the old ECX instead of the object.
- Attila FUN_1178b950. Machine: `push ecx; lea eax,[L28]; mov ecx,esp; push eax; call 0x100df240; ... call esi`.
  Text: `uVar7 = extraout_ECX; FUN_100df240(auStackY_e4 + 0x90,(int)local_28); (*pcVar2)((int *)(iVar6 + 4),apiStack_10,uVar7,puVar8,uVar9);`
- Attila FUN_101abcc0 at 0x101abd2f. Machine: `push ecx; push esp; call 0x103fbd50; ... call 0x101e9280`.
  Text: `uVar6 = extraout_ECX; FUN_103fbd50(auStackY_22c + 0x83); iVar3 = FUN_101e9280(uVar6);`
- 4,303 / 1,341 / 4,482 uses. Read `extraout_ECX` as "the object that the call just before built at `auStackY_... + n`".

### D, E, L. Wrong parameters of the function itself
- D: Attila FUN_100391e0 and FUN_100a8000. Machine: `push ecx; ... lea eax,[L1]; mov byte [L1],0` (`push ecx` only makes room, ECX is never read).
  Text: `void __fastcall FUN_100391e0(uint3 param_1) { uStack_4 = (uint)param_1; ...`.
- E: Attila FUN_1070ef90. The caller 0x10701a8d does `push ecx; lea eax,[L4]; push eax; push [A8]; push [A4]; call; add esp,0x10`: 3 arguments, the fourth slot is a local.
  Text: `FUN_1070ef90(param_2,param_3,auStackY_210 + 0x83,param_1)`. Same in FUN_10926c10 (7 declared, 6 exist).
- L: Rome II 0x10edb8d0. Machine: `[A4]` is the address for the result, `[A8]` the level, `ret 8`.
  Text: `FxLogLevel FxLog::CreateNewEntry(FxLog *this,FxLogLevel param_1) { undefined4 in_stack_00000008; *(undefined4 *)param_1 = 0; ...`: `param_1` is the hidden result, the real parameter is `in_stack_00000008`.
  Same in `FxResourceManager::LoadActorFromFile` (0x10ee3a30). 31 of the 39 read the lost parameter as `in_stack_`.

### F. Arguments on the FPU stack
34 / 34 / 36 helper functions take values from the FPU stack; they are called in 139 / 116 / 140 functions.
- Attila FUN_11936030 at 0x11936056. Machine: `fld [0x11b04060]; fld [eax+4]; fmul [0x11b04044]; call 0x11a08c50`. Text: `fVar3 = (float10)FUN_11a08c50();`
- Attila FUN_1001e9f0 at 0x1001ea27. Machine: `fadd [0x11b16268]; call 0x119eaee0`. Text: `uVar1 = FUN_119eaee0(param_1,param_2);` (both arguments invented).

### G. Conditional jump to another function
- Attila FUN_10add3b0. Machine: `test ecx,ecx; jne 0x108f07f0; ret`. The text contains the whole body of FUN_108f07f0 and never names it.
- Attila FUN_1143f400: `jne 0x114c8ee0`, same effect. Whoever searches the text for callers of FUN_114c8ee0 misses it; `xrefs` has the jump.

### H. printf-like calls
Of 31 / 31 / 36 functions with a variable number of arguments, 19 per game are marked `is_variadic`. 97 % of the calls are right; these lose arguments:
- Attila FUN_112b4900 at 0x112b4936. Machine pushes 3 values behind `"%s LOGIN %s %s"`. Text: `FUN_112b4c40(param_1,uVar1,"%s LOGIN %s %s",uVar1)`.
- Thrones FUN_10c7f370 at 0x10c7f49a. Machine: `call 0x100f1b70; push eax; push "\nUnable to find Construction System Behaviour for '%s'"`. Text: `_fprintf(local_c,"\nUnable to find ... '%s'");`
- Attila FUN_11661b10: `FUN_1010e5d0(pcVar11,"%f %f %f")` (a scanf) without the three targets. `curl_maprintf` loses all arguments everywhere.
- 64-bit values appear as two arguments (45 / 48 / 47 calls). True, but looks like one argument too many.

### I. Switch not recovered
- Attila FUN_11892960 at 0x11892990. Machine: `jmp [eax*4+0x11892be0]`. Text: `(**(code **)(&DAT_11892be0 + uVar1 * 4))();`. The cases 0x118929c2-0x11892bdf are in no function, and neither is 0x11895af0, which only they call.
- Attila FUN_10948230 at 0x10948469. Machine: `jmp [eax*4+0x10948700]`. Text: `(*(code *)(&PTR_LAB_10948700)[iStack_8])(); return;`.
- Others: Attila 0x104359a0/b0, 0x11338b90; Rome II 0x1044af70, 0x107d0510, 0x10fd3a20; Thrones 0x1043c3b0/c0, 0x10935390, 0x11321500, 0x11907cc0, 0x11a93ff0.
- Do not count the warning itself: it stands in 1,366 / 1,153 / 1,337 functions and is almost always a harmless jump through a pointer.

### J. Missing functions
- Attila 0x1017eff0. Machine: `mov al,[ecx+0x54]; ret`, in three virtual tables (0x11b0c4ac, 0x11b614fc, 0x11b86d6c). No row in `functions`.
- Thrones 0x117d0e90. Machine: `cmp byte [ecx+0x5c],0; je; cmp byte [ecx+0x12],0; ... ret`, in **115 virtual tables**. No row; its code is counted into FUN_117d0d40.
- Called or jumped to: Attila 0x11895af0, 0x11529210 (992 bytes), 0x11a90380, 0x11a32680; Rome II 0x117170ac, 0x116f7310; Thrones 0x1190ae50, 0x112efa30, 0x11525910, 0x11b61640.
- In tables: Attila also 0x1060f150, 0x11754350; Rome II 0x11445b80; Thrones also 0x10188cd0, 0x1060ddb0, 0x117c5eb0, 0x11a8ae00.
- 36,129 / 37,400 / 58,091 bytes of the code section (0.13-0.20 %) are in no function; 66 / 66 / 73 small pieces (1.6 / 1.6 / 1.1 KB) look like functions that nobody calls [T].

### K. Stack variables shifted after a virtual call
The callee of a virtual call removes its own arguments. If the tool guesses that number wrong, every stack variable after the call has another name than before.
- Attila FUN_103e3090 at 0x103bc6ba. Machine: 3 arguments, `call [eax+0x180]`, then `(L130 - L124)^2 + (L128 - L11c)^2 < 100` (distance of two points).
  Text: two arguments, then `(fVar6 - local_130) * (fVar6 - local_130) + (unaff_ESI - local_128) * ...` with `fVar6 = 0.0`. **Wrong formula.**
  The same code in Rome II FUN_103f5300 and Thrones FUN_103e9130.
- Attila FUN_11529880: two floats and a 1 are pushed, text `(*pcVar2)();`, later variables shifted by 0x20.
- Others: Attila 0x105a08f0, 0x115de110, 0x112b7fa0, 0x1161ac50; Rome II 0x10b36f60, 0x104214d0, 0x11173480, 0x11013b60, 0x112cbd30; Thrones 0x11300f30, 0x11525fa0, 0x1059f2d0, 0x116868b0.
- "At least": I only see it where a stack address is passed to a direct call later in the function.

### M. Invented functions
- Attila 0x107c94aa and 0x107c929c are blocks of 22 bytes inside FUN_107c8780 (`push [esp+0x18]; mov ecx,eax; ... call 0x10993cf0`). Text of the row: `void FUN_107c94aa(undefined4 param_1,...) { void *in_EAX; int *unaff_EDI; ...`.
- They lie in 22 / 23 / 31 functions. The text of the outer function is complete. But 125 / 159 / 234 calls in `xrefs` name the invented row as the caller.

### Cosmetic classes
Floats as hex numbers; integers as tiny floats (`2.8026e-45`, 734 / 727 / 758 functions); `(int)x` for "same bits as int" and for a real conversion, sometimes in
one function (FUN_119eabf0); return addresses shown as stored constants (`uStack_64 = 0x11529a12;`, 768 / 862 / 1,033 functions); 16-byte writes split into
`uRam...`; one stack object as several variables; `this` left out when the callee ignores it; return type `undefined4` for a bool; type `FILE *` for a string object
(370 / 351 / 406 functions); a value returned that nobody uses (about a quarter of the functions with 3 or more callers); thunks that show the body of their target.
Removed "unreachable blocks" (253 / 252 / 311 functions): three read by hand (Attila FUN_109e4130, Rome II FUN_10bf3420, Thrones FUN_11292d00), all removals are right.

## 5. Checks over whole tables

### 5.1 functions
- Of all direct call targets only 1 / 0 / 2 have no row [T]: Attila 0x11895af0; Thrones 0x1190ae50, 0x112efa30.
- Body size equals my rebuild for 118,255 / 93,429 / 120,502 functions (99.2 / 98.8 / 99.2 %) [T]. The largest gaps are the unrecovered switches and class J.
- 738 / 604 / 910 functions consist of several pieces; `address..end_address` then covers foreign code. Use `byte_size`, not the range.
- `signature`: stack parameters right for 55,681 of 55,697 / 44,696 of 44,735 / 55,587 of 55,587 functions that remove their own arguments [T]
  (the wrong ones are class L). The return type is `undefined` in 99 % of the rows. 134 / 97 / 127 rows say `()` although the text declares parameters.
- `is_noreturn` misses 56 / 52 / 50 functions, for example the Lua error function 0x112c7bf0. Harmless for the text: in 1,034 / 1,420 / 1,127 calls the compiler itself put code behind the call, in the other 11 per game nothing follows.
- Library names: 1,273 / 1,281 / 1,090 functions with a "single match". On tiny functions they are twins like class B: `_ReaderWriterLock` (Attila 0x1013a8a0) is an ordinary constructor with 190 calls.

### 5.2 pseudocode, arguments of all direct calls
741,789 / 585,751 / 762,882 calls compared [T]. Constants and strings confirmed: 274,728 / 264,558 / 282,024. Stack addresses confirmed: 343,311 / 265,479 / 331,629.
Contradictions left: 57 / 52 / 74 constants and 142 / 211 / 187 stack addresses, most of them limits of my check, the real ones are class K.
A constant is also right where the machine code reads a variable that the code has just tested or set (420 / 317 / 417 places).
Direct calls that the text does not show: 255 / 215 / 331; of these 185 / 144 / 258 are dead code, 65 / 66 / 66 are cases of the unrecovered switches.

### 5.3 xrefs
- Direct calls missing: 25 / 4 / 30 of 748,322 / 588,596 / 773,373 (in the uncovered code above) [T].
- A jump at the end of a function that goes to another function has the type `call` (14,482 / 11,111 / 14,431 rows).
- 2,280 / 2,013 / 1,954 rows give a fixed target for a call through a table or pointer. The text names the same target in 1,588 / 1,090 / 882 of them. I read 24 of the others:
  most are right or the start value of a function pointer, **one is wrong**: Rome II 0x1131ae1c names `ConstructObject` (0x100d94b0), but the object there can be one of about a dozen classes; the text correctly shows `(**(code **)(*(int *)local_8 + 4))(local_8)`.
- Switch targets: 1,644 / 1,721 / 1,684 tables compared with the bound check in the code; at most 8 / 13 / 10 lack a target (for example Rome II 0x1080d9bb lacks 0x1080d9c2 and 0x1080d9de; its text is right).
- Reads and writes through an index (`mov [table+eax*4],x`) have the type `data_offset`; a search for `data_write` misses about 580 writes per game.
- Pointers from data to data are missing for 5,726 / 6,381 / 11,963 places.
- False rows: small numbers taken for addresses, about 3,400 in Rome II (for example 0x5dc), about 300 in Attila.

### 5.4 strings [T]
Every stored value equals the bytes in the file. 14 / 13 / 18 start one character too late. Missing: about half of the texts with exactly 4 characters and all shorter ones;
in Attila about 540 of 33,500 texts with 4 or more characters that code refers to.

### 5.5 The other tables [T]
- `meta`: the checksum equals the library in all three games.
- `sections`: right, but sizes are rounded to whole pages, `.data` looks fully initialised (Attila: 0x94000 of 0xd6d000 bytes are in the file), and there is an extra section `tdb`.
- `pe_imports`: 682 / 736 / 504 rows, none missing, none extra. For 17 / 16 / 17 imports by number the number is not stored.
- `symbols`: exports 59 / 522 / 379, all there, all right; function rows and import rows agree with the other tables. 97-99 % of the rest are automatic labels (`DAT_`, `LAB_`, `s_`).
- `pe_reloc_code_ptrs`: complete (138,250 / 135,917 / 143,539). 11 / 7 / 127 pointers have no function row at their target (class J and parts of the math library).
- `pe_function_exits`: number of `ret` differs in 316 / 348 / 348 functions, removed bytes in 70 / 76 / 75 (split functions and unrecovered switches).

## 6. Comparison with the Linux build (Attila)

Method: functions that share at least two texts which only one function uses in each build: **1,261 pairs** [T].

| parameters, number | pairs | meaning |
|---|---|---|
| equal | 1,180 (93.6 %) | |
| fewer in Windows | 64 (5.1 %) | in 60 of them the Windows code does not use `this`, so the text leaves it out and **every later parameter moves by one** |
| more in Windows | 11 (0.9 %) | the machine code confirms the Windows number (`ret n`, highest slot read); the two builds really differ (inlining) |
| object by value | 6 (0.5 %) | one source parameter becomes several 4-byte parameters |

- **Order:** where the number is equal, 2,969 of 3,012 positions agree in "float or not float". The rest are wrong types, not a wrong order.
- **Type `float` is unreliable:** of 30 parameters that the text calls `float`, 20 are not (for example FUN_101318f0: `EMPIRE_DATABASES &` as `float param_1`). Of 22 real floats 12 are shown as `undefined4`.
- **Pointers:** of 2,320 pointer or reference parameters 1,666 are shown as pointers, 639 as `int` or `undefined4`. 23 values are wrongly shown as pointers.
- **Return value:** of 354 functions that return something in the source, 9 (2.5 %) are `void` in the text (class A), for example `EMPIREUTILITY::BATTLEFIELD_BUILDINGS_NAME_RECORD::record_from_file_object` (0x10f5fea0). 266 of 268 constructors correctly return `this`.

20 pairs drawn at random (seed 20261223); number and order equal in all 20:

| Windows | Linux name | parameters (Linux = Windows) |
|---|---|---|
| 0x117bfdd0 | CB_VFX_EMITTER_CONSTANTS_PS (constructor) | 1 |
| 0x116e9a50 | WARSCAPE::RIGID_STANDARD_CONFIG_CB_PS (constructor) | 1 |
| 0x10631df0 | EMPIREBATTLE::BATTLE_LOG_MANAGER (constructor) | 2 |
| 0x118055c0 | WARSCAPE::TERRAIN::build_stats_html | 5, first is the hidden result; a pointer shown as `float param_3` |
| 0x109c1920 | ..._OBJECTIVE_IMPL_CAPTURE_REGIONS::completion_status_localised | 3, with hidden result |
| 0x109c0f10 | ..._BE_AT_WAR_WITH_N_FACTIONS::completion_status_localised | 3, with hidden result |
| 0x109cb570 | ..._RECLAIM_N_DIFFERENT_SETTLEMENTS_INCLUDING::completion_status_localised | 3, with hidden result |
| 0x10de7210 | EMPIREUTILITY::BATTLEFIELD_BUILDING::writeXMLfile | 2 |
| 0x117d9f10 | lambda operator()(const char *) | 2 |
| 0x113d1b40 | UIDLL::FrontEndRoot::ExecuteStandardTransitionCode | 3 |
| 0x116ed6d0 | WARSCAPE::RIGID_WITH_DECAL_DIRT_SHADER (constructor) | 2 |
| 0x102339d0 | BATTLE_ARENA_CAMERA_STATE_PARAMETERS (constructor) | 2 |
| 0x114a2660 | UIDLL::RadarListHeader::OnCreate | 2 |
| 0x103ce3e0 | EMPIREBATTLE::CINEMATIC_DISPLAY::parse_scene | 4 |
| 0x11421800 | UIDLL::CampaignRoot::OnShortcut | 5, a float shown as `undefined4 param_3` |
| 0x116e9f20 | WARSCAPE::RIGID_TERRAIN_ARRAY_PS_CB (constructor) | 1 |
| 0x102d0d40 | EMPIREBATTLE::BATTLE_ENV (constructor) | 15 |
| 0x10713d40 | EMPIRECAMPAIGN::init_faction_log | 2 |
| 0x116d7190 | WARSCAPE::SEA_V2::FFT_WATER_PIPELINE (constructor) | 5 |
| 0x116f6540 | WARSCAPE::SHARED_DEFERRED_LIGHTING_SHADER (constructor) | 1 |

**What this means for applying Linux names, types and structures**
1. The base is good: function borders and stack parameters are reliable enough to attach source declarations.
2. Take the return type from Linux, never from the text.
3. Do not match parameters by position alone. First check whether `this` is there, whether there is a hidden result, and whether an object is passed by value.
4. Do not give a tiny merged function the name or type of one class: hundreds of classes share it.
5. When you walk through virtual tables, 3 / 1 / 5 targets have no function row; in Thrones one of them stands in 115 tables.

## 7. Suspicions that were errors of my own check

27 in all, against 13 confirmed classes:
1. Two "missing" relocated pointers per game are data tables at 0x10001000. 2. 14 of 16 "missing call targets" in Thrones are `call next instruction`.
3. "ECX never read" first gave 40,005 functions, after a repair of my tracking 6,297. 4. "Reads beyond the removed parameters" (101 / 465 / 130) were byte offsets inside the last slot (not recounted).
5. All constant mismatches that I read (long strings, empty strings, tiny floats, wrong pairing). 6. `&param_1` mismatches in FUN_106e3480, FUN_106e35d0. 7. Two bugs in my reading of `+ -4`.
8. A constant shift in functions with an aligned frame. 9. About 5,800 of 6,000 "extra callees" are thunks shown with their target. 10. 15 of 16 "removes more than declared" in Attila are library types.
11. Differences in the number of `ret` behind calls that never return. 12. Size differences of 1-2 bytes are padding. 13. Differences in the number of indirect calls are imports called through a register.
14. Most "too many arguments" of indirect calls. 15. 67 of 90 "fall-through" starts in Attila are real `__finally` blocks. 16. The first count of class A (12,135) took `void *` for `void` and a plain `ret` for a use.
17. The first count of class F (819) matched `in_stack_` by mistake; right is 34. 18. The removed loop in Rome II FUN_10bf3420 is really dead. 19. Nine of the drawn call sites first looked wrong and are right.
20. "More pushed than declared": nearly all shown correctly in the text. 21. Most "code in no function" regions are data tables. 22. 2,677 / 4,426 / 2,546 "missing switch targets": I had read past the end of the tables.
23. "`()` although parameters are used": 2,220 / 1,703 / 1,707 first, right is 134 / 97 / 127. 24. Constants shown for writable variables (420 / 317 / 417) are right.
25. Class H first 75 / 138 / 102: formats left on the stack from the call before. 26. Class E first 27 / 21 / 34: arguments in SSE registers. 27. One candidate for class K (FUN_10d473c0) counted array elements.
The other way round, I once read a wrong function as correct (FUN_11a48d30); the automatic check found it.

## 8. What I did not check

- The returned value of functions that are only called through tables (35,209 / 34,062 / 34,882 texts with `void`): the totals in class A are an estimate.
- Conditions, loops and memory writes over the whole table. I compared them only in the 60 functions of the sample.
- Large functions in full. The sample ends at 600 bytes; of larger functions I read only parts.
- By-value objects where the text shows an ordinary variable (5,311 / 5,397 / 5,746 arguments): not checked one by one.
- Arguments whose value my own tracking did not know (6,530 / 6,293 / 7,081), and functions where the stack did not balance (780 / 719 / 859).
- 8-byte parameters: no separate count. The 64-bit cases that I met were right.
- The names of recognised library functions, the automatic labels in `symbols`, and the 24 resolved calls beyond a plausible reading.
- 44 / 45 / 37 switch tables without a bound check that I could find.
- Rome II and Thrones against source declarations: there is no Linux build with names to compare. I took the Linux database itself as right.

<!-- AUTHORS -->
## 9. Comparison with the authors' known limits

Not written by the auditor: its usage limit ended after section 8. The session that made the databases wrote this section
and checked the claims below with its own scripts. Sections 1 to 8 are unchanged.

| class | listed before the audit? | checked again |
|---|---|---|
| A. returned value lost | no, **new** | yes: `0x1090de80`, `0x110ae160`, `0x11a48d30` read; own count of functions with a direct caller that reads EAX: 2,582 / 1,360 / 2,872. Judged by the return types of the Linux build, that count is right in 819 of 839 cases, the one of section 4 in 803 of 1,007. By the source 8.1 % of the matched functions that return a plain value show `void`, not 2.5 % |
| B. exported twins | only four functions of Thrones, the size is **new** | yes: `0x10106910`, `0x100f1b70` read; own count of functions that call a small exported one: 4,830 in Rome II, 4,354 in Thrones |
| C. object by value | yes, but with about 500 functions | no new count |
| D. invented ECX parameter | no, **new** | yes: `0x100391e0`, `0x100a8000` read |
| E. one stack parameter too many | no, **new, and caused by our own change**: the old database had `0x1070ef90` and `0x10926c10` right | yes |
| F. arguments on the FPU stack | only as "about two small functions per game" | yes: `0x11936030` read |
| G. body of another function pasted in | yes, without a number | no |
| H. printf-like calls | only with a single caller | yes: `0x112b4900` read. Own count of calls with fewer values than the format asks for, Attila: 26 in the old database, 12 now, 7 of these are new |
| I. switch not recovered | yes, 12 instead of 14 | one read |
| J. missing functions | no, **new** | yes: `0x1017eff0`, `0x117d0e90` read. Not in the old Attila database either |
| K. shifted stack variables | as "without proof the function is left alone" | yes: `0x103e3090` read. For 6 of the 10 examples checked, our own meter had said "no proof". Of the other four, three were read again (`0x115de110`, `0x112b7fa0`, Rome II `0x10b36f60`): the text is right and the check of section 4 was wrong, because the pushed values belong to a later call |
| L. exported method that returns an object | yes, the same 39 in Rome II, 16 in Attila | no |
| M. invented functions | yes, about 90 / 60 / 100 | no |

Contradictions: none in the numbers for arguments (0 of 90 call sites wrong here, 17 calls of 2.2 million there). But the table in
step 4 of the plan speaks only about arguments; it says nothing about returned values and names, where most of the errors are.
In the Attila database from before our work, A, D, F and J were there already.

