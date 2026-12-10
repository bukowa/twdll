# `attila_linux_64` Analysis, Compiler & DWARF v4 Facts

- **Binary:** `attila_linux_64` (`Attila`, `758,951,919` B, `ImageBase = 0x400000`)
- **SHA256:** `217e14350c26d5edfd4e4205516b3498e45e4b6c675923c0e0b0df7190fd8784`
- **Verification:** `pyelftools` (`./tools/check binaries`), `tools/twdll-dwarf/` (`gimli` + `object`), `llvm-dwarfdump`, and `./tools/check extract`.

---

## 1. Compiler & DWARF v4 Corpus Profile

- **Compilation Units:** `469` CUs (`236` Ubuntu Clang `3.4.2`, `233` GCC `4.8.1`/`4.8.2` + `4.6.3` runtime), `-O2`, `LP64` (`void*` 8B, `long` 8B, `wchar_t` 4B UTF-32LE), `libstdc++`.
- **DWARF Volume:** `23.55M` DIEs, `242.78 MiB` (`254,570,813` B) `.debug_info`, `722,704` deduplicated types, `166,593` concrete functions, `2.13M` inlined call sites.
- **C++ Layout Density:** `3,641` EBO (Empty Base Optimization) classes, `213` tail-padding reuse classes, `791` virtual-base inheritances, `9,407` `sret`-shifted methods.
- **`.symtab`:** `313,972` entries (`179,883` defined exec `STT_FUNC` with `st_size > 0`; `167,413` unique VAs).

---

## 2. Itanium C++ ABI `_ZTV*` Vtable Physics (`11,857` Symbols)

### 2.1 Exact Header Layout Relative to `vptr`
For every readable Itanium vtable pointer `vptr` (first virtual function slot):
- `*(int64_t*)(vptr - 16) == offset_to_top` (`0` for primary `vptr`; `< 0` for secondary `vptr`).
- `*(uint64_t*)(vptr - 8) == rtti_ptr` (`_ZTI*` address for RTTI classes; `0` for `-fno-rtti` classes).
- Preceded by $N \ge 0$ `vcall_offset` / `vbase_offset` 8-byte words (`+0x10` is $N = 0$; `+0x18` is $N = 1$).

### 2.2 Complete `_ZTV*` Census (`size >= 24`)
- **`10,824` Standard RTTI classes:** primary `vptr` at `+0x10` (`word_idx = 2`).
- **`767` Virtual-inheritance RTTI classes (`549` templates):** `vbase_offset`/`vcall_offset` shifts primary `vptr` to `+0x18` (`word_idx = 3`, `(rtti_idx + 1) * 8`). Across all `11,591` RTTI `_ZTV*` symbols, `0` match `(0, _ZTI*)` more than once and `0` mismatch expected `_ZTI*`.
- **`255` Wwise `-fno-rtti` classes (`CAk*` / `AK::*`):** `words[0..1] == 0`, `words[2]` in `.text` (`vptr` at `+0x10`); `29` also carry secondary vtables with `(offset_to_top < 0, rtti_ptr == 0, func_ptr)`.
- **`11` `.bss` (`SHT_NOBITS`) copy-relocs (`_ZTV*@@GLIBCXX` / `@@CXXABI`):** uninitialized in offline ELF; skip cleanly.
- **Exact Itanium Mangled-Key Matching:** Every `_ZTV` (`_ZTVN{P}E` or `_ZTV{P}`) encodes exact mangled class key `P` matching `DW_AT_linkage_name` on member DIEs byte-for-byte. Combined with unique concrete destructor fallback, unique virtual method slot fallback guarded by exact Itanium `{len}{cls_leaf}` match, and strict `1:1` canonical `vtable_address`, `11,829 / 11,846` (`99.86%`) readable `_ZTV*` symbols link cleanly. The remaining `17` unlinked game `_ZTV*` symbols are `11` `WARSCAPE::CACHED_*SHADER_CONSTANT*` and `3` `UTILITYLIB::TNODE_OUTPUT<...>` templates that inherit all virtual slots from base classes, plus `3` function-local classes (`2×` `TBB_OUTLINE_RASTERISE`, `1×` `FRONTEND_CREATOR`).
- **Destructor Slot Asymmetry:** Itanium C++ ABI emits **2 vtable slots** (`D1Ev` complete + `D0Ev` deleting), whereas MSVC emits **1 slot** (`scalar deleting destructor`), shifting subsequent virtual slot indices between Linux and Windows.

---

## 3. SysV AMD64 ABI & DWARF v4 Compiler Quirks

- **`is_sret` vs. `<= 16B` Register Return:**
  - Non-trivial-for-calls or `> 16B` aggregates return via hidden `RDI` pointer (`is_sret = 1`, `this` shifts to `RSI`).
  - Trivial `<= 16B` aggregates return in `RAX`/`RDX`/`XMM0`/`XMM1` (`is_sret = 0`, `this` in `RDI`).
  - Physical `DW_AT_location` `param[0]` (`dwarf_reg = 5` `RDI` vs `4` `RSI`) is ground truth; unwrapping `typedef`s resolves `12B` `std::tuple` triviality (`0x183c050`, `0x183cc00`, `0x183d070`, `0x185ce80`).
  - `> 8B..16B` two-register `Varnode` return storage in Ghidra is MSB-first.
- **`ptr_to_member` Widths:** `16` bytes for pointer-to-member-function (`subroutine`), `8` bytes for pointer-to-data-member.
- **Itanium Adjusting Thunks (`_ZThn*` / `_ZTvn*`):** `15,160` in `.symtab` (`14,979` in `dwarf_functions`); `8,176` (up to `692` B, e.g. `0x2e7b1a0` `TWIN::WINDOW::on_mouse_up`) are GCC `-O2` cloned method bodies operating on pre-shifted `Derived + N` pointers. `this` must remain `void *` (typing as `Derived *` produces invalid `this[-1]`; `setThunkedFunction` breaks `CUSTOM_STORAGE`).
- **Stack Frame & Parameter Quirks:**
  - `.eh_frame` CFI CFA + `DW_OP_reg6` (`RBP`) normalizes negative entry-`RSP` stack offsets (`210,821 / 210,908`, `99.96%`); prologue-spilled parameters (`stack_offset < 8`) have `storage_kind = 'none'`.
  - Clang 3.4.2 `-O2` reorders `DW_TAG_formal_parameter` DIEs (resolved via declaration parameter alignment, preserving unmatched concrete `is_artificial` `__vtt_parm` in `RSI`) and emits negative `DW_AT_bit_offset = -bit_size` on non-bitfields.
  - Deep `typedef`/`const`/`volatile` unwrapping across pointer/reference boundaries prevents phantom duplicate parameters (`24` functions, `53` callers).
- **Clang 3.4.2 Virtual Destructor `DW_AT_vtable_elem_location` Quirk:** Verified via `pyelftools` `.debug_info` inspection and SQLite census (`SHA256: 217e14350c26d5edfd4e4205516b3498e45e4b6c675923c0e0b0df7190fd8784`): Ubuntu Clang 3.4.2 emits dummy `DW_AT_vtable_elem_location = DW_OP_constu 0` on all `12,313 / 12,313` virtual destructor declarations (e.g. `EMPIRECOMMON::CONTROLLER::~CONTROLLER` in `Source/UnityEmpireBattle5.5.cpp`, DIE `0x18c2614`, while real `D2Ev`/`D0Ev` occupy `_ZTV` slots 2–3), whereas GCC 4.8 omits the attribute on all `468 / 468` virtual destructors. Concrete classes resolve virtual destructors exclusively from `_ZTV` + `.symtab` (`D1Ev`/`D2Ev`/`D0Ev`). Abstract / no-`_ZTV` classes carrying `DW_AT_virtuality != 0` on a direct or primary-inherited destructor recover their `(complete, deleting)` pair first from unanimous primary-chain `_ZTV` `(D1/D2, D0)` slots (handling both `(0, 1)` and mid-vtable pairs such as `TICK_MANAGER` `[1, 2]`, `TW_APP` `[3, 4]`, and `BATTLE_SETUP_VICTORY_CONDITION` `[4, 5]`), and otherwise from exact Itanium slot geometry (`(0, 1)` when empty, unique 2-slot gap, or contiguous tail `(max+1, max+2)`).
- **Clang 3.4.2 Unbounded Static-Member Arrays, Cross-CU `typedef -> anon::`, Reference Aliases & `decltype(nullptr)`:** Verified via `pyelftools` `.debug_info` and ELF `.symtab` (`SHA256: 217e14350c26d5edfd4e4205516b3498e45e4b6c675923c0e0b0df7190fd8784`):
  - All `46 / 46` unbounded `dwarf_globals` (`array_count = NULL`: `21` Lua `::className`, `21` `Lunar::methods` tables — `20` multi-slot tables up to `197` slots plus `1` single-sentinel table `BATTLE_SCRIPT_COLOUR::methods @ 0x4e97ab0` — and `4` `PROJECTILE_RECORD` tables) are emitted by Clang 3.4.2 as `DW_TAG_variable` with no own `DW_AT_type` pointing via `DW_AT_specification` to an in-class `DW_TAG_member` whose `DW_TAG_subrange_type` omits both `DW_AT_count` and `DW_AT_upper_bound` (`0 / 46` carry any bound in DWARF). Exact counts are derived in `twdll-dwarf` from ELF `.symtab` `STT_OBJECT` `st_size / elem_byte_size` when concrete and exactly divisible.
  - Early CUs emit forward-declared unnamed structs under named `typedef`s (`13` `Lunar<...>::RegType` tables in CU 6/16 + `4` `libjpeg` types in CU 68) while defining CUs emit the concrete struct (`24` B `RegType` in CU 13/21); `intern_cu_type` upgrades the canonical `typedef` target when a concrete definition is seen.
  - Reference-typed `DW_OP_addr` variable DIEs are aliases, not owning storage (`buffer_size @ 0x4bfa608` in CU 23 is `CA::card32 &` with `DW_AT_linkage_name = "buffer_size"`, colliding with owning `s_buffer_size` `CA::card32` `4` B and overlapping `EMPIRECAMPAIGN::s_fast_campaign @ 0x4bfa60c`), and are excluded from `dwarf_globals`.
  - DWARF v4 encodes `decltype(nullptr)` as `DW_TAG_unspecified_type` without `DW_AT_byte_size` (CU 178 `DIE@0xe15e39c`, `null @ 0x3c90558`, `ELF st_size = 8`); `twdll-dwarf` assigns LP64 pointer width (`8` B) and Pass 1 maps it to 8-byte `void *`.
- **`noreturn` Boundaries:** Static allowlist (`std::__throw_*`, `__clang_call_terminate`, `luaG_runerror`, `luaL_error`, `png_error`, `abort`) is safe; Lua `panic @ 0x35640c0` genuinely returns `0`.

---

## 4. Ghidra 12.2 Runtime & Analyzer Facts

- **Built-in `DWARFAnalyzer` Failure Modes:** OOMs on 8 GiB (`DIEContainer.indexData()` boxes 23.55M DIEs upfront) and exhibits 5 bugs (`DW_AT_vtable_elem_location` missing, `__thiscall` drops `this` on `x86-64-gcc.cspec`, broken `<= 16B` non-trivial `sret`, EBO/tail-padding drops, `entryPc`-only `.debug_loc`).
- **Uninitialized `EXTERNAL` Block:** `434 / 434` (`100%`) of `halt_baddata()` functions sit in Ghidra's uninitialized `EXTERNAL` block (`0x527d000..0x527dda7`). Retail Linux `.so` files are stripped, `49%` (`libc`/`pthread`) already get prototypes from `generic_clib_64.gdt`, and `92.3%` (`37,030 / 40,108`) of remaining `.plt` calls hit 5 C++/ABI helpers (`__cxa_guard_acquire`, `__cxa_guard_release`, `__cxa_atexit`, `_Rb_tree_increment`, `glXGetProcAddressARB`).
- **Pass 4 CPU-Register Local Collisions:** Ghidra `LocalVariableImpl` on physical CPU registers has no end-PC bound, causing `3,535 / 3,535` `Unable to merge symbol` warnings, `23 / 24` non-IO decompiler errors, `153+` `RDI` `this` hijacks (e.g. `0x2780c80`), and `1,161` callee-saved register collisions under `-O2`. Stack locals + inline `PRE` comments yield `0` SSA merge errors.
- **Un-Thunking & Subroutine Returns:** `setThunkedFunction(None)` is required before `CUSTOM_STORAGE` `updateFunction` (`31` unthunked, preventing `CA::String::~String` collisions); `FunctionDefinitionDataType.setReturnType` must run post-wrapper-loop for `subroutine` types.
- **Deliberate `("GCC Exception Handlers", False)` Tradeoff (`.eh_frame` / `.gcc_except_table`):** Verified via `pyelftools` + `iced_x86` (`SHA256: 217e14350c26d5edfd4e4205516b3498e45e4b6c675923c0e0b0df7190fd8784`): `2` CIEs, `167,407` FDEs, `56,555` LSDAs, and `288,324` landing-pad entry VAs (`0` outside their owning FDE). Keeping C++ unwind landing pads outside Ghidra's CFG is intentional: normal-path decompilation ignores unreachable unwind blocks, exact symbol bounds already live in `dwarf_functions`, and disassembling Itanium LSDA destructor cascades would inflate `xrefs` with unwind-only calls that have no 1:1 counterpart in MSVC `FS:[0]` SEH funclets during `ELF64 -> PE32` `derive`.
- **Verified Upstream Ghidra 12.2 Decompiler Defects (Pass 3 Bisected, `SHA256: 217e14350c26d5edfd4e4205516b3498e45e4b6c675923c0e0b0df7190fd8784`):**
  - **`PTRSUB off of non structured pointer type` (`8` functions):** Minimal reproducer is `0x7e7bb0` (`EMPIREBATTLE::SQUAD_ORDER_MOVE::FIND_FINAL_TURN_SPINE_UNFORMED_MOVE_STATE::eval_edges`, `61` B, `17` instructions). Valid DWARF signature (`UTILITYLIB::FSM *` 24 B) triggers the internal error on C++ secondary-base pointer downcast (`ADD RSI, -0x30`).
  - **DWARF Type-Propagation Infinite Hang & Decompiler Timeouts (`4` functions, `>600` s):** Minimal reproducer is `0x9e1040` (`EMPIREBATTLE::FOUGASSE_DISPLAY::draw`, `533` B): decompiles in `4.4` s until valid callee signature `TW_SCENE * tw_scene(BATTLE_ENV *)` is applied, after which Ghidra hangs `>600` s despite byte-exact struct offsets (`BATTLE_ENV + 0x64568`, `TW_SCENE + 0x70/+0xd8`, `FOUGASSE_TRACKER` stride `0xd0`). Same blowup occurs on `0x9d7f10` (`EMPIREBATTLE::BUILDING_DISPLAY::draw_building`, `5,777` B, `3.2` s -> `>600` s) when `BUILDING_DISPLAY::update_building_tracked_effect_group` is applied; `0x2797200` (`EMPIRE::DEBUG_FRONT_END_UI::draw`, `6,337` B) and `0x33a0020` (`glewContextInit`, `147,440` B) also exceed the `600` s limit.

---

## 5. Verified Compiler / Source Non-Bugs (Do Not "Fix")

- **Indirect virtual tail jumps (`jmp [rax + off]`):** Emit `Treating indirect jump as call` (`9,435x`) and `Could not recover jumptable` (`9,434x`). Never force `FlowOverride.CALL_RETURN` (risks truncating computed `switch` tables).
- **`CA::PixelAccessorBase` `+0x14` padding (`CA::read_pixels`):** 4 bytes of trailing struct alignment padding at `0x14..0x18` copied during 32-byte struct copy.
- **Placement-new byte buffers (`card8 m_data[...]`):** `EMPIRE::EMPIRE_MP` (`m_player_slots.m_slots.m_data`) and `UNIT_TRACKER::update_awareness` (`m_order_queue.m_queue.m_data`) are raw byte buffers in CA's source.
- **Unnamed `.rodata` / `.bss` constants:** `0x38dffe8` (`L"\n("`) and `0x3b3b900` (`L"\n"`) are 1–2 char UTF-32LE literals (`396` `.rodata` addresses across `1,945` `CA::UniString` callers); `0x3c90c48` is `-2147483648.0f`; `0x3785918` is `0.1f`; `0x4c0bc38` is `std::string::_Rep::_S_empty_rep_storage + 0x18`.
- **External forward declarations:** `MP_STEAM::ISteamRemoteStorage` / `ISteamFriends` / `ISteamUser` are forward declarations (`is_declaration = 1`) from `libsteam_api.so`.
- **`_ZTT*` interior subobject VTT refs:** All `769` `_ZTT*` symbols exist in `symbols`; `867` interior `C2` refs (`_ZTT + 0x10`) pass opaque `void **` pointers.
- **Genuine `-O2` C++ idioms:** `0x756e30` (`INTERCEPT_ENGINE_STATE::eval_edges` intrusive `container_of`), `0x2d3d7a0` (GCC `ivopts`), `0x2adb130` (base-typed `custom_malloc(0x78)`), `0x17c4340` (`CA_STD::VECTOR<void *>` type erasure), `0x263c5a0` (GCC IPA-RA omitting unused `RDX` -> `extraout_RDX`), `0x9a2780` (`push rax` 8B slot for `bool[3]`), and packed bitfield multi-bit loads (`imposter_data->field_0x11c`, `header->field_0x13`).
- **`.text` alignment NOPs, embedded switch tables, `VFS_IMPL` `int3` traps & post-throw `jmp` tails:** Verified via `pyelftools` + `iced_x86` (`SHA256: 217e14350c26d5edfd4e4205516b3498e45e4b6c675923c0e0b0df7190fd8784`): alignment gaps use canonical x86-64 `0x90` and multi-byte `NOP` encodings (`66 90`, `0f 1f ...`); `EmpireFileInSection::read_type<double>` (`0x1cb9a70..0x1cb9ca0`) embeds two 12-entry 64-bit switch jump tables in `.text` (`0x1cb9ca0..0x1cb9d00`, `0x1cb9d00..0x1cb9d60`); `10` `VFS_IMPL` assert sites emit `0xCC` (`int3`) followed by debugger-resume cleanup continuations; and `52` sites emit unreachable `jmp` tails immediately after `call __cxa_throw`/`__cxa_rethrow`.
- **Third-party `zlib` opaque dummy `struct static_tree_desc_s { int dummy; }` (C ODR WONTFIX):** Verified via `pyelftools` `.debug_info` (`SHA256: 217e14350c26d5edfd4e4205516b3498e45e4b6c675923c0e0b0df7190fd8784`): `deflate.c` (CU 168, `DIE@0xe03a783`) emits a concrete `4`-byte placeholder `struct static_tree_desc_s { int dummy; };` (`is_declaration = 0`), whereas `trees.c` (CU 171, `DIE@0xe03cb16`) defines the `32`-byte 5-field layout. The 3 internal `zlib` globals (`0x04c03af0` `static_bl_desc`, `0x04c03b10` `static_d_desc`, `0x04c03b30` `static_l_desc`) intentionally remain `4` B vs `ELF st_size = 32` B rather than introducing ODR size/name heuristics into `intern_cu_type`.
