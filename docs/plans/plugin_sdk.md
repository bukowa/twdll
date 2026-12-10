# twdll Plugin SDK & Early-Boot Loader (Brainstorm Seed)

* **Status:** Shelved (post-extract brainstorm seed)
* **Date Consolidated:** 2026-12-02
* **Stage 3 Freeze Gate:** `src/`, `CMakeLists.txt`, root `tests/`, and LDoc `docs/` remain **frozen** until the `twdll` CLI reverse-engineering pipeline (`extract` / `derive`) finishes across all targets. This document is a loose, structured brainstorming seed—**not** a locked implementation spec—preserving verified constraints, blockers, architecture ideas, rejected paths, and hook candidates for when Stage 3 unfreezes.

---

## 1. Target Scope & Licensing Boundary

* **Targets:** 32-bit Windows Warscape *Total War* titles (`attila`, `rome2`, `tob`), all loading stripped retail `empire.retail.dll` (PE32, MSVC x86 `/O2`, `/GR-`) embedding Lua 5.1 statically without exported symbols.
* **Out of Scope:** Titles outside `attila`, `rome2`, and `tob`.
* **Licensing (`GPL-3.0`):** `GPL-3.0` covers `twdll_<game>.dll`, `winmm.dll`, and compiled native C/C++ plugin `.dll` binaries. Mod `.pack` archives, 3D assets, database tables, and Lua scripts calling `twdll.*` are exempt. Native DLLs are never loaded from `.pack` archives.
* **Sketch of Deployed Layout:**
  ```text
  <Game Root>/
  ├── Attila.exe / Rome2.exe / Thrones.exe
  ├── empire.retail.dll
  ├── winmm.dll                  # Optional early-boot proxy (wrapper thunks -> System32\winmm.dll)
  ├── twdll_<game>.dll           # Single per-process runtime owner (e.g., twdll_attila.dll)
  ├── twdll.log                  # Unified runtime + plugin diagnostic log
  ├── twdll/plugins/*.dll        # Third-party native plugins (pinned after metadata validation)
  └── data/*.pack                # Game & mod packs
  ```

---

## 2. Verified Warscape / Win32 Runtime Constraints & Existing Codebase Bugs

These are hard physical/codebase facts verified against the retail binaries and existing repository branches (`master`, `pr-7`, `origin/rome2-battlespacing`). Any Stage 3 design must respect them.

### Warscape & Win32 Runtime Physics
* **Strictly Sequential `lua_State` Lifecycle (Zero-State Gaps):** Warscape destroys each `lua_State` completely (`__gc` runs) before creating the next across `Frontend -> Campaign -> Battle -> Campaign -> Frontend`. Active state count drops to `0` on every mode transition, right while engine constructors (`WORLD`, `CAMPAIGN_MODEL`, `EMPIREBATTLE::MANAGER`), DLC checks, and battle setup run.
  * *Why naive refcounting fails:* `pr-7`'s `g_lua_state_count` refcounter tears down hooks, tweakers, and calls `MH_Uninitialize()` whenever the count hits `0`, unhooking singleton constructors mid-gap and wiping campaign settings (`SetReinforcementCap`, `tweakers`, `SetCustomBattleDefaultMap`) before battle or campaign reload.
  * *Codebase location note:* `MH_Uninitialize()` currently lives in `src/attila/campaign_hooks.cpp` (not `src/main.cpp`); `settlement_slots_hook` and `cai_hooks` also require `PROCESS` lifetime. `MH_Uninitialize()` must never be called from Lua `__gc`.
* **`winmm.dll` Proxy Forwarding & Loader-Lock Deferral:**
  * PE `.def` export forwarders (`name = System32\winmm.name`) are resolved directly by `ntdll.dll` and **bypass local proxy code entirely**.
  * *Required mechanism:* Explicit wrapper thunks forwarding calls to `System32\winmm.dll` via dynamic function pointers. Do zero hooks/IO inside `DllMain` (OS loader lock). Inside forwarded calls, check `GetModuleHandleA("empire.retail.dll")`: if not yet mapped, return `FALSE` from the `InitOnceExecuteOnce` callback so initialization retries instead of permanently locking out; once mapped, invoke `twdll_early_boot()`.
* **32-Bit Lua 5.1 ABI Mismatches:**
  * Attila's 32-bit `lua_pushnumber` takes `float` while `lua_tonumber` returns `double`; the host must normalize this via an explicit conversion thunk.
  * `l_tobool` currently performs raw `pState` struct-offset reads and should be replaced with a scanned `lua_toboolean` function pointer.
* **Exe-Relative Discovery, Pinning Order, and Zero-Execution Metadata Inspection:**
  * Mod managers often launch games with CWD outside the game root; plugin discovery must resolve `twdll/plugins/` relative to `GetModuleFileNameW(NULL, ...)`.
  * DLL pinning (`GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | ...)`) prevents Lua `_LOADLIB` `__gc` (`FreeLibrary`) from unmapping active detours/trampolines/buffers—but must happen **after** metadata validation and `twdll_on_load` succeed, otherwise rejected/conflicting DLLs cannot be unloaded.
  * Calling `LoadLibraryW` + `GetProcAddress` executes CRT startup and `DllMain`. If zero-execution pre-load conflict checking is desired, static metadata (`id`, per-game `target_game` bitmask, `requires`, `conflicts_with`) must live in a dedicated PE section/resource or sidecar manifest read without `LoadLibraryW` (noting that signature-scanned addresses can still only be checked at runtime).

### Existing Codebase Bugs & Gaps to Fix Before Reuse
* **Cross-Game Breakage & Missing Rome 2 Lua Pointers:**
  * `src/main.cpp` (compiled into `TWDLL_COMMON_SOURCES`) currently hardcodes `attila/security.h` (and any direct include of `src/attila/engine_detours.*` breaks `cmake -DTW_GAME=rome2`).
  * `src/rome2/lua_sigs.cpp` is missing 5 Lua pointers used by core initialization: `lua_pushboolean`, `lua_pushvalue`, `lua_getfield`, `lua_type`, `lua_settop`.
* **`OwnerRecord` & `-DTWDLL_NAMESPACE` Self-Contradiction:**
  * `src/common/runtime.h` / `runtime.cpp` (`OwnerRecord` via `Local\twdll.owner.<pid>`) existed on unmerged `pr-7` and does not exist on `master` yet (it is a **new** file, not a modification).
  * `CMakeLists.txt` encouraged `-DTWDLL_NAMESPACE` forks while `runtime_claim_owner()` refused any second module exporting `luaopen_twdll`, making two native mods mutually exclusive.
* **4 `signature_scanner` Bugs:**
  1. `size_t` underflow in `find_signature`.
  2. 1-byte out-of-bounds read in `FindString`.
  3. Missing `.reloc` validation in `FindPushRef`.
  4. Missing bounds and PE-section checks in `FindPrologue`.
* **Unsafe Existing Scan/Patch Patterns:**
  * Unbounded/unaligned scans (`SetEncyclopediaUrl` scanning the whole image byte-by-byte; `origin/rome2-battlespacing` scanning `0x800` bytes of `.text` unaligned for `0x3F333333`).
  * Unverified `<5B` short-function overwrites (`origin/rome2-battlespacing` writing 7 bytes over a 4-byte getter without checking trailing `CC`/`90` padding). Functions `<5B` cannot use `MinHook` and require explicit byte patches with trailing padding verification.
  * Manual `? ?` signature wildcards (`src/attila/game_sigs.cpp`) degrade specificity and still break when another plugin patches inside the scan window.
* **C vs. C++ Game Headers & CMake Test Config:**
  * `src/attila/tw_types.h` and `game_api.h` use C++ templates/namespaces and will not compile as C99/C11; optional game headers (`include/twdll/<game>/types.h`, `funcs.h`) must either be pure C (`extern "C"`, prefixed structs) or explicitly C++ companion headers.
  * `CMakeLists.txt` currently lacks `CMAKE_C_STANDARD 11`, `enable_testing()`, and a configured `tests/` CTest target.

### Milestone 0 `[PENDING CLI RE]` Prerequisites
Before Stage 3 C++ implementation can lock hook sites, `twdll` CLI (`extract` / `derive` / `query`) must verify for each target:
1. Engine `lua_State` factory hook address and calling convention (for auto-injecting `twdll` and plugins into every new script state without editing `.pack` scripts).
2. Deterministic `Frontend` / `Campaign` / `Battle` mode transition boundaries (if campaign/battle-scoped lifetimes are kept).
3. Exact `winmm.dll` post-loader-lock trigger point once `empire.retail.dll` is mapped.

---

## 3. v2 RFC & Interface-Driven Brainstorm Ideas

### Core Packaging & Pure-C ABI (`include/twdll/sdk.h`)
* **Shared Static Core + 3 Thin Per-Game DLLs:** Compile shared runtime mechanics once as a static library and emit thin per-game DLLs (`twdll_attila.dll`, `twdll_rome2.dll`, `twdll_tob.dll`) via CMake compile definitions. Avoids runtime game-dispatch overhead and cross-game signature leaks while keeping **one** plugin ABI.
* **Single Pure-C (`C99`/`C11`), `.lib`-Free ABI (`sqlite3ext.h` Style):**
  * Host binds a flat `twdll_api_t` function-pointer table into each plugin on load (zero `.lib` link dependency, zero CRT/STL sharing across DLLs).
  * Multi-game plugins opt into 1, 2, or all 3 titles via a `target_game` bitmask + `twdll_get_game()`.
  * Pass an explicit `twdll_plugin_t` owner handle as the first argument to mutating calls (`twdll_patch_apply(plugin, ...)`, `twdll_patch_update`, etc.) so ownership validation is enforceable.
  * Specify explicit 32-bit calling conventions (`__cdecl` / `__stdcall`), thread-safety rules, a `boot_mode` signal (`EARLY_PROXY` vs. `LATE_LOADLIB`, plus optional plugin boot-phase declarations like `EARLY_STRICT` vs. `LATE_COMPATIBLE` to fail fast in late boot), and structured error retrieval (not just returning `NULL`).
  * Expose standard Lua 5.1 pointers (with normalized `lua_pushnumber` float thunk and scanned `lua_toboolean`), collision-checked `twdll_register_module` / `twdll_extend_metatable`, shared singletons & pre-scanned symbols (`twdll_get_symbol` to avoid duplicating ~0.9 s scans), and `twdll_log`.
* **Coordinate vs. Stay Out of the Way:** Centralize hooking/byte ownership, scanning, Lua ABI normalization, shared symbols, and conflict reporting in the host; leave detour bodies (`__fastcall`, `__declspec(naked)` inline `__asm`), dynamic byte assembly (`B8 <imm32> 90`), direct Lua 5.1 calls, and optional `types.h`/`funcs.h` usage as raw C/C++ in plugins. (An audit of `src/attila/*`, `pr-7`, and `origin/rome2-battlespacing` cataloged 31 concrete modding patterns across code/memory patching, function/mid-function/vtable hooking, engine/Lua invocation, and compatibility/failure modes.)

### Interface-Driven Boundaries
* **`GameHost` Interface + Offline 32-Bit Lifecycle Test Host:**
  * Abstract game-specific hooks/lifecycles behind `GameHost`. In production, `attila`, `rome2`, and `tob` implement `GameHost`.
  * For offline CI without retail binaries, a minimal **4th `GameHost` implementation** (`twdll_test_host.exe` + mock 32-bit `empire.retail.dll` embedding Lua 5.1 via `BUILD_TESTING_LUA`) validates genuine x86 PE32 physics: `winmm.dll` early proxy vs. `package.loadlib` late boot, loader-lock deferral, DLL pinning, x86 detours, sequential zero-state gaps, scope rollbacks, and multi-plugin conflict scenarios.
* **Swappable Hooking Backend & Central Ledger:**
  * *Hooking:* Per-address hook dispatcher table behind a swappable hooking backend (selected in Stage A), supporting independent `PROCESS` / `CAMPAIGN` / `BATTLE` / `LUA_STATE` hook lifetimes without breaking `orig` pointers when middle hooks unhook. *(Note: see Open Questions below regarding the review tension with exclusive hook ownership and 2-tier vs. 4-tier lifetimes.)*
  * *Byte-Range Ledger:* Exclusive `[start, end)` byte-range ownership for patches and mid-function hooks; atomic pre-verification across multi-site patches (e.g., `AllowGiftRegion`); same-owner runtime updates (`twdll_patch_update` for `SetReinforcementCap`, `SetCustomBattleDefaultMap`, `rome2-battlespacing`); trailing `CC`/`90` padding checks for `<5B` targets; `VirtualProtect` + `FlushInstructionCache`.
  * *Clean Scanning:* Ledger-backed original-byte reconstruction during signature scans so plugin load order never breaks another plugin's scan without copying `.text`. *(Note: see Open Questions below regarding the review tension with stateless scanning.)*
* **Swappable `ConflictSink`:**
  * Decouple pre-commit rejections (range overlap, missing padding, duplicate Lua globals/metatables, missing `requires`, `conflicts_with`) and runtime degraded-state warnings from presentation.
  * V1 sinks: `twdll.log` + Lua `GetConflicts()` (exact RVA, expected vs. actual hex bytes, conflicting plugin IDs); optional Win32 alert or V2 UI later without touching core logic.

### Two-Stage Research Intake Mandate (For Future `/swarm`)
1. **Stage A — Pre-`/swarm` Shared Context Base:**
   * Bounded external research comparing native extenders and 32-bit x86 hooking backends (`sqlite3ext.h`, `MinHook` vs. alternatives, ASI Loader / Doorstop, SKSE/F4SE, RED4ext) strictly against 32-bit x86 MSVC PE32, zero-`.lib`, pure-C ABI, and independent per-hook lifetime criteria; lock **one** hooking backend and compiler toolchain.
   * Pre-built compiling 32-bit skeleton (compiler, pre-wired libraries, `GameHost` test-host harness) + curated context notes from `src/` and `attila_linux_64` lifecycle topology.
2. **Stage B — Bounded `/swarm` Execution:**
   * Works strictly against the Stage A context base to deliver: (1) complete `include/twdll/sdk.h` C ABI draft, (2) `GameHost` / `ConflictSink` / hooking-backend specs isolating `[PENDING CLI RE]` Milestone 0 hooks, and (3) 32-bit lifecycle test host assertion matrix.

---

## 4. Explicitly Rejected Paths

Consolidated from the 22/26 review blockers and the v2 RFC—do not re-propose these without a strong new reason:

* **LIFO Hook Chaining Over `MinHook`:** `MinHook` rejects duplicate hooks (`MH_ERROR_ALREADY_CREATED`), and chaining unstructured `__declspec(naked)` / `__fastcall` detours in LIFO order without a shared calling/register contract causes silent register corruption and stack imbalance.
* **Uncoordinated Raw `VirtualProtect`, Competing `MinHook` Instances, & `-DTWDLL_NAMESPACE` Forks:** Breaks load-order-independent scanning, silently overwrites patches, duplicates ~0.9 s scans, and contradicts single-owner `OwnerRecord`.
* **Multiplayer Sync Hashes Without Network Transport (`TWDLL_MP_SYNC` / `GetSyncHash()`):** Warscape has no native lobby packet protocol for third-party DLLs to negotiate hashes, and vanilla Lua never queries `GetSyncHash()`. Reverse-engineering proprietary netcode is out of scope for V1; leave file parity to mod managers.
* **`SuspendThread` World Stops:** Suspending engine threads across Win32 introduces severe deadlock hazards. Use `VirtualProtect` + write + `FlushInstructionCache` on the main thread.
* **Single Universal Runtime-Fingerprinting DLL (`twdll.dll`):** Rejected in favor of shared static core + 3 thin per-game DLLs (`twdll_attila.dll`, `twdll_rome2.dll`, `twdll_tob.dll`) to avoid runtime dispatch overhead and cross-game signature leaks.
* **Full 64-Bit Pseudocode Simulation:** `attila_linux_64` has incompatible pointer widths, SysV ABI, 2016–2024 patch divergence, and no `rome2`/`tob` equivalents. Use 64-bit pseudocode for transition topology only; run execution tests as real 32-bit x86 binaries.
* **Heavy C++ OOP/CRTP Plugin ABI (`sdk.hpp` / `class : tw::Plugin` / Template Detours):** Breaks `__declspec(naked)` inline-assembly stubs, adds boilerplate, and couples plugins to MSVC/CRT versions.
* **Runtime Disassembly in the Game Process (`twdll.dump.json`):** Retail 32-bit `empire.retail.dll` is stripped; symbol lookup and offline analysis belong in the Python `twdll` CLI SQLite knowledge base.
* **V1 DX11 / Dear ImGui Overlay (`twdll_ui_api_t`), `settings_manager.cpp`, & TOML Config:** Deferred past V1 to avoid UI/parser coupling in the low-level loader.
* **Non-C/C++ FFI Bindings in V1:** Out of scope for V1 (pure C99/C11 ABI usable from C and C++ only).
* **Other Pruned V1 Complexity:** Cooperative multi-writer byte patches (`patch_bytes_cooperative`, $O(N^2)$ coupling), semver DAG dependency solvers (exact plugin IDs `requires`/`conflicts_with` suffice), speculative custom C++ engine event detour (`twdll_emit_event` when Warscape already has Lua `events`), raw memory writes from Lua, loading DLLs from `.pack` archives, full gameplay/rendering/AI/D3D11 simulation in the test host, and unbounded `/swarm` surveys of 64-bit/.NET mod loaders.

---

## 5. Salvaged Battle Message Reporter Hook Candidates (Brainstorm Seed)

> **Brainstorm Candidates Only — Unverified on PE32:** Salvaged from `docs/re/attila_linux_64/battle_message_reporter.md` (§7). All addresses, struct fields, and listener counts below come from 64-bit `attila_linux_64` and **require 32-bit PE32 address, layout, and calling-convention verification** via `twdll extract`/`derive` before any implementation.

Good candidates for early performance plugins or built-in optimizations once the SDK exists:

1. **Strategy A — Zero-Allocation Stack Buffer Hook for `notify_listeners`:**
   * *64-bit reference target:* `0x68ea30` (`BATTLE_SAFER_REPORTER<ENTITY_HIT_MESSAGE>::notify_listeners`).
   * *Idea:* Replace dynamic list allocation with an inline stack snapshot (`std::array<SAFER_LISTENER<ENTITY_HIT_MESSAGE>*, 8>`), iterate `m_listeners` (`head` -> `fake_node`), call `notify(*msg)` on listeners where `immediate_notify()` is true, and push `*msg` to `m_postponed_messages` if any deferred listener exists.
   * *Expected gain:* Eliminates 100% of `custom_malloc` / `custom_free` calls in the collision loop.
2. **Strategy B — Static Immediate-Listener Bypass (Direct-to-Postponed):**
   * *Observation:* Only `FAUNA_CIVILIAN_MANAGER` has `immediate_notify() == true`.
   * *Idea:* When `FAUNA_CIVILIAN_MANAGER` has no active civilians (`m_groups.empty() && m_shelters.empty()`), all 6 listeners are guaranteed deferred—bypass Phase 1 listener iteration completely and `push_back(*msg)` directly into `m_postponed_messages`.
3. **Strategy C — Short-Circuit `BATTLE_EDITOR_SCRIPT_INTERFACE::notify`:**
   * *64-bit reference target:* `0xcc6760` (`BATTLE_EDITOR_SCRIPT_INTERFACE::notify`).
   * *Idea:* Check `if (this->m_command_event_handler.empty()) return;` at function entry.
   * *Expected gain:* Eliminates all `CA::String` dynamic allocations and queue manipulations across hit events.
4. **Strategy D — Cache-Friendly Inverted Loop in Phase 2 (`issue_postponed_messages`):**
   * *64-bit reference target:* `0x68e960` (`issue_postponed_messages`).
   * *Idea:* Return early if `m_postponed_messages.empty()`. Collect the 5 deferred listeners once into a flat stack array (`SAFER_LISTENER<ENTITY_HIT_MESSAGE>* deferred[8]`), then iterate each deferred listener over `m_postponed_messages` contiguously and clear `m_postponed_messages`.
   * *Expected gain:* Replaces `O(N * M)` linked-list pointer chases with sequential array streaming for better L1 cache utilization and fewer branch mispredictions.

---

## 6. Open Brainstorming Questions (To Resolve When Stage 3 Unfreezes)

1. **Exclusive Hook Ownership vs. Per-Address Dispatcher Table:** The review (`ACT-05`) recommended strict exclusive hook ownership (`TWDLL_ERR_CONFLICT`, forcing plugins to coordinate via Lua/C APIs), whereas the v2 RFC proposed a per-address hook dispatcher table with independent lifetimes. Which complexity/flexibility trade-off do we actually want in V1?
2. **2-Tier (`PROCESS` + `LUA_STATE`) vs. 4-Tier (`CAMPAIGN` + `BATTLE`) Lifetimes:** The review (`ACT-09`) flagged that quickloads can bypass Frontend (leaking `CAMPAIGN` state) and automated byte rollbacks leave dangling handles in plugins. Should V1 stick to `PROCESS` + `LUA_STATE` only, or can Milestone 0 RE find deterministic campaign/battle reset hooks that handle quickload cleanly?
3. **Stateless Scanning vs. Ledger-Backed Clean-Byte Reconstruction:** The review (`ACT-06`) argued core scans run at boot before plugins patch and cached symbols cover most lookups; the v2 RFC kept clean-byte reconstruction for load-order-independent dynamic plugin scans. Is clean-byte reconstruction worth the complexity, or is boot-order discipline + symbol caching enough?
4. **Zero-Execution Pre-Load Metadata Format:** If we want conflict/compatibility checks before `LoadLibraryW` runs CRT startup and `DllMain`, should static metadata live in a dedicated PE section/resource inside the plugin DLL or in a sidecar manifest file?
5. **V1 `ConflictSink` UX:** Log-only (`twdll.log`), `twdll.log` + Lua `GetConflicts()` (v2 RFC), or also an optional suppressible Win32 startup alert (disabled under automated test runs)?
6. **Hooking Backend Selection (Stage A):** Stick with `MinHook` (32-bit x86) or adopt an alternative backend that better supports per-address dispatch/unhooking?
7. **Optional Per-Game Headers (`include/twdll/<game>/types.h`, `funcs.h`):** Maintain pure-C definitions (matching `sdk.h`) or explicitly ship them as C++ companion headers generated/derived from the `twdll` CLI SQLite knowledge base?
8. **Concrete Milestone 0 Hook Sites:** What are the exact PE32 addresses/signatures for the `lua_State` factory, mode transitions, and `winmm.dll` post-loader-lock trigger across `attila`, `rome2`, and `tob` once `twdll extract` / `derive` finish?
