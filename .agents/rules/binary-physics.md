---
trigger: always_on
---

# Warscape Binary Physics, ABI Reality & Pipeline Guardrails

Every rule below is 100% empirically verified against the retail Warscape binaries (`attila_linux_64`, `attila_windows_32`, `rome2_windows_32`, `tob_windows_32`). Never contradict these physical constraints or substitute string/demangling heuristics for exact binary/ABI keys.

## 1. Binary Matrix & Engine Divergence (Never Assume 1:1 Layout Parity)

- **`attila_linux_64` (`Attila` ELF64, ~2016 Linux port, GCC + Clang 3.4 `-O2`, `LP64`, `libstdc++`, 242.78 MB DWARF v4 across 469 CUs + unstripped `.symtab`, OpenGL/SDL2/POSIX):**
  - Serves strictly as a **semantic and topological dictionary** (class/method/field/enum names, string/constant anchors, callgraph topology, subsystem roles)—**never** as an arithmetic byte-offset or vtable-slot-index template for 32-bit Windows binaries.
- **`attila_windows_32` (`empire.retail.dll`, PE32, patched up to ~2024, MSVC x86 `/O2`, `ILP32`, Dinkumware STL, Win32/D3D11):**
  - Diverges from `attila_linux_64` in primitive/pointer widths (`void*` 4B vs 8B, `long` 4B vs 8B, `wchar_t` 2B UTF-16LE vs 4B UTF-32LE), `#ifdef _WIN32` struct members (`CRITICAL_SECTION` vs `pthread_mutex_t`, D3D11 vs OpenGL), vtable destructor slot count, and 2016->2024 patch changes.
- **`rome2_windows_32` (earlier Warscape branch + years of DLCs) & `tob_windows_32` (2018 post-Attila fork):**
  - Major subsystem, class, field-offset, allocation-size, and vtable-length divergences from Attila; classes and virtual methods may exist exclusively in `rome2` or exclusively in `tob`.
- **Sovereign Physical Truth:** Every 32-bit Windows target's function boundaries, `.rdata` vtables, `callee_pop_bytes`, allocation sizes, and `[ecx + off]` field accesses must come from **that specific PE32 binary's own machine code**.

## 2. `ELF64` (`attila_linux_64`) Verified Compiler & ABI Physics

- **Itanium `_ZTV*` Vtables (`11,857` symbols with `size >= 24`):**
  - Standard RTTI classes (`10,824`): `(offset_to_top == 0, _ZTI_ptr)` at `+0x0..+0x10`, primary `vptr` at `+0x10`.
  - Virtual-inheritance RTTI classes (`767`, including `549` templates): `vbase_offset`/`vcall_offset` words precede `(0, _ZTI_ptr)`, shifting primary `vptr` to `+0x18` (`(rtti_idx + 1) * 8`). Primary `vptr` always satisfies `word[-2] == 0`; secondary `vptr` always satisfies `word[-2] == offset_to_top < 0`.
  - Wwise `-fno-rtti` classes (`255` `CAk*` / `AK::*` classes, `29` with secondary vtables): `rtti_ptr == 0` on both primary and secondary headers.
  - `.bss` (`SHT_NOBITS`) copy-relocs (`11` `@@GLIBCXX` / `@@CXXABI` symbols): uninitialized in offline ELF; skip cleanly.
  - **Destructor Slot Asymmetry:** Itanium C++ ABI emits **2 vtable slots** (`D1Ev` complete + `D0Ev` deleting), whereas MSVC emits **1 slot** (`scalar deleting destructor`), shifting subsequent virtual slot indices between Linux and Windows.
- **SysV x86-64 ABI & `-O2` Guardrails (Never "Fix" With Decompiler Hacks):**
  - **`is_sret` vs Register Return:** Verify `is_sret` (`RDI` hidden return pointer) vs `<= 16B` eightbyte return (`RAX`/`RDX`/`XMM0`/`XMM1`) against physical `DW_AT_location` `param[0]` register witnesses (`RDI` vs `RSI`).
  - **Itanium Adjusting Thunks (`_ZThn*` / `_ZTvn*`):** Over half (`8,176 / 14,979`) are GCC `-O2` cloned method bodies operating on pre-shifted `Derived + N` pointers. Keep `this` typed as `void *` (never `Derived *`, never `setThunkedFunction`).
  - **Indirect Virtual Tail Jumps (`jmp [rax + off]`):** Never force `FlowOverride.CALL_RETURN` (risks truncating computed `switch` jump tables).
  - **Pass 4 Locals:** Inject non-overlapping negative stack offsets (`.eh_frame` CFA + `DW_AT_frame_base`) and inline `PRE` comments only. Never inject Ghidra `LocalVariableImpl` on physical CPU registers (no end-PC bound -> SSA merge failures and clobbered `RDI` `this`).
  - **Uninitialized `EXTERNAL` Block & IPC Cap:** Skip uninitialized `EXTERNAL` block stubs (`DecompileStatus.SKIPPED`, eliminating `halt_baddata` on `.plt` targets; retail Linux `.so` files are stripped). Keep `DecompileOptions.setMaxPayloadMBytes(512)` so large initializers/parsers never hit Ghidra's 50 MiB IPC cap.

## 3. `PE32` (`empire.retail.dll`) Verified Compiler & ABI Physics

- **Stripped Retail MSVC x86 (`/O2`, `/GR-`, `/Oy`, `image_base = 0x10000000`):**
  - No debug symbols, no `.pdata` unwind records, widespread frame-pointer omission (`/Oy`), and **MSVC RTTI (`/GR-`) disabled on ~99.8% of engine classes** (only `15 / 9,639` vtables in Rome II `empire.retail.dll` have `CompleteObjectLocator`s; PE exports are third-party `OC3Ent::Face` / `libcurl` + entry point). Never rely on Windows RTTI or PE exports to discover Warscape classes or vtables.
- **PE `.reloc` (`IMAGE_REL_BASED_HIGHLOW`) Is Ground Truth for Virtual Addresses:**
  - Every genuine 32-bit virtual address in `.rdata`/`.data`/`.text` carries a `HIGHLOW` base relocation. Default Ghidra auto-analysis misses `~22%` (`~18k / 81k`) of `.text` functions (virtual methods and callbacks referenced solely from `.rdata`/`.data` pointer tables); function and vtable discovery must be driven by `.reloc`.
- **x86 Calling Conventions & `RET imm16` Stack Purge:**
  - Mix of `__thiscall` (`ECX`, `~50%`), `__fastcall` (`ECX, EDX`, `~19%`), `__cdecl`/`__stdcall` (`<1%`), and `/O2` LTCG/custom leaf conventions (`~29%`). Machine `C2 imm16` (`RET imm16`) encodes exact `callee_pop_bytes` (`% 4 == 0`), providing a hard physical constraint on stack parameter byte widths.

## 4. Pipeline Conservation & Deterministic Verification

- **100% Conservation Principle:** Every extracted or mapped entity population must partition completely into `APPLIED | EXCLUDED_BY_ABI(reason) | DEFECT(reason)` with zero silent drops.
- **Deterministic Zero-Token Gates:** Verify code/schema changes via `./tools/check` (`ruff`, `basedpyright`, `import-linter`, `pytest`, `cargo clippy -D warnings`, `cargo test`) and whole-binary physics via `./tools/check analyze` and `./tools/check extract` (`0` violations).
