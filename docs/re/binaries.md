# Staged Warscape Binaries Baseline (`SHA256`, Headers, Sections, Relocations & RTTI)

- **Verification:** Measured directly from `.twdll/init/binaries/*` via `./tools/check binaries --report` (`pefile` + `pyelftools`, `0` diffs against baseline census).
- **Per-Binary Analysis Facts:** [attila_linux_64/analysis.md](attila_linux_64/analysis.md), [rome2_windows_32/analysis.md](rome2_windows_32/analysis.md), [attila_windows_32/analysis.md](attila_windows_32/analysis.md), [tob_windows_32/analysis.md](tob_windows_32/analysis.md).

---

## 1. 4-Binary Master Baseline

| Property | `rome2_windows_32.dll` | `attila_windows_32.dll` | `tob_windows_32.dll` | `attila_linux_64` |
| :--- | :--- | :--- | :--- | :--- |
| **Exact Size** | `28,708,352` B (`27.38` MiB) | `32,237,568` B (`30.74` MiB) | `33,533,952` B (`31.98` MiB) | `758,951,919` B (`723.79` MiB) |
| **`SHA256`** | `07cb2215b80591224a5f8889963344d560492f09c4d22696c988b957ca49b2b7` | `8a40cbcff108e1cba14cc7eb6c7f4dfb054c7745b236d1bfc0fde5c85e2a353d` | `89b7d958d2f8906d301b4be3cbe7b36fe7a544c90ce5c92c7fbaa319c1427a03` | `217e14350c26d5edfd4e4205516b3498e45e4b6c675923c0e0b0df7190fd8784` |
| **Format / Machine** | PE32 (`0x14c`, i386) | PE32 (`0x14c`, i386) | PE32 (`0x14c`, i386) | ELF64 (`0x3e`, x86-64) |
| **Build Date (UTC)** | `2026-04-02 07:52:33` | `2026-04-02 07:15:18` | `2023-07-04 20:09:43` | ~2016 Linux port (DWARF v4, 469 CUs) |
| **Toolchain** | MSVC Linker `14.21` | MSVC Linker `14.21` | MSVC Linker `14.21` | GCC `4.8.1`/`4.8.2`/`4.6.3` + Clang `3.4.2` |
| **Original PDB / Debug** | `D:\rome2\rome2\curator\rome2\binaries\empire.retail.pdb` | `D:\SilverPrjcts\attila\attila\curator\rome2\binaries\empire.retail.pdb` | `s:\branches\attila\vikings_curator\rome2\binaries\empire.retail.pdb` | Embedded `.debug_*` (`528.5` MiB) |
| **`ImageBase` / `EntryPoint`** | `0x10000000` / `0x116ab443` | `0x10000000` / `0x119eb2d3` | `0x10000000` / `0x11a7d010` | `0x400000` / `0x4e38f4` |
| **Sections** | 8 (`.text`, `.rdata`, `.data`, `.msvcjmc`, `_RDATA`, `.fptable`, `.rsrc`, `.reloc`) | 9 (+ `.rodata`) | 7 (no `.msvcjmc`, no `.fptable`) | 41 ELF sections |
| **Exports** | `522` (`463` FaceFX, `56` `libcurl`, `entry_point`, `2` mod_options) | `59` (`56` `libcurl`, `entry_point`, `2` `EMPIREUTILITY` tweakers) | `379` (`56` `libcurl`, `322` Wwise `AK::*`, `entry_point`) | `.symtab`: `313,972` syms (`179,883` defined exec `STT_FUNC`) |
| **Key Imports** | `WINMM.dll` (`11`), `clockwork.Release.x86.dll` (`99`), `binkw32.dll` (`11`), no `steam_api.dll` | `WINMM.dll` (`11`), `clockwork.Release.x86.dll` (`99`), `steam_api.dll` (`8`), no `binkw32.dll` | `WINMM.dll` (`11`), `steam_api.dll` (`16`), `gdiplus.dll` (`41`), no `clockwork`/`binkw32` | 17 `.so` (`DT_NEEDED`: `SDL2`, `GL`, `steam_api`, `openal`, `curl-gnutls`, `stdc++`) |
| **`.reloc` (`HIGHLOW`)** | `492,991` (`39,301` unique `.rdata`/`.data -> .text` VAs) | `482,184` (`37,052` unique `.rdata`/`.data -> .text` VAs) | `491,367` (`37,064` unique `.rdata`/`.data -> .text` VAs) | Static non-PIE at `0x400000` |
| **RTTI / `_ZTV*`** | `267` `TypeDescriptor`s, `92` valid COLs / vtables | `321` `TypeDescriptor`s, `92` valid COLs / vtables | `253` `TypeDescriptor`s, `15` valid COLs / vtables | `11,857` `_ZTV*` (`11,846` readable `>=24B`, `11` `.bss`) |

---

## 2. Per-Binary Section & Relocation Details

### 2.1 `rome2_windows_32.dll`
- **LoadConfig:** `size=164`, `security_cookie_va=0x11a4e344`, `safe_seh_handler_count=0`, `tls_callbacks=0`.
- **Sections:**

| Name | RVA | VA | Virtual Size | Raw Size | Perms |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `.text` | `0x1000` | `0x10001000` | `24,591,748` | `24,591,872` | `RX` |
| `.rdata` | `0x1775000` | `0x11775000` | `2,224,010` | `2,224,128` | `R` |
| `.data` | `0x1994000` | `0x11994000` | `42,632,780` | `781,312` | `RW` |
| `.msvcjmc` | `0x423d000` | `0x1423d000` | `55,774` | `55,808` | `RW` |
| `_RDATA` | `0x424b000` | `0x1424b000` | `9,736` | `10,240` | `R` |
| `.fptable` | `0x424e000` | `0x1424e000` | `128` | `512` | `RW` |
| `.rsrc` | `0x424f000` | `0x1424f000` | `1,400` | `1,536` | `R` |
| `.reloc` | `0x4250000` | `0x14250000` | `1,041,832` | `1,041,920` | `R` |

- **Non-middleware Exports (3):** `entry_point`, `need_to_show_mod_options_notification`, `set_or_get_mod_options`.
- **`.reloc` Matrix (`492,991` `HIGHLOW`):** `.text->.rdata` (`168,318`), `.text->.data` (`141,662`), `.rdata->.text` (`135,031`), `.text->.text` (`28,881`), `.data->.rdata` (`9,050`), `.rdata->.rdata` (`5,548`), `.text->.msvcjmc` (`3,139`), `.data->.text` (`888`), `.rdata->.data` (`254`), `.text->_RDATA` (`122`), `.data->.data` (`65`), `.text->.fptable` (`24`), `.text-><outside>` (`9`).

### 2.2 `attila_windows_32.dll`
- **LoadConfig:** `size=164`, `security_cookie_va=0x11dae4f4`, `safe_seh_handler_count=0`, `tls_callbacks=0`.
- **Sections:**

| Name | RVA | VA | Virtual Size | Raw Size | Perms |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `.text` | `0x1000` | `0x10001000` | `28,240,728` | `28,240,896` | `RX` |
| `.rdata` | `0x1af0000` | `0x11af0000` | `2,292,362` | `2,292,736` | `R` |
| `.data` | `0x1d20000` | `0x11d20000` | `14,074,708` | `606,208` | `RW` |
| `.msvcjmc` | `0x2a8d000` | `0x12a8d000` | `55,774` | `55,808` | `RW` |
| `_RDATA` | `0x2a9b000` | `0x12a9b000` | `9,736` | `10,240` | `R` |
| `.fptable` | `0x2a9e000` | `0x12a9e000` | `128` | `512` | `RW` |
| `.rodata` | `0x2a9f000` | `0x12a9f000` | `2,336` | `2,560` | `R` |
| `.rsrc` | `0x2aa0000` | `0x12aa0000` | `1,400` | `1,536` | `R` |
| `.reloc` | `0x2aa1000` | `0x12aa1000` | `1,025,852` | `1,026,048` | `R` |

- **Non-middleware Exports (3):** `entry_point`, `?force_steam_controller@EMPIREUTILITY@@3V?$TWEAKER@_N@UTILITYDLL@@A`, `?test_steam_controller@EMPIREUTILITY@@3V?$TWEAKER@_N@UTILITYDLL@@A`.
- **`.reloc` Matrix (`482,184` `HIGHLOW`):** `.text->.rdata` (`159,370`), `.rdata->.text` (`137,259`), `.text->.data` (`131,031`), `.text->.text` (`35,428`), `.data->.rdata` (`8,463`), `.rdata->.rdata` (`5,570`), `.text->.msvcjmc` (`3,137`), `.data->.text` (`993`), `.text->.rodata` (`449`), `.rdata->.data` (`256`), `.text->_RDATA` (`122`), `.data->.data` (`73`), `.text->.fptable` (`24`), `.text-><outside>` (`9`).

### 2.3 `tob_windows_32.dll`
- **LoadConfig:** `size=164`, `security_cookie_va=0x11eec634`, `safe_seh_handler_count=0`, `tls_callbacks=0`.
- **Sections:**

| Name | RVA | VA | Virtual Size | Raw Size | Perms |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `.text` | `0x1000` | `0x10001000` | `29,358,636` | `29,359,104` | `RX` |
| `.rdata` | `0x1c01000` | `0x11c01000` | `2,487,380` | `2,487,808` | `R` |
| `.data` | `0x1e61000` | `0x11e61000` | `7,986,036` | `625,152` | `RW` |
| `_RDATA` | `0x25ff000` | `0x125ff000` | `9,736` | `10,240` | `R` |
| `.rodata` | `0x2602000` | `0x12602000` | `2,336` | `2,560` | `R` |
| `.rsrc` | `0x2603000` | `0x12603000` | `1,440` | `1,536` | `R` |
| `.reloc` | `0x2604000` | `0x12604000` | `1,046,288` | `1,046,528` | `R` |

- **`.reloc` Matrix (`491,367` `HIGHLOW`):** `.text->.rdata` (`166,836`), `.rdata->.text` (`142,215`), `.text->.data` (`124,179`), `.text->.text` (`36,122`), `.data->.rdata` (`10,987`), `.rdata->.rdata` (`8,917`), `.data->.text` (`1,326`), `.text->.rodata` (`449`), `.text->_RDATA` (`122`), `.data->.data` (`107`), `.rdata->.data` (`99`), `.text-><outside>` (`8`).

### 2.4 `attila_linux_64`
- **Key Sections (of 41):** `.plt` (`0x4088e0`, `6,944` B), `.text` (`0x40a400`, `53,972,656` B), `.rodata` (`0x37832c0`, `5,533,280` B), `.eh_frame` (`0x3e110a8`, `6,026,228` B), `.gcc_except_table` (`0x43d049c`, `6,369,888` B), `.data.rel.ro` (`0x4be4820`, `45,568` B), `.data` (`0x4bf0da0`, `110,112` B), `.bss` (`0x4c0bbc0`, `6,754,104` B, `SHT_NOBITS`), `.symtab` (`7,535,328` B), `.strtab` (`23,909,191` B), `.debug_info` (`254,570,813` B), `.debug_str` (`129,864,511` B), `.debug_loc` (`90,092,858` B), `.debug_ranges` (`31,606,704` B), `.debug_line` (`22,338,721` B).
- **`.comment` Compilers:** `GCC 4.8.1` (`steamrt2`), `GCC 4.8.2`, `GCC 4.6.3`, `Ubuntu clang 3.4.2`.
- **`DT_NEEDED` (17):** `libcurl-gnutls.so.4`, `libpthread.so.0`, `libdl.so.2`, `libsteam_api.so`, `libGLU.so.1`, `libGL.so.1`, `libX11.so.6`, `libXxf86vm.so.1`, `libXrandr.so.2`, `libXi.so.6`, `libSDL2-2.0.so.0`, `libuuid.so.1`, `libopenal.so.1`, `libstdc++.so.6`, `libm.so.6`, `libgcc_s.so.1`, `libc.so.6`.
- **`.symtab` Stats:** `313,972` total symbols, `179,883` defined exec `STT_FUNC` (`st_size > 0`; `167,413` unique VAs), `438` undefined symbols, `11,857` `_ZTV*` (`11,846` readable `>=24B`, `11` `.bss`), `15,160` `_ZTh*`/`_ZTv*` thunks.

---

## 3. Engine Divergence & Sovereign Physical Truth

- **`attila_linux_64`** (`LP64`, `libstdc++`, OpenGL/SDL2/POSIX, ~2016 port) is strictly a **semantic and topological dictionary** (class/method/field/enum names, string/constant anchors, callgraph topology)—never an arithmetic byte-offset or vtable-slot-index template for 32-bit Windows targets.
- **`attila_windows_32.dll`** (`ILP32`, Dinkumware STL, Win32/D3D11, 2026 build) differs in pointer/`long`/`wchar_t` widths (`4B`/`4B`/`2B` vs `8B`/`8B`/`4B`), `#ifdef _WIN32` members (`CRITICAL_SECTION` vs `pthread_mutex_t`), 1-slot vs 2-slot virtual destructors, and 2016->2026 patches.
- **`rome2_windows_32.dll`** (earlier branch + DLCs) and **`tob_windows_32.dll`** (post-Attila fork) have major subsystem, class, field-offset, allocation-size, and vtable-length divergences. Every PE32 binary's boundaries, vtables, `callee_pop_bytes`, and `[ecx + off]` offsets must come from its own machine code.

---

## 4. Unified `SHA256` Drift & Re-Verification Protocol

When `./tools/check binaries` detects a `SHA256` mismatch against `BINARY_SPECS[binary].expected_sha256`:
1. Run `./tools/check binaries --report` to emit the new deterministic header, section, export, import, `.reloc`, and RTTI summary.
2. Update `expected_sha256` in `cli/src/twdll/domain.py` and update this file (`docs/re/binaries.md`).
3. Rebuild `./twdll analyze <binary>` -> `./tools/check analyze <binary>` and `./twdll extract --force <binary>` -> `./tools/check extract <binary>` (`0` violations).
4. Mark any VA-specific claims in `docs/re/<binary>/<topic>.md` or `docs/plans/*.md` carrying the old `SHA256` as `ASSUMPTION / To settle` until re-verified against the updated `.sqlite`.

## 5. Per-Binary RE Note Header Convention

Every subsystem fact sheet under `docs/re/<binary>/<topic>.md` starts with:
- `Binary:` `<binary>` (`attila_linux_64` | `attila_windows_32` | `rome2_windows_32` | `tob_windows_32`)
- `SHA256:` `<64-hex-digest>`
- `Verification:` exact tool / SQLite DB / binary inspection method
- `Reference:` `../attila_linux_64/<topic>.md` (required on 32-bit notes when an ELF64 anchor exists)
