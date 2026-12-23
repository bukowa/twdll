# `tob_windows_32` Analysis, Compiler & Relocation Facts

- **Binary:** `tob_windows_32.dll` (`33,533,952` B, `ImageBase = 0x10000000`)
- **SHA256:** `89b7d958d2f8906d301b4be3cbe7b36fe7a544c90ce5c92c7fbaa319c1427a03` (`2023-07-04 UTC`)
- **Verification:** `pefile`, `iced-x86`, `./tools/check binaries`, `./tools/check analyze` (`10/10 PASS`), and `./tools/check extract` (`6/6 PASS`).
- **Reference:** Shares MSVC `14.21` x86 / `x86win.cspec` / `FS:[0]` SEH / `.reloc` `HIGHLOW` / Ghidra 12.2 mechanics documented in [../rome2_windows_32/analysis.md](../rome2_windows_32/analysis.md).

---

## 1. Verified Binary Facts

- **Toolchain:** MSVC Linker `14.21`, x86-32 `ILP32`, `/GR-`, `safe_seh_handler_count = 0`, `tls_callbacks = 0`, `delay_import_count = 0`.
- **`.reloc` (`HIGHLOW`):** `491,367` total (`37,064` unique `.rdata`/`.data -> .text` VAs; `37,062` excluding embedded `.reloc` pointer-table slots in `.text`).
- **Exports (`379`):** `322` Wwise (`AK::*`) + `56` `libcurl` + `entry_point` (`352` executable roots).
- **RTTI:** `15` valid `CompleteObjectLocator`s (`253` `TypeDescriptor`s) — `<1%` of engine vtables.

---

## 2. Ghidra 12.2 Analysis & SQLite Extract Census

Verified against `SHA256: 89b7d958d2f8906d301b4be3cbe7b36fe7a544c90ce5c92c7fbaa319c1427a03` via `./tools/check analyze --report tob_windows_32` and `./tools/check extract --report tob_windows_32`:

- **Sections:** `7/7` exact (`0` exec mismatches, `2` Ghidra-only `Headers`/`tdb` blocks; `PeLoader` aligns to `SectionAlignment = 4096`).
- **Functions & `.text` Accounting (`29,359,104` B):** `121,459` RAM functions (`1,375` thunks, `0` null, `0` overlaps, `0` outside exec, `0` `RET imm16` conflicts, `0 / 37,062` missing `.rdata`/`.data -> .text` `.reloc` targets); `fn = 28,324,015` B (`96.47%`), `undef_pad_nop = 909,072` B (`3.10%`), `data_out = 91,706` B (`0.31%`), `insn_out = 709` B (`0.00%`), `undef_other = 33,602` B (`0.11%`).
- **SQLite KB (`469.30 MiB`):** `sections = 9`, `functions = 121,459`, `pseudocode = 121,459` (`ok = 121,459`, `err = 0`, `timeout = 0`), `symbols = 844,458`, `strings = 49,272`, `xrefs = 2,043,126`, `pe_imports = 504`, `pe_reloc_code_ptrs = 143,539`, `pe_function_exits = 121,459`.
- **Decompiler Profile:** `decompile_ms` `p50 = 5`, `p95 = 67`, `max = 231,577` (`0x100a9cf0`, `49,560` B straight-line `AUTO_CAMPAIGN_VARIABLE_TWEAKER` static initializer); `BADSPACEBASE = 27`, `Unable to merge symbol = 0`, `in_stack_ = 976`, `halt_baddata = 1` (`0x11349a80`, `137` B UTF-8 encoder with upstream Ghidra negatively-biased 1-based `switch` jump-table truncation warning; real `case 1..4` branches decompile cleanly).
- **Stored Signatures (`pe32_signatures`):** `104,468` functions carry a convention and parameters, proven by their own machine code, the decompiled callee and the cleanup of their callers. `16,991` stay `unknown`, because nothing proves what they receive; they get `0.3%` of the direct calls. How the arguments are found, how far to trust them and the known limits: [`docs/plans/windows-kb.md`](../../plans/windows-kb.md).
