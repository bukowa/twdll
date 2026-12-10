# `attila_windows_32` Analysis, Compiler & Relocation Facts

- **Binary:** `attila_windows_32.dll` (`32,237,568` B, `ImageBase = 0x10000000`)
- **SHA256:** `8a40cbcff108e1cba14cc7eb6c7f4dfb054c7745b236d1bfc0fde5c85e2a353d` (`2026-04-02 UTC`)
- **Verification:** `pefile`, `iced-x86`, `./tools/check binaries`, `./tools/check analyze` (`10/10 PASS`), and `./tools/check extract` (`4/4 PASS`).
- **Reference:** Shares MSVC `14.21` x86 / `x86win.cspec` / `FS:[0]` SEH / `.reloc` `HIGHLOW` / Ghidra 12.2 mechanics documented in [../rome2_windows_32/analysis.md](../rome2_windows_32/analysis.md).

---

## 1. Verified Binary Facts

- **Toolchain:** MSVC Linker `14.21`, x86-32 `ILP32`, `/GR-`, `safe_seh_handler_count = 0`, `tls_callbacks = 0`, `delay_import_count = 0`.
- **`.reloc` (`HIGHLOW`):** `482,184` total (`37,052` unique `.rdata`/`.data -> .text` VAs; `2` targets `0x10001000`/`0x10001070` are embedded `.reloc` pointer-table slots in `.text`, leaving `37,050` non-slot code targets).
- **Exports (`59`):** `56` `libcurl` + `entry_point` + `2` `EMPIREUTILITY` tweakers (`58` executable roots).
- **RTTI:** `92` valid `CompleteObjectLocator`s (`321` `TypeDescriptor`s) — `<1%` of engine vtables.

---

## 2. Ghidra 12.2 Analysis & SQLite Extract Census

Verified against `SHA256: 8a40cbcff108e1cba14cc7eb6c7f4dfb054c7745b236d1bfc0fde5c85e2a353d` via `./tools/check analyze --report attila_windows_32` and `./tools/check extract --report attila_windows_32`:

- **Sections:** `9/9` exact (`0` exec mismatches, `2` Ghidra-only `Headers`/`tdb` blocks; `PeLoader` aligns to `SectionAlignment = 4096`).
- **Functions & `.text` Accounting (`28,240,896` B):** `119,040` RAM functions (`1,361` thunks, `0` null, `0` overlaps, `0` outside exec, `0` `RET imm16` conflicts, `0 / 37,050` missing `.rdata`/`.data -> .text` `.reloc` targets); `fn = 27,252,814` B (`96.50%`), `undef_pad_nop = 877,232` B (`3.11%`), `data_out = 83,282` B (`0.29%`), `insn_out = 9,090` B (`0.03%`), `undef_other = 18,478` B (`0.07%`).
- **SQLite KB (`439.62 MiB`):** `sections = 11`, `functions = 119,040`, `pseudocode = 119,040` (`ok = 119,040`, `err = 0`, `timeout = 0`), `symbols = 823,025`, `strings = 44,297`, `xrefs = 1,985,919`, `pe_imports = 682`, `pe_reloc_code_ptrs = 138,250`, `pe_function_exits = 119,040`.
- **Decompiler Profile:** `decompile_ms` `p50 = 4`, `p95 = 37`, `max = 149,864` (`0x100893c0`, `49,541` B straight-line `AUTO_CAMPAIGN_VARIABLE_TWEAKER` static initializer); `BADSPACEBASE = 5`, `Unable to merge symbol = 0`, `in_stack_ = 392`, `halt_baddata = 1` (`0x1136fda0`, `137` B UTF-8 encoder with upstream Ghidra negatively-biased 1-based `switch` jump-table truncation warning; real `case 1..4` branches decompile cleanly).
