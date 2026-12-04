# `attila_windows_32` Analysis, Compiler & Relocation Facts

- **Binary:** `attila_windows_32.dll` (`32,237,568` B, `ImageBase = 0x10000000`)
- **SHA256:** `8a40cbcff108e1cba14cc7eb6c7f4dfb054c7745b236d1bfc0fde5c85e2a353d` (`2026-04-02 UTC`)
- **Verification:** `pefile` (`./tools/check binaries --report`).
- **Reference:** Shares MSVC `14.21` x86 / `x86win.cspec` / `FS:[0]` SEH / `.reloc` `HIGHLOW` mechanics documented in [../rome2_windows_32/analysis.md](../rome2_windows_32/analysis.md).

---

## 1. Verified Binary Facts

- **Toolchain:** MSVC Linker `14.21`, x86-32 `ILP32`, `/GR-`, `safe_seh_handler_count = 0`, `tls_callbacks = 0`.
- **`.reloc` (`HIGHLOW`):** `482,184` total (`37,052` unique `.rdata`/`.data -> .text` VAs).
- **Exports (`59`):** `56` `libcurl` + `entry_point` + `2` `EMPIREUTILITY` tweakers.
- **RTTI:** `92` valid `CompleteObjectLocator`s (`321` `TypeDescriptor`s) — `<1%` of engine vtables.

---

## 2. To Settle

- **ASSUMPTION / To settle:** Measure default Ghidra function gap, recovered vtable count, calling-convention distribution, exit distribution, and decompiler warning breakdown on `attila_windows_32.dll` (`SHA256: 8a40cbcff108e1cba14cc7eb6c7f4dfb054c7745b236d1bfc0fde5c85e2a353d`) via `./tools/check analyze --report attila_windows_32` and `./tools/check extract`.
