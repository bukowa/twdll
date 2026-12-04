# `tob_windows_32` Analysis, Compiler & Relocation Facts

- **Binary:** `tob_windows_32.dll` (`33,533,952` B, `ImageBase = 0x10000000`)
- **SHA256:** `89b7d958d2f8906d301b4be3cbe7b36fe7a544c90ce5c92c7fbaa319c1427a03` (`2023-07-04 UTC`)
- **Verification:** `pefile` (`./tools/check binaries --report`).
- **Reference:** Shares MSVC `14.21` x86 / `x86win.cspec` / `FS:[0]` SEH / `.reloc` `HIGHLOW` mechanics documented in [../rome2_windows_32/analysis.md](../rome2_windows_32/analysis.md).

---

## 1. Verified Binary Facts

- **Toolchain:** MSVC Linker `14.21`, x86-32 `ILP32`, `/GR-`, `safe_seh_handler_count = 0`, `tls_callbacks = 0`.
- **`.reloc` (`HIGHLOW`):** `491,367` total (`37,064` unique `.rdata`/`.data -> .text` VAs).
- **Exports (`379`):** `322` Wwise (`AK::*`) + `56` `libcurl` + `entry_point`.
- **RTTI:** `15` valid `CompleteObjectLocator`s (`253` `TypeDescriptor`s) — `<1%` of engine vtables.

---

## 2. To Settle

- **ASSUMPTION / To settle:** Measure default Ghidra function gap, recovered vtable count, calling-convention distribution, exit distribution, and decompiler warning breakdown on `tob_windows_32.dll` (`SHA256: 89b7d958d2f8906d301b4be3cbe7b36fe7a544c90ce5c92c7fbaa319c1427a03`) via `./tools/check analyze --report tob_windows_32` and `./tools/check extract`.
