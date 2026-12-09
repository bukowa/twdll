-- summary: String substring -> xrefs -> callers + PE machine return cleanup
-- requires: strings, xrefs, functions, pe_function_exits
-- param needle: Case-sensitive substring to match in strings.value
-- example: -b attila_windows_32 @str_refs scripting.lua

SELECT va(s.address) AS str_va, va(f.address) AS caller_va, f.name, f.byte_size,
       pe_ret_kind(e.callee_pop_bytes, e.has_ret_zero, e.has_ret_imm16) AS ret_kind,
       f.calling_convention AS ghidra_cc
FROM strings s
JOIN xrefs x ON x.to_address = s.address
JOIN functions f ON f.address = x.from_function_address
LEFT JOIN pe_function_exits e ON e.function_address = f.address
WHERE instr(s.value, :needle) > 0
ORDER BY s.address, f.address;
