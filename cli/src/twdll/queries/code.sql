-- summary: Bounded numbered lines of decompiled pseudocode for a function VA
-- requires: functions, pseudocode
-- param va int: Function entry VA (0x... hex or decimal)
-- param start int = 1: First 1-based line number (inclusive)
-- param end int = 120: Last 1-based line number (inclusive)
-- example: -b attila_windows_32 @code 0x10d70380 1 80

SELECT va(f.address) AS va, f.name, p.status, p.line_count,
       slice_lines(p.c_code, :start, :end) AS code
FROM functions f
JOIN pseudocode p ON p.function_address = f.address
WHERE f.address = :va;
