-- summary: Case-insensitive context grep across decompiled pseudocode
-- requires: functions, pseudocode
-- param needle: Substring to search in pseudocode.c_code
-- param context int = 2: Context lines around each match
-- example: -b attila_windows_32 @code_grep 0x5010

SELECT va(f.address) AS va, f.name, grep_lines(p.c_code, :needle, :context) AS hit
FROM pseudocode p
JOIN functions f ON f.address = p.function_address
WHERE p.status = 'ok' AND instr(lower(p.c_code), lower(:needle)) > 0
ORDER BY f.address;
