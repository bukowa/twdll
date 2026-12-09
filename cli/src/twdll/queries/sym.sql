-- summary: Search functions by case-insensitive name substring
-- requires: functions
-- param needle: Substring to match in functions.name
-- example: -b attila_linux_64 @sym MESSAGE_REPORTER

SELECT va(address) AS va, byte_size, name, calling_convention, signature
FROM functions
WHERE instr(lower(name), lower(:needle)) > 0
ORDER BY address;
