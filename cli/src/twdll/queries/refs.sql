-- summary: Inbound callers and xrefs to a function or global VA
-- requires: xrefs, functions
-- param va int: Target virtual address (0x... hex or decimal)
-- example: -b attila_windows_32 @refs 0x10d70380

SELECT va(x.from_address) AS site_va, va(f.address) AS caller_va, f.name, f.byte_size, x.ref_type
FROM xrefs x
JOIN functions f ON f.address = x.from_function_address
WHERE x.to_address = :va
ORDER BY x.from_address;
