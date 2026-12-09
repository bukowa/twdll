-- summary: Direct DWARF struct/class members (non-inherited)
-- binary: attila_linux_64
-- requires: dwarf_types, dwarf_members
-- param class: Exact C++ qualified class/struct name (e.g. CA::String)
-- example: @members CA::String

SELECT m.ordinal, va(m.byte_offset) AS off, m.byte_size, m.name, mt.qualified_name AS member_type
FROM dwarf_types t
JOIN dwarf_members m ON m.parent_type_id = t.type_id
LEFT JOIN dwarf_types mt ON mt.type_id = m.member_type_id
WHERE t.qualified_name = :class AND t.is_declaration = 0
ORDER BY m.ordinal;
