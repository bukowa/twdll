-- summary: Full DWARF class/struct layout including inherited fields
-- binary: attila_linux_64
-- requires: dwarf_types, dwarf_members, dwarf_inheritance
-- param class: Exact C++ qualified class/struct name (e.g. UIDLL::UIComponent)
-- example: @layout UIDLL::UIComponent

WITH RECURSIVE hierarchy(type_id, owner_name, base_offset, depth) AS (
  SELECT type_id, qualified_name, 0, 0
  FROM dwarf_types
  WHERE qualified_name = :class AND is_declaration = 0
  UNION ALL
  SELECT i.base_type_id, bt.qualified_name, h.base_offset + i.byte_offset, h.depth + 1
  FROM hierarchy h
  JOIN dwarf_inheritance i ON i.derived_type_id = h.type_id
  JOIN dwarf_types bt ON bt.type_id = i.base_type_id
  WHERE h.depth < 8
)
SELECT va(h.base_offset + m.byte_offset) AS off, m.byte_size, h.owner_name, m.name,
       mt.qualified_name AS member_type
FROM hierarchy h
JOIN dwarf_members m ON m.parent_type_id = h.type_id
LEFT JOIN dwarf_types mt ON mt.type_id = m.member_type_id
ORDER BY h.base_offset + m.byte_offset, m.ordinal;
