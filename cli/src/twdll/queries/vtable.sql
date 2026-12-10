-- summary: DWARF virtual methods and vtable slot layout
-- binary: attila_linux_64
-- requires: dwarf_types, dwarf_vtable_entries
-- param class: Exact C++ qualified class name (e.g. EMPIREUTILITY::EVENT)
-- example: @vtable EMPIREUTILITY::EVENT

SELECT v.slot_index, va(v.target_address) AS fn_va, v.is_pure_virtual, v.method_name
FROM dwarf_types t
JOIN dwarf_vtable_entries v ON v.class_type_id = t.type_id
WHERE t.qualified_name = :class AND t.is_declaration = 0
ORDER BY v.slot_index;
