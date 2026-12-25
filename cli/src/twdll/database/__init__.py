"""Centralized SQLite database access package for twdll.

By architectural contract (enforced via import-linter), this is the ONLY package
in twdll allowed to import `sqlite3`.
"""

from __future__ import annotations

from twdll.database.readonly import (
    execute_readonly_sql,
    grep_lines,
    inspect_readonly_schema,
    pe_ret_kind,
    read_extract_db_summary,
    readonly_uri,
    slice_lines,
    va,
)
from twdll.database.staging import (
    CORE_EXTRACT_DDL,
    CORE_EXTRACT_INDEXES_DDL,
    DWARF_EXTRACT_DDL,
    PE_EXTRACT_DDL,
    ExtractStagingWriter,
    cleanup_extract_staging_db,
    common_decompile_errors,
    count_function_dwarf_overlap,
    finalize_extract_staging_db,
    init_extract_staging_db,
    is_extract_db_complete,
    list_sqlite_tables,
    load_dwarf_concrete_functions,
    load_dwarf_function_signatures,
    load_dwarf_globals,
    load_dwarf_locals_and_inlines,
    load_dwarf_secondary_vtables,
    load_dwarf_struct_layouts,
    load_dwarf_type_shells,
    load_dwarf_vtable_function_signatures,
    read_extract_db_meta,
    read_extract_db_provenance,
)

__all__ = [
    "CORE_EXTRACT_DDL",
    "CORE_EXTRACT_INDEXES_DDL",
    "DWARF_EXTRACT_DDL",
    "PE_EXTRACT_DDL",
    "ExtractStagingWriter",
    "cleanup_extract_staging_db",
    "common_decompile_errors",
    "count_function_dwarf_overlap",
    "execute_readonly_sql",
    "finalize_extract_staging_db",
    "grep_lines",
    "init_extract_staging_db",
    "inspect_readonly_schema",
    "is_extract_db_complete",
    "list_sqlite_tables",
    "load_dwarf_concrete_functions",
    "load_dwarf_function_signatures",
    "load_dwarf_globals",
    "load_dwarf_locals_and_inlines",
    "load_dwarf_secondary_vtables",
    "load_dwarf_struct_layouts",
    "load_dwarf_type_shells",
    "load_dwarf_vtable_function_signatures",
    "pe_ret_kind",
    "read_extract_db_meta",
    "read_extract_db_provenance",
    "read_extract_db_summary",
    "readonly_uri",
    "slice_lines",
    "va",
]
