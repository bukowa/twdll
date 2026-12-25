"""Centralized SQLite database access layer for twdll.

By architectural contract (enforced via import-linter), this is the ONLY module
in twdll allowed to import `sqlite3`.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Sequence
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Final, Self

from twdll.database.readonly import readonly_uri
from twdll.domain import (
    Address,
    BinaryArch,
    BinarySpec,
    DwarfEnumeratorRow,
    DwarfFunctionRow,
    DwarfGlobalRow,
    DwarfInheritanceRow,
    DwarfInlineRow,
    DwarfMemberRow,
    DwarfParameterRow,
    DwarfSecondaryVtableRow,
    DwarfTypeRow,
    DwarfVariableRow,
    DwarfVtableEntryRow,
    ExtractMeta,
    FunctionRow,
    PeFunctionExitRow,
    PeImportRow,
    PeRelocCodePtrRow,
    PseudocodeRow,
    SectionRow,
    StringRow,
    SymbolRow,
    XrefRow,
    parse_utc_timestamp,
)

CORE_EXTRACT_DDL: Final[str] = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS sections (
    section_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    start_address INTEGER NOT NULL,
    end_address INTEGER NOT NULL,
    byte_size INTEGER NOT NULL CHECK (byte_size >= 0),
    is_read INTEGER NOT NULL CHECK (is_read IN (0, 1)),
    is_write INTEGER NOT NULL CHECK (is_write IN (0, 1)),
    is_exec INTEGER NOT NULL CHECK (is_exec IN (0, 1)),
    is_initialized INTEGER NOT NULL CHECK (is_initialized IN (0, 1)),
    CHECK (end_address >= start_address)
) STRICT;

CREATE TABLE IF NOT EXISTS functions (
    address INTEGER PRIMARY KEY,
    end_address INTEGER NOT NULL,
    byte_size INTEGER NOT NULL CHECK (byte_size >= 0),
    name TEXT NOT NULL,
    namespace TEXT NOT NULL,
    signature TEXT NOT NULL,
    calling_convention TEXT NOT NULL,
    is_thunk INTEGER NOT NULL CHECK (is_thunk IN (0, 1)),
    thunk_target_address INTEGER
        REFERENCES functions (address),
    is_noreturn INTEGER NOT NULL CHECK (is_noreturn IN (0, 1)),
    is_variadic INTEGER NOT NULL CHECK (is_variadic IN (0, 1)),
    is_default_name INTEGER NOT NULL CHECK (is_default_name IN (0, 1)),
    CHECK (end_address >= address)
) STRICT;

CREATE TABLE IF NOT EXISTS pseudocode (
    function_address INTEGER PRIMARY KEY
        REFERENCES functions (address),
    status TEXT NOT NULL CHECK (status IN ('ok', 'timeout', 'error', 'skipped')),
    c_code TEXT,
    error_message TEXT,
    line_count INTEGER NOT NULL CHECK (line_count >= 0),
    decompile_ms INTEGER NOT NULL CHECK (decompile_ms >= 0)
) STRICT;

CREATE TABLE IF NOT EXISTS symbols (
    symbol_id INTEGER PRIMARY KEY,
    address INTEGER,
    name TEXT NOT NULL,
    namespace TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('function', 'data', 'label', 'external')),
    is_primary INTEGER NOT NULL CHECK (is_primary IN (0, 1)),
    is_external INTEGER NOT NULL CHECK (is_external IN (0, 1)),
    external_library TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS strings (
    address INTEGER PRIMARY KEY,
    value TEXT NOT NULL,
    encoding TEXT NOT NULL CHECK (
        encoding IN ('ascii', 'utf8', 'utf16le', 'utf32le', 'unknown')
    ),
    byte_length INTEGER NOT NULL CHECK (byte_length >= 0),
    section_name TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS xrefs (
    from_address INTEGER NOT NULL,
    to_address INTEGER NOT NULL,
    ref_type TEXT NOT NULL CHECK (
        ref_type IN ('call', 'jump', 'data_read', 'data_write', 'data_offset', 'other')
    ),
    from_function_address INTEGER
        REFERENCES functions (address),
    PRIMARY KEY (from_address, to_address, ref_type)
) STRICT;
"""

CORE_EXTRACT_INDEXES_DDL: Final[str] = """
CREATE INDEX IF NOT EXISTS idx_functions_name
    ON functions (name);
CREATE INDEX IF NOT EXISTS idx_pseudocode_status
    ON pseudocode (status);
CREATE INDEX IF NOT EXISTS idx_symbols_address
    ON symbols (address);
CREATE INDEX IF NOT EXISTS idx_symbols_name
    ON symbols (name);
CREATE INDEX IF NOT EXISTS idx_xrefs_to_address
    ON xrefs (to_address, ref_type);
CREATE INDEX IF NOT EXISTS idx_xrefs_from_function
    ON xrefs (from_function_address, ref_type);
"""

DWARF_EXTRACT_DDL: Final[str] = """
CREATE TABLE IF NOT EXISTS dwarf_units (
    unit_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    comp_dir TEXT NOT NULL,
    producer TEXT NOT NULL,
    language INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS dwarf_types (
    type_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (
        kind IN (
            'primitive', 'struct', 'class', 'union', 'enum',
            'typedef', 'pointer', 'reference', 'rvalue_reference',
            'const', 'volatile', 'array', 'subroutine', 'ptr_to_member'
        )
    ),
    qualified_name TEXT NOT NULL,
    byte_size INTEGER CHECK (byte_size IS NULL OR byte_size >= 0),
    target_type_id INTEGER
        REFERENCES dwarf_types (type_id),
    array_count INTEGER CHECK (array_count IS NULL OR array_count >= 0),
    containing_type_id INTEGER
        REFERENCES dwarf_types (type_id),
    vtable_symbol TEXT,
    vtable_address INTEGER,
    is_declaration INTEGER NOT NULL DEFAULT 0 CHECK (is_declaration IN (0, 1)),
    is_non_trivial_for_calls INTEGER NOT NULL DEFAULT 0 CHECK (
        is_non_trivial_for_calls IN (0, 1)
    ),
    is_stl_stub INTEGER NOT NULL DEFAULT 0 CHECK (is_stl_stub IN (0, 1)),
    is_referenced INTEGER NOT NULL DEFAULT 0 CHECK (is_referenced IN (0, 1)),
    abi_class TEXT CHECK (
        abi_class IS NULL
        OR abi_class IN (
            'no_class', 'int', 'sse', 'int,int', 'sse,sse', 'sse,int', 'int,sse', 'memory'
        )
    )
) STRICT;
CREATE INDEX IF NOT EXISTS idx_dwarf_types_qualified_name
    ON dwarf_types (qualified_name);

CREATE TABLE IF NOT EXISTS dwarf_members (
    member_id INTEGER PRIMARY KEY,
    parent_type_id INTEGER NOT NULL
        REFERENCES dwarf_types (type_id),
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    name TEXT NOT NULL,
    member_type_id INTEGER NOT NULL
        REFERENCES dwarf_types (type_id),
    byte_offset INTEGER NOT NULL CHECK (byte_offset >= 0),
    byte_size INTEGER NOT NULL CHECK (byte_size >= 0),
    bit_offset INTEGER,
    bit_size INTEGER,
    is_artificial INTEGER NOT NULL DEFAULT 0 CHECK (is_artificial IN (0, 1)),
    is_flattened_base_member INTEGER NOT NULL DEFAULT 0 CHECK (
        is_flattened_base_member IN (0, 1)
    ),
    is_layout_conflict INTEGER NOT NULL DEFAULT 0 CHECK (is_layout_conflict IN (0, 1))
) STRICT;
CREATE INDEX IF NOT EXISTS idx_dwarf_members_parent
    ON dwarf_members (parent_type_id, ordinal);

CREATE TABLE IF NOT EXISTS dwarf_inheritance (
    inheritance_id INTEGER PRIMARY KEY,
    derived_type_id INTEGER NOT NULL
        REFERENCES dwarf_types (type_id),
    base_type_id INTEGER NOT NULL
        REFERENCES dwarf_types (type_id),
    byte_offset INTEGER,
    vbase_vtable_offset INTEGER,
    is_virtual INTEGER NOT NULL DEFAULT 0 CHECK (is_virtual IN (0, 1)),
    is_empty_base INTEGER NOT NULL DEFAULT 0 CHECK (is_empty_base IN (0, 1)),
    has_tail_padding_overlap INTEGER NOT NULL DEFAULT 0 CHECK (
        has_tail_padding_overlap IN (0, 1)
    )
) STRICT;
CREATE INDEX IF NOT EXISTS idx_dwarf_inheritance_derived
    ON dwarf_inheritance (derived_type_id);

CREATE TABLE IF NOT EXISTS dwarf_vtable_entries (
    class_type_id INTEGER NOT NULL
        REFERENCES dwarf_types (type_id),
    slot_index INTEGER NOT NULL CHECK (slot_index >= 0),
    method_name TEXT NOT NULL,
    linkage_name TEXT,
    function_id INTEGER
        REFERENCES dwarf_functions (function_id),
    target_address INTEGER,
    is_pure_virtual INTEGER NOT NULL DEFAULT 0 CHECK (is_pure_virtual IN (0, 1)),
    PRIMARY KEY (class_type_id, slot_index)
) STRICT;

CREATE TABLE IF NOT EXISTS dwarf_secondary_vtables (
    class_type_id INTEGER NOT NULL
        REFERENCES dwarf_types (type_id),
    vtable_address INTEGER NOT NULL,
    offset_to_top INTEGER NOT NULL,
    slot_index INTEGER NOT NULL CHECK (slot_index >= 0),
    target_address INTEGER NOT NULL,
    PRIMARY KEY (class_type_id, vtable_address, slot_index)
) STRICT;

CREATE TABLE IF NOT EXISTS dwarf_enumerators (
    enum_type_id INTEGER NOT NULL
        REFERENCES dwarf_types (type_id),
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    name TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (enum_type_id, ordinal)
) STRICT;

CREATE TABLE IF NOT EXISTS dwarf_functions (
    function_id INTEGER PRIMARY KEY,
    unit_id INTEGER NOT NULL
        REFERENCES dwarf_units (unit_id),
    address INTEGER,
    byte_size INTEGER CHECK (byte_size IS NULL OR byte_size >= 0),
    linkage_name TEXT,
    qualified_name TEXT NOT NULL,
    containing_type_id INTEGER
        REFERENCES dwarf_types (type_id),
    return_type_id INTEGER
        REFERENCES dwarf_types (type_id),
    vtable_slot_index INTEGER CHECK (vtable_slot_index IS NULL OR vtable_slot_index >= 0),
    virtuality INTEGER NOT NULL DEFAULT 0 CHECK (virtuality IN (0, 1, 2)),
    is_inline INTEGER NOT NULL DEFAULT 0 CHECK (is_inline IN (0, 1)),
    is_declaration INTEGER NOT NULL DEFAULT 0 CHECK (is_declaration IN (0, 1)),
    is_variadic INTEGER NOT NULL DEFAULT 0 CHECK (is_variadic IN (0, 1)),
    has_object_pointer INTEGER NOT NULL DEFAULT 0 CHECK (has_object_pointer IN (0, 1)),
    is_sret INTEGER NOT NULL DEFAULT 0 CHECK (is_sret IN (0, 1)),
    decl_file TEXT,
    decl_line INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_dwarf_functions_address
    ON dwarf_functions (address);
CREATE INDEX IF NOT EXISTS idx_dwarf_functions_linkage_name
    ON dwarf_functions (linkage_name);

CREATE TABLE IF NOT EXISTS dwarf_parameters (
    function_id INTEGER NOT NULL
        REFERENCES dwarf_functions (function_id),
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    name TEXT,
    type_id INTEGER NOT NULL
        REFERENCES dwarf_types (type_id),
    is_artificial INTEGER NOT NULL DEFAULT 0 CHECK (is_artificial IN (0, 1)),
    is_object_pointer INTEGER NOT NULL DEFAULT 0 CHECK (is_object_pointer IN (0, 1)),
    storage_kind TEXT NOT NULL CHECK (
        storage_kind IN ('none', 'register', 'stack', 'constant')
    ),
    dwarf_reg INTEGER,
    reg_name TEXT,
    stack_offset INTEGER,
    PRIMARY KEY (function_id, ordinal)
) STRICT;

CREATE TABLE IF NOT EXISTS dwarf_variables (
    variable_id INTEGER PRIMARY KEY,
    function_id INTEGER NOT NULL
        REFERENCES dwarf_functions (function_id),
    name TEXT NOT NULL,
    type_id INTEGER NOT NULL
        REFERENCES dwarf_types (type_id),
    range_index INTEGER NOT NULL DEFAULT 0 CHECK (range_index >= 0),
    start_address INTEGER NOT NULL,
    end_address INTEGER NOT NULL,
    first_use_offset INTEGER NOT NULL,
    storage_kind TEXT NOT NULL CHECK (
        storage_kind IN ('none', 'register', 'stack', 'constant')
    ),
    reg_name TEXT,
    stack_offset INTEGER,
    const_value INTEGER,
    CHECK (end_address >= start_address)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_dwarf_variables_function
    ON dwarf_variables (function_id);

CREATE TABLE IF NOT EXISTS dwarf_inlines (
    inline_id INTEGER PRIMARY KEY,
    caller_function_id INTEGER NOT NULL
        REFERENCES dwarf_functions (function_id),
    callee_function_id INTEGER
        REFERENCES dwarf_functions (function_id),
    callee_name TEXT NOT NULL,
    start_address INTEGER NOT NULL,
    end_address INTEGER NOT NULL,
    call_file TEXT,
    call_line INTEGER,
    CHECK (end_address >= start_address)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_dwarf_inlines_caller
    ON dwarf_inlines (caller_function_id);
CREATE INDEX IF NOT EXISTS idx_dwarf_inlines_start_address
    ON dwarf_inlines (start_address);

CREATE TABLE IF NOT EXISTS dwarf_globals (
    global_id INTEGER PRIMARY KEY,
    unit_id INTEGER NOT NULL
        REFERENCES dwarf_units (unit_id),
    address INTEGER NOT NULL UNIQUE,
    linkage_name TEXT,
    qualified_name TEXT NOT NULL,
    type_id INTEGER NOT NULL
        REFERENCES dwarf_types (type_id),
    byte_size INTEGER CHECK (byte_size IS NULL OR byte_size >= 0),
    is_static_member INTEGER NOT NULL DEFAULT 0 CHECK (is_static_member IN (0, 1))
) STRICT;
"""

PE_EXTRACT_DDL: Final[str] = """
CREATE TABLE IF NOT EXISTS pe_imports (
    iat_slot_address INTEGER PRIMARY KEY,
    dll_name TEXT NOT NULL,
    import_name TEXT,
    ordinal INTEGER CHECK (ordinal IS NULL OR ordinal >= 0),
    CHECK (import_name IS NOT NULL OR ordinal IS NOT NULL)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_pe_imports_dll_name
    ON pe_imports (dll_name, import_name);

CREATE TABLE IF NOT EXISTS pe_function_exits (
    function_address INTEGER PRIMARY KEY
        REFERENCES functions (address),
    ret_count INTEGER NOT NULL CHECK (ret_count >= 0),
    callee_pop_bytes INTEGER CHECK (callee_pop_bytes IS NULL OR callee_pop_bytes >= 0),
    has_ret_zero INTEGER NOT NULL CHECK (has_ret_zero IN (0, 1)),
    has_ret_imm16 INTEGER NOT NULL CHECK (has_ret_imm16 IN (0, 1)),
    has_tail_jump INTEGER NOT NULL CHECK (has_tail_jump IN (0, 1)),
    has_int3_or_ud2 INTEGER NOT NULL CHECK (has_int3_or_ud2 IN (0, 1))
) STRICT;

CREATE TABLE IF NOT EXISTS pe_reloc_code_ptrs (
    slot_address INTEGER PRIMARY KEY,
    target_address INTEGER NOT NULL,
    source_section TEXT NOT NULL,
    target_function_address INTEGER
        REFERENCES functions (address)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_pe_reloc_code_ptrs_target
    ON pe_reloc_code_ptrs (target_address);
CREATE INDEX IF NOT EXISTS idx_pe_reloc_code_ptrs_target_fn
    ON pe_reloc_code_ptrs (target_function_address);
"""


def _unlink_staging_files(staging_path: Path) -> None:
    for candidate in (
        staging_path,
        Path(f"{staging_path}-wal"),
        Path(f"{staging_path}-shm"),
    ):
        candidate.unlink(missing_ok=True)


def cleanup_extract_staging_db(staging_path: Path) -> None:
    """Remove `.sqlite.staging` and its `-wal`/`-shm` sidecars if present."""
    _unlink_staging_files(staging_path)


def init_extract_staging_db(staging_path: Path, *, spec: BinarySpec) -> None:
    """Create a fresh `.sqlite.staging` database initialized for `spec`."""
    _unlink_staging_files(staging_path)
    staging_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(staging_path)) as conn:
        conn.execute("PRAGMA page_size = 8192")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.executescript(CORE_EXTRACT_DDL)
        if spec.has_dwarf:
            conn.executescript(DWARF_EXTRACT_DDL)
        if spec.arch == BinaryArch.PE32:
            conn.executescript(PE_EXTRACT_DDL)
        conn.commit()


class ExtractStagingWriter:
    """Opaque batch writer keeping one SQLite connection open for staging commits."""

    def __init__(self, staging_path: Path) -> None:
        self._staging_path = staging_path
        self._conn: sqlite3.Connection | None = None

    def __enter__(self) -> Self:
        conn = sqlite3.connect(self._staging_path)
        conn.execute("PRAGMA synchronous = NORMAL")
        self._conn = conn
        return self

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            msg = "ExtractStagingWriter must be entered as a context manager"
            raise RuntimeError(msg)
        return self._conn

    def insert_sections_batch(self, rows: Sequence[SectionRow]) -> None:
        if not rows:
            return
        conn = self._require_conn()
        with conn:
            conn.executemany(
                "INSERT INTO sections "
                "(name, start_address, end_address, byte_size, is_read, is_write, is_exec, "
                "is_initialized) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        r.name,
                        int(r.start_address),
                        int(r.end_address),
                        r.byte_size,
                        int(r.is_read),
                        int(r.is_write),
                        int(r.is_exec),
                        int(r.is_initialized),
                    )
                    for r in rows
                ],
            )

    def insert_functions_batch(self, rows: Sequence[FunctionRow]) -> None:
        if not rows:
            return
        conn = self._require_conn()
        with conn:
            conn.executemany(
                "INSERT OR REPLACE INTO functions "
                "(address, end_address, byte_size, name, namespace, signature, "
                "calling_convention, is_thunk, thunk_target_address, is_noreturn, is_variadic, "
                "is_default_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        int(r.address),
                        int(r.end_address),
                        r.byte_size,
                        r.name,
                        r.namespace,
                        r.signature,
                        r.calling_convention,
                        int(r.is_thunk),
                        int(r.thunk_target_address) if r.thunk_target_address is not None else None,
                        int(r.is_noreturn),
                        int(r.is_variadic),
                        int(r.is_default_name),
                    )
                    for r in rows
                ],
            )

    def insert_pseudocode_batch(self, rows: Sequence[PseudocodeRow]) -> None:
        if not rows:
            return
        conn = self._require_conn()
        with conn:
            conn.executemany(
                "INSERT OR REPLACE INTO pseudocode "
                "(function_address, status, c_code, error_message, line_count, decompile_ms) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        int(r.function_address),
                        r.status.value,
                        r.c_code,
                        r.error_message,
                        r.line_count,
                        r.decompile_ms,
                    )
                    for r in rows
                ],
            )

    def insert_symbols_batch(self, rows: Sequence[SymbolRow]) -> None:
        if not rows:
            return
        conn = self._require_conn()
        with conn:
            conn.executemany(
                "INSERT INTO symbols "
                "(address, name, namespace, kind, is_primary, is_external, external_library) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        int(r.address) if r.address is not None else None,
                        r.name,
                        r.namespace,
                        r.kind.value,
                        int(r.is_primary),
                        int(r.is_external),
                        r.external_library,
                    )
                    for r in rows
                ],
            )

    def insert_strings_batch(self, rows: Sequence[StringRow]) -> None:
        if not rows:
            return
        conn = self._require_conn()
        with conn:
            conn.executemany(
                "INSERT OR REPLACE INTO strings "
                "(address, value, encoding, byte_length, section_name) VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        int(r.address),
                        r.value,
                        r.encoding.value,
                        r.byte_length,
                        r.section_name,
                    )
                    for r in rows
                ],
            )

    def insert_xrefs_batch(self, rows: Sequence[XrefRow]) -> None:
        if not rows:
            return
        conn = self._require_conn()
        with conn:
            conn.executemany(
                "INSERT OR IGNORE INTO xrefs "
                "(from_address, to_address, ref_type, from_function_address) VALUES (?, ?, ?, ?)",
                [
                    (
                        int(r.from_address),
                        int(r.to_address),
                        r.ref_type.value,
                        int(r.from_function_address)
                        if r.from_function_address is not None
                        else None,
                    )
                    for r in rows
                ],
            )

    def insert_pe_imports_batch(self, rows: Sequence[PeImportRow]) -> None:
        if not rows:
            return
        conn = self._require_conn()
        with conn:
            conn.executemany(
                "INSERT OR REPLACE INTO pe_imports "
                "(iat_slot_address, dll_name, import_name, ordinal) VALUES (?, ?, ?, ?)",
                [
                    (
                        int(r.iat_slot_address),
                        r.dll_name,
                        r.import_name,
                        r.ordinal,
                    )
                    for r in rows
                ],
            )

    def insert_pe_function_exits_batch(self, rows: Sequence[PeFunctionExitRow]) -> None:
        if not rows:
            return
        conn = self._require_conn()
        with conn:
            conn.executemany(
                "INSERT OR REPLACE INTO pe_function_exits "
                "(function_address, ret_count, callee_pop_bytes, has_ret_zero, "
                "has_ret_imm16, has_tail_jump, has_int3_or_ud2) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        int(r.function_address),
                        r.ret_count,
                        r.callee_pop_bytes,
                        int(r.has_ret_zero),
                        int(r.has_ret_imm16),
                        int(r.has_tail_jump),
                        int(r.has_int3_or_ud2),
                    )
                    for r in rows
                ],
            )

    def insert_pe_reloc_code_ptrs_batch(self, rows: Sequence[PeRelocCodePtrRow]) -> None:
        if not rows:
            return
        conn = self._require_conn()
        with conn:
            conn.executemany(
                "INSERT OR REPLACE INTO pe_reloc_code_ptrs "
                "(slot_address, target_address, source_section, target_function_address) "
                "VALUES (?, ?, ?, ?)",
                [
                    (
                        int(r.slot_address),
                        int(r.target_address),
                        r.source_section,
                        int(r.target_function_address)
                        if r.target_function_address is not None
                        else None,
                    )
                    for r in rows
                ],
            )

    def load_function_addresses(self, *, order_by_size_desc: bool = False) -> tuple[Address, ...]:
        conn = self._require_conn()
        order = "byte_size DESC, address ASC" if order_by_size_desc else "address"
        rows = conn.execute(f"SELECT address FROM functions ORDER BY {order}").fetchall()
        return tuple(Address(int(str(row[0]))) for row in rows)


def count_function_dwarf_overlap(
    staging_path: Path,
    ghidra_addresses: Iterable[Address],
) -> int:
    """Return count of `ghidra_addresses` matching non-declaration `dwarf_functions.address`."""
    with closing(sqlite3.connect(staging_path)) as conn:
        dwarf_addrs = {
            int(str(row[0]))
            for row in conn.execute(
                "SELECT address FROM dwarf_functions "
                "WHERE address IS NOT NULL AND is_declaration = 0"
            ).fetchall()
        }
    return sum(1 for addr in ghidra_addresses if int(addr) in dwarf_addrs)


def _verify_foreign_keys(conn: sqlite3.Connection, staging_path: Path) -> None:
    sample = conn.execute("PRAGMA foreign_key_check").fetchmany(5)
    if sample:
        msg = f"SQLite foreign_key_check failed for {staging_path}: {sample!r}"
        raise RuntimeError(msg)


def common_decompile_errors(staging_path: Path, limit: int = 3) -> list[tuple[int, str]]:
    """Return the most frequent reasons why functions have no text, each with its count."""
    with closing(sqlite3.connect(staging_path)) as conn:
        return conn.execute(
            "SELECT COUNT(*), error_message FROM pseudocode WHERE status IN ('timeout', 'error') "
            "GROUP BY error_message ORDER BY COUNT(*) DESC LIMIT ?",
            (limit,),
        ).fetchall()


def finalize_extract_staging_db(
    staging_path: Path,
    final_path: Path,
    *,
    meta: ExtractMeta,
) -> None:
    """Write metadata, verify FKs, build secondary indexes, checkpoint WAL, and promote."""
    final_path.parent.mkdir(parents=True, exist_ok=True)
    meta_rows: list[tuple[str, str]] = [
        ("completed", "true"),
        ("binary", meta.binary.value),
        ("arch", meta.arch.value),
        ("pointer_size", str(meta.pointer_size)),
        ("binary_sha256", meta.binary_sha256),
        ("image_base", str(int(meta.image_base))),
        ("extracted_at", meta.extracted_at),
    ]
    if meta.dwarf_injection_report is not None:
        meta_rows.append(("dwarf_injection_report", meta.dwarf_injection_report))
    if meta.ghidra_version is not None:
        meta_rows.append(("ghidra_version", meta.ghidra_version))
    if meta.twdll_rev is not None:
        meta_rows.append(("twdll_rev", meta.twdll_rev))

    with closing(sqlite3.connect(staging_path)) as conn:
        _verify_foreign_keys(conn, staging_path)
        conn.executemany(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
            meta_rows,
        )
        conn.commit()
        conn.executescript(CORE_EXTRACT_INDEXES_DDL)
        conn.commit()
        ckpt_row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if ckpt_row is None or int(str(ckpt_row[0])) != 0:
            msg = f"SQLite WAL checkpoint remained busy for {staging_path}: {ckpt_row!r}"
            raise RuntimeError(msg)
        mode_row = conn.execute("PRAGMA journal_mode = DELETE").fetchone()
        if mode_row is None or str(mode_row[0]).lower() != "delete":
            msg = f"Failed switching journal_mode to DELETE for {staging_path}: {mode_row!r}"
            raise RuntimeError(msg)
    Path(f"{staging_path}-wal").unlink(missing_ok=True)
    Path(f"{staging_path}-shm").unlink(missing_ok=True)
    staging_path.replace(final_path)


def read_extract_db_meta(db_path: Path) -> dict[str, str] | None:
    """Return stripped `meta` table entries from `db_path`, or `None` if unreadable."""
    if not db_path.is_file():
        return None
    uri = readonly_uri(db_path)
    try:
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            rows = conn.execute("SELECT key, value FROM meta").fetchall()
    except (sqlite3.Error, OSError):
        return None
    return {str(key): str(val).strip() for key, val in rows}


def is_extract_db_complete(
    db_path: Path,
    expected_sha256: str,
    *,
    min_extracted_at: datetime | None = None,
    expected_ghidra_version: str | None = None,
) -> bool:
    """Return True if `db_path` exists and `meta` marks completion for `expected_sha256`."""
    meta = read_extract_db_meta(db_path)
    if meta is None:
        return False
    if meta.get("completed") != "true" or meta.get("binary_sha256") != expected_sha256:
        return False
    if expected_ghidra_version is not None:
        recorded_ghidra = meta.get("ghidra_version", "")
        if recorded_ghidra and recorded_ghidra != expected_ghidra_version:
            return False
    if min_extracted_at is None:
        return True
    extracted_utc = parse_utc_timestamp(meta.get("extracted_at"))
    if extracted_utc is None:
        return False
    min_utc = (
        min_extracted_at.replace(tzinfo=UTC)
        if min_extracted_at.tzinfo is None
        else min_extracted_at.astimezone(UTC)
    )
    return extracted_utc >= min_utc


def read_extract_db_provenance(db_path: Path) -> tuple[str | None, str | None]:
    """Return `(ghidra_version, twdll_rev)` recorded in `meta`, or `(None, None)`."""
    meta = read_extract_db_meta(db_path)
    if meta is None:
        return None, None
    return meta.get("ghidra_version") or None, meta.get("twdll_rev") or None


def list_sqlite_tables(db_path: Path) -> tuple[str, ...]:
    """Return user table names in a SQLite file if it exists, otherwise empty."""
    if not db_path.is_file():
        return ()
    uri = readonly_uri(db_path)
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        query = (
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
        rows = conn.execute(query).fetchall()
    return tuple(str(row[0]) for row in rows)


def _row_to_dwarf_type(row: tuple[object, ...]) -> DwarfTypeRow:
    return DwarfTypeRow(
        type_id=int(str(row[0])),
        kind=str(row[1]),
        qualified_name=str(row[2]),
        byte_size=int(str(row[3])) if row[3] is not None else None,
        target_type_id=int(str(row[4])) if row[4] is not None else None,
        array_count=int(str(row[5])) if row[5] is not None else None,
        containing_type_id=int(str(row[6])) if row[6] is not None else None,
        vtable_symbol=str(row[7]) if row[7] is not None else None,
        vtable_address=int(str(row[8])) if row[8] is not None else None,
        is_declaration=bool(row[9]),
        is_non_trivial_for_calls=bool(row[10]),
        is_stl_stub=bool(row[11]),
        is_referenced=bool(row[12]),
        abi_class=str(row[13]) if row[13] is not None else None,
    )


def load_dwarf_type_shells(
    staging_path: Path,
) -> tuple[tuple[DwarfTypeRow, ...], tuple[DwarfEnumeratorRow, ...]]:
    """Pass 1 loader: stream `dwarf_types` and `dwarf_enumerators` from `staging_path`."""
    with closing(sqlite3.connect(staging_path)) as conn:
        type_rows = conn.execute(
            "SELECT type_id, kind, qualified_name, byte_size, target_type_id, array_count, "
            "containing_type_id, vtable_symbol, vtable_address, is_declaration, "
            "is_non_trivial_for_calls, is_stl_stub, is_referenced, abi_class "
            "FROM dwarf_types ORDER BY type_id"
        ).fetchall()
        enum_rows = conn.execute(
            "SELECT enum_type_id, ordinal, name, value "
            "FROM dwarf_enumerators ORDER BY enum_type_id, ordinal"
        ).fetchall()
    types = tuple(_row_to_dwarf_type(row) for row in type_rows)
    enumerators = tuple(
        DwarfEnumeratorRow(
            enum_type_id=int(str(row[0])),
            ordinal=int(str(row[1])),
            name=str(row[2]),
            value=int(str(row[3])),
        )
        for row in enum_rows
    )
    return types, enumerators


def _row_to_dwarf_member(row: tuple[object, ...]) -> DwarfMemberRow:
    return DwarfMemberRow(
        member_id=int(str(row[0])),
        parent_type_id=int(str(row[1])),
        ordinal=int(str(row[2])),
        name=str(row[3]),
        member_type_id=int(str(row[4])),
        byte_offset=int(str(row[5])),
        byte_size=int(str(row[6])),
        bit_offset=int(str(row[7])) if row[7] is not None else None,
        bit_size=int(str(row[8])) if row[8] is not None else None,
        is_artificial=bool(row[9]),
        is_flattened_base_member=bool(row[10]),
        is_layout_conflict=bool(row[11]),
    )


def _row_to_dwarf_inheritance(row: tuple[object, ...]) -> DwarfInheritanceRow:
    return DwarfInheritanceRow(
        inheritance_id=int(str(row[0])),
        derived_type_id=int(str(row[1])),
        base_type_id=int(str(row[2])),
        byte_offset=int(str(row[3])) if row[3] is not None else None,
        vbase_vtable_offset=int(str(row[4])) if row[4] is not None else None,
        is_virtual=bool(row[5]),
        is_empty_base=bool(row[6]),
        has_tail_padding_overlap=bool(row[7]),
    )


def load_dwarf_struct_layouts(
    staging_path: Path,
) -> tuple[
    tuple[DwarfVtableEntryRow, ...],
    tuple[DwarfMemberRow, ...],
    tuple[DwarfInheritanceRow, ...],
]:
    """Pass 2 loader: stream vtable slots and non-conflicting referenced struct layouts."""
    with closing(sqlite3.connect(staging_path)) as conn:
        vtable_rows = conn.execute(
            "SELECT class_type_id, slot_index, method_name, linkage_name, "
            "function_id, target_address, is_pure_virtual "
            "FROM dwarf_vtable_entries ORDER BY class_type_id, slot_index"
        ).fetchall()
        member_rows = conn.execute(
            "SELECT m.member_id, m.parent_type_id, m.ordinal, m.name, m.member_type_id, "
            "m.byte_offset, m.byte_size, m.bit_offset, m.bit_size, m.is_artificial, "
            "m.is_flattened_base_member, m.is_layout_conflict "
            "FROM dwarf_members AS m "
            "INNER JOIN dwarf_types AS t ON t.type_id = m.parent_type_id "
            "WHERE t.is_referenced = 1 AND t.is_stl_stub = 0 AND t.is_declaration = 0 "
            "AND m.is_layout_conflict = 0 "
            "ORDER BY m.parent_type_id, m.byte_offset, m.ordinal"
        ).fetchall()
        inheritance_rows = conn.execute(
            "SELECT i.inheritance_id, i.derived_type_id, i.base_type_id, i.byte_offset, "
            "i.vbase_vtable_offset, i.is_virtual, i.is_empty_base, i.has_tail_padding_overlap "
            "FROM dwarf_inheritance AS i "
            "INNER JOIN dwarf_types AS t ON t.type_id = i.derived_type_id "
            "WHERE t.is_referenced = 1 AND t.is_stl_stub = 0 AND t.is_declaration = 0 "
            "AND i.is_virtual = 0 AND i.is_empty_base = 0 "
            "ORDER BY i.derived_type_id, i.byte_offset, i.inheritance_id"
        ).fetchall()
    vtables = tuple(
        DwarfVtableEntryRow(
            class_type_id=int(str(r[0])),
            slot_index=int(str(r[1])),
            method_name=str(r[2]),
            linkage_name=str(r[3]) if r[3] is not None else None,
            function_id=int(str(r[4])) if r[4] is not None else None,
            target_address=int(str(r[5])) if r[5] is not None else None,
            is_pure_virtual=bool(r[6]),
        )
        for r in vtable_rows
    )
    return (
        vtables,
        tuple(_row_to_dwarf_member(r) for r in member_rows),
        tuple(_row_to_dwarf_inheritance(r) for r in inheritance_rows),
    )


def load_dwarf_secondary_vtables(
    staging_path: Path,
) -> tuple[DwarfSecondaryVtableRow, ...]:
    """Pass 2 loader: stream secondary vtable entries ordered by class, address, and slot."""
    with closing(sqlite3.connect(staging_path)) as conn:
        rows = conn.execute(
            "SELECT class_type_id, vtable_address, offset_to_top, slot_index, target_address "
            "FROM dwarf_secondary_vtables ORDER BY class_type_id, vtable_address, slot_index"
        ).fetchall()
    return tuple(
        DwarfSecondaryVtableRow(
            class_type_id=int(str(r[0])),
            vtable_address=int(str(r[1])),
            offset_to_top=int(str(r[2])),
            slot_index=int(str(r[3])),
            target_address=int(str(r[4])),
        )
        for r in rows
    )


def _row_to_dwarf_function(row: tuple[object, ...]) -> DwarfFunctionRow:
    return DwarfFunctionRow(
        function_id=int(str(row[0])),
        unit_id=int(str(row[1])),
        address=int(str(row[2])) if row[2] is not None else None,
        byte_size=int(str(row[3])) if row[3] is not None else None,
        linkage_name=str(row[4]) if row[4] is not None else None,
        qualified_name=str(row[5]),
        containing_type_id=int(str(row[6])) if row[6] is not None else None,
        return_type_id=int(str(row[7])) if row[7] is not None else None,
        vtable_slot_index=int(str(row[8])) if row[8] is not None else None,
        virtuality=int(str(row[9])),
        is_inline=bool(row[10]),
        is_declaration=bool(row[11]),
        is_variadic=bool(row[12]),
        has_object_pointer=bool(row[13]),
        is_sret=bool(row[14]),
        decl_file=str(row[15]) if row[15] is not None else None,
        decl_line=int(str(row[16])) if row[16] is not None else None,
    )


def _row_to_dwarf_parameter(row: tuple[object, ...]) -> DwarfParameterRow:
    return DwarfParameterRow(
        function_id=int(str(row[0])),
        ordinal=int(str(row[1])),
        name=str(row[2]) if row[2] is not None else None,
        type_id=int(str(row[3])),
        is_artificial=bool(row[4]),
        is_object_pointer=bool(row[5]),
        storage_kind=str(row[6]),
        dwarf_reg=int(str(row[7])) if row[7] is not None else None,
        reg_name=str(row[8]) if row[8] is not None else None,
        stack_offset=int(str(row[9])) if row[9] is not None else None,
    )


def load_dwarf_concrete_functions(staging_path: Path) -> tuple[DwarfFunctionRow, ...]:
    """Stream concrete DWARF functions (`address IS NOT NULL AND is_declaration = 0`)."""
    with closing(sqlite3.connect(staging_path)) as conn:
        func_rows = conn.execute(
            "SELECT function_id, unit_id, address, byte_size, linkage_name, qualified_name, "
            "containing_type_id, return_type_id, vtable_slot_index, virtuality, is_inline, "
            "is_declaration, is_variadic, has_object_pointer, is_sret, decl_file, decl_line "
            "FROM dwarf_functions "
            "WHERE address IS NOT NULL AND is_declaration = 0 "
            "ORDER BY address, function_id"
        ).fetchall()
    return tuple(_row_to_dwarf_function(r) for r in func_rows)


def load_dwarf_function_signatures(
    staging_path: Path,
) -> tuple[tuple[DwarfFunctionRow, ...], tuple[DwarfParameterRow, ...]]:
    """Pass 3 loader: stream concrete functions (`address IS NOT NULL`) and their parameters."""
    funcs = load_dwarf_concrete_functions(staging_path)
    with closing(sqlite3.connect(staging_path)) as conn:
        param_rows = conn.execute(
            "SELECT p.function_id, p.ordinal, p.name, p.type_id, p.is_artificial, "
            "p.is_object_pointer, p.storage_kind, p.dwarf_reg, p.reg_name, p.stack_offset "
            "FROM dwarf_parameters AS p "
            "INNER JOIN dwarf_functions AS f ON f.function_id = p.function_id "
            "WHERE f.address IS NOT NULL AND f.is_declaration = 0 "
            "ORDER BY p.function_id, p.ordinal"
        ).fetchall()
    return funcs, tuple(_row_to_dwarf_parameter(r) for r in param_rows)


def _row_to_dwarf_variable(row: tuple[object, ...]) -> DwarfVariableRow:
    return DwarfVariableRow(
        variable_id=int(str(row[0])),
        function_id=int(str(row[1])),
        name=str(row[2]),
        type_id=int(str(row[3])),
        range_index=int(str(row[4])),
        start_address=int(str(row[5])),
        end_address=int(str(row[6])),
        first_use_offset=int(str(row[7])),
        storage_kind=str(row[8]),
        reg_name=str(row[9]) if row[9] is not None else None,
        stack_offset=int(str(row[10])) if row[10] is not None else None,
        const_value=int(str(row[11])) if row[11] is not None else None,
    )


def load_dwarf_locals_and_inlines(
    staging_path: Path,
) -> tuple[tuple[DwarfVariableRow, ...], tuple[DwarfInlineRow, ...]]:
    """Pass 4 loader: stream stack/register local variable ranges and inlined call sites."""
    with closing(sqlite3.connect(staging_path)) as conn:
        var_rows = conn.execute(
            "SELECT variable_id, function_id, name, type_id, range_index, start_address, "
            "end_address, first_use_offset, storage_kind, reg_name, stack_offset, const_value "
            "FROM dwarf_variables "
            "WHERE storage_kind IN ('stack', 'register') "
            "ORDER BY function_id, variable_id, range_index"
        ).fetchall()
        inline_rows = conn.execute(
            "SELECT inline_id, caller_function_id, callee_function_id, callee_name, "
            "start_address, end_address, call_file, call_line "
            "FROM dwarf_inlines "
            "ORDER BY start_address, inline_id"
        ).fetchall()
    inlines = tuple(
        DwarfInlineRow(
            inline_id=int(str(r[0])),
            caller_function_id=int(str(r[1])),
            callee_function_id=int(str(r[2])) if r[2] is not None else None,
            callee_name=str(r[3]),
            start_address=int(str(r[4])),
            end_address=int(str(r[5])),
            call_file=str(r[6]) if r[6] is not None else None,
            call_line=int(str(r[7])) if r[7] is not None else None,
        )
        for r in inline_rows
    )
    return tuple(_row_to_dwarf_variable(r) for r in var_rows), inlines


def _row_to_dwarf_global(row: tuple[object, ...]) -> DwarfGlobalRow:
    return DwarfGlobalRow(
        global_id=int(str(row[0])),
        unit_id=int(str(row[1])),
        address=int(str(row[2])),
        linkage_name=str(row[3]) if row[3] is not None else None,
        qualified_name=str(row[4]),
        type_id=int(str(row[5])),
        byte_size=int(str(row[6])) if row[6] is not None else None,
        is_static_member=bool(row[7]),
    )


def load_dwarf_globals(staging_path: Path) -> tuple[DwarfGlobalRow, ...]:
    """Pass 2 loader: stream deduplicated global and static-member rows ordered by address."""
    with closing(sqlite3.connect(staging_path)) as conn:
        rows = conn.execute(
            "SELECT global_id, unit_id, address, linkage_name, qualified_name, "
            "type_id, byte_size, is_static_member "
            "FROM dwarf_globals ORDER BY address, global_id"
        ).fetchall()
    return tuple(_row_to_dwarf_global(row) for row in rows)


def load_dwarf_vtable_function_signatures(
    staging_path: Path,
) -> tuple[dict[int, DwarfFunctionRow], dict[int, tuple[DwarfParameterRow, ...]]]:
    """Pass 2 loader: stream functions and parameters referenced by `dwarf_vtable_entries`."""
    with closing(sqlite3.connect(staging_path)) as conn:
        func_rows = conn.execute(
            "SELECT DISTINCT f.function_id, f.unit_id, f.address, f.byte_size, f.linkage_name, "
            "f.qualified_name, f.containing_type_id, f.return_type_id, f.vtable_slot_index, "
            "f.virtuality, f.is_inline, f.is_declaration, f.is_variadic, "
            "f.has_object_pointer, f.is_sret, f.decl_file, f.decl_line "
            "FROM dwarf_functions AS f "
            "INNER JOIN dwarf_vtable_entries AS v ON v.function_id = f.function_id "
            "ORDER BY f.function_id"
        ).fetchall()
        param_rows = conn.execute(
            "SELECT DISTINCT p.function_id, p.ordinal, p.name, p.type_id, p.is_artificial, "
            "p.is_object_pointer, p.storage_kind, p.dwarf_reg, p.reg_name, p.stack_offset "
            "FROM dwarf_parameters AS p "
            "INNER JOIN dwarf_vtable_entries AS v ON v.function_id = p.function_id "
            "ORDER BY p.function_id, p.ordinal"
        ).fetchall()
    funcs = {func.function_id: func for func in (_row_to_dwarf_function(r) for r in func_rows)}
    grouped_params: dict[int, list[DwarfParameterRow]] = {}
    for row in param_rows:
        param = _row_to_dwarf_parameter(row)
        grouped_params.setdefault(param.function_id, []).append(param)
    return funcs, {fid: tuple(params) for fid, params in grouped_params.items()}
