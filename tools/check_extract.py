"""Binary-physics, ABI, and relational invariants for `.twdll/extract/` SQLite databases."""

from __future__ import annotations

import bisect
import json
import re
import sqlite3
import sys
import time
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Sequence
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from _pe32 import Pe32Info, inspect_pe32_file
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from iced_x86 import (
    Decoder,
    FlowControl,
    InstructionInfoFactory,
    Mnemonic,
    OpAccess,
    OpKind,
    Register,
)
from twdll._ghidra.runtime import make_category_path, split_cpp_namespace
from twdll.domain import (
    BINARY_SPECS,
    BinaryArch,
    BinaryName,
    BinarySpec,
    WorkspaceContext,
    active_binaries,
)

_VALID_ABI_CLASSES = frozenset(
    {"no_class", "int", "sse", "int,int", "sse,sse", "sse,int", "int,sse", "memory"}
)
_UNTYPED_SEC_VPTR_CALL_RE = re.compile(r"\(\*[^;\n]*->_vptr_[A-Za-z0-9_]+\[\d+\]\)\(")
_C_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_PE32_DEFAULT_CALL_RE = re.compile(r"\bFUN_([0-9a-f]{8})\s*\(")
_ECX_REGISTERS = frozenset({Register.ECX, Register.CX, Register.CL, Register.CH})
# Call sites are scanned in every Nth function: tens of thousands of calls, a few seconds.
_REGISTER_ARG_BODY_STRIDE = 8
_MAX_DROPPED_REGISTER_ARG_RATIO = 0.02
_MAX_LOST_THIS_RATIO = 0.01
_MAX_UNANALYZED_RATIO = 0.001
_PE32_TABLES = (
    "pe_imports",
    "pe_function_exits",
    "pe_reloc_code_ptrs",
)
_DWARF_TABLES = (
    "dwarf_units",
    "dwarf_types",
    "dwarf_members",
    "dwarf_inheritance",
    "dwarf_vtable_entries",
    "dwarf_secondary_vtables",
    "dwarf_enumerators",
    "dwarf_functions",
    "dwarf_parameters",
    "dwarf_variables",
    "dwarf_inlines",
    "dwarf_globals",
)
_STATIC_NORETURN_NAMES = (
    "__throw_bad_alloc",
    "luaG_runerror",
    "luaL_error",
    "png_error",
    "abort",
)
_ITANIUM_DTOR_RE = re.compile(r"D[012]E(?:_\d+)?v$")
_ITANIUM_DELETING_DTOR_RE = re.compile(r"D0E(?:_\d+)?v$")
_REPORT_WARNING_SUBSTRINGS: tuple[str, ...] = (
    "BADSPACEBASE",
    "halt_baddata",
    "Unable to merge symbol",
    "Could not recover jumptable",
    "Treating indirect jump as call",
    "in_stack_",
)


@dataclass(frozen=True)
class ElfSectionSlice:
    name: str
    vaddr: int
    size: int
    file_offset: int
    flags: int
    sh_type: str


@dataclass(frozen=True)
class ExtractCheckContext:
    spec: BinarySpec
    db_path: Path
    conn: sqlite3.Connection
    binary_path: Path | None
    tables: frozenset[str]
    has_extract: bool

    @property
    def has_dwarf(self) -> bool:
        return "dwarf_functions" in self.tables


@dataclass(frozen=True)
class ExtractRule:
    name: str
    fn: Callable[[ExtractCheckContext], list[str]]
    arch: BinaryArch | None = None
    binaries: tuple[BinaryName, ...] | None = None
    requires_dwarf: bool = False
    requires_extract: bool = False
    requires_binary: bool = False


_RULES: list[ExtractRule] = []


def extract_rule(
    name: str,
    *,
    arch: BinaryArch | None = None,
    binaries: tuple[BinaryName, ...] | None = None,
    requires_dwarf: bool = False,
    requires_extract: bool = False,
    requires_binary: bool = False,
) -> Callable[
    [Callable[[ExtractCheckContext], list[str]]],
    Callable[[ExtractCheckContext], list[str]],
]:
    def _register(
        fn: Callable[[ExtractCheckContext], list[str]],
    ) -> Callable[[ExtractCheckContext], list[str]]:
        _RULES.append(
            ExtractRule(
                name=name,
                fn=fn,
                arch=arch,
                binaries=binaries,
                requires_dwarf=requires_dwarf,
                requires_extract=requires_extract,
                requires_binary=requires_binary,
            )
        )
        return fn

    return _register


def parse_elf64_sections(stream: BinaryIO) -> tuple[ElfSectionSlice, ...]:
    elf = ELFFile(stream)
    if elf.elfclass != 64:
        raise ValueError("Not a valid 64-bit ELF binary")
    return tuple(
        ElfSectionSlice(
            name=sec.name,
            vaddr=int(sec["sh_addr"]),
            size=int(sec["sh_size"]),
            file_offset=int(sec["sh_offset"]),
            flags=int(sec["sh_flags"]),
            sh_type=str(sec["sh_type"]),
        )
        for sec in elf.iter_sections()
    )


def _read_elf_i64_at_va(
    stream: BinaryIO, sections: Sequence[ElfSectionSlice], va: int
) -> int | None:
    for sec in sections:
        if not (sec.flags & SH_FLAGS.SHF_ALLOC) or sec.sh_type == "SHT_NOBITS":
            continue
        if sec.vaddr <= va and va + 8 <= sec.vaddr + sec.size:
            stream.seek(sec.file_offset + (va - sec.vaddr))
            data = stream.read(8)
            if len(data) == 8:
                return int.from_bytes(data, "little", signed=True)
            return None
    return None


@extract_rule("schema_strict_and_foreign_keys")
def _rule_schema_strict_and_foreign_keys(rctx: ExtractCheckContext) -> list[str]:
    failures: list[str] = []
    fk_rows = rctx.conn.execute("PRAGMA foreign_key_check").fetchmany(10)
    if fk_rows:
        sample = [tuple(r) for r in fk_rows[:5]]
        failures.append(
            f"PRAGMA foreign_key_check found violations (first 5): {sample}"
        )

    non_strict = [
        str(row[1])
        for row in rctx.conn.execute("PRAGMA table_list").fetchall()
        if str(row[2]) == "table"
        and not str(row[1]).startswith("sqlite_")
        and int(row[5]) != 1
    ]
    if non_strict:
        failures.append(f"non-STRICT tables found: {non_strict}")
    return failures


@extract_rule("extract_health", requires_extract=True)
def _rule_extract_health(rctx: ExtractCheckContext) -> list[str]:
    failures: list[str] = []
    meta = dict(rctx.conn.execute("SELECT key, value FROM meta").fetchall())
    if meta.get("completed") != "true":
        failures.append(f"meta.completed={meta.get('completed')!r} (expected 'true')")

    for tbl in ("sections", "functions", "pseudocode", "strings", "xrefs"):
        cnt = int(rctx.conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
        if cnt == 0:
            failures.append(f"table '{tbl}' is empty")

    fn_cnt = int(rctx.conn.execute("SELECT COUNT(*) FROM functions").fetchone()[0])
    pseudo_cnt = int(rctx.conn.execute("SELECT COUNT(*) FROM pseudocode").fetchone()[0])
    if pseudo_cnt != fn_cnt:
        failures.append(
            f"pseudocode conservation mismatch: COUNT(pseudocode)={pseudo_cnt} != COUNT(functions)={fn_cnt}"
        )

    skipped_init = int(
        rctx.conn.execute(
            """
            SELECT COUNT(*)
            FROM pseudocode AS p
            LEFT JOIN sections AS s ON p.function_address BETWEEN s.start_address AND s.end_address
            WHERE p.status = 'skipped'
              AND (s.is_initialized IS NULL OR s.is_initialized != 0)
            """
        ).fetchone()[0]
    )
    if skipped_init > 0:
        failures.append(
            f"{skipped_init} functions with status='skipped' lie outside is_initialized=0 sections"
        )

    baddata_cnt = int(
        rctx.conn.execute(
            """
            SELECT COUNT(*)
            FROM pseudocode AS p
            INNER JOIN sections AS s ON p.function_address BETWEEN s.start_address AND s.end_address
            WHERE s.is_exec = 1 AND s.is_initialized = 1
              AND p.c_code LIKE '%halt_baddata%'
              AND p.c_code NOT LIKE '%Sanity check requires truncation of jumptable%'
            """
        ).fetchone()[0]
    )
    if baddata_cnt > 0:
        failures.append(
            f"{baddata_cnt} functions in initialized executable sections contain halt_baddata"
        )

    buf_err_cnt = int(
        rctx.conn.execute(
            "SELECT COUNT(*) FROM pseudocode WHERE error_message LIKE '%Response buffer size exceeded%'"
        ).fetchone()[0]
    )
    if buf_err_cnt > 0:
        failures.append(
            f"{buf_err_cnt} functions failed with 'Response buffer size exceeded'"
        )

    merge_warn_cnt = int(
        rctx.conn.execute(
            "SELECT COUNT(*) FROM pseudocode WHERE c_code LIKE '%Unable to merge symbol%'"
        ).fetchone()[0]
    )
    if merge_warn_cnt > 0:
        failures.append(
            f"{merge_warn_cnt} functions contain 'Unable to merge symbol' warnings"
        )
    return failures


@extract_rule("function_section_bounds", requires_extract=True)
def _rule_function_section_bounds(rctx: ExtractCheckContext) -> list[str]:
    failures: list[str] = []
    bad_sizes = int(
        rctx.conn.execute(
            "SELECT COUNT(*) FROM functions WHERE namespace IS NOT '<EXTERNAL>' "
            "AND (byte_size <= 0 OR end_address < address)"
        ).fetchone()[0]
    )
    if bad_sizes > 0:
        failures.append(
            f"{bad_sizes} non-external functions have invalid byte_size or end_address"
        )

    outside_sec = int(
        rctx.conn.execute(
            """
            SELECT COUNT(*) FROM functions AS f
            WHERE NOT EXISTS (
                SELECT 1 FROM sections AS s
                WHERE f.address BETWEEN s.start_address AND s.end_address
            )
            """
        ).fetchone()[0]
    )
    if outside_sec > 0:
        failures.append(f"{outside_sec} functions lie outside all recorded sections")

    non_exec_or_uninit = int(
        rctx.conn.execute(
            """
            SELECT COUNT(*)
            FROM functions AS f
            INNER JOIN sections AS s
                ON f.address BETWEEN s.start_address AND s.end_address
            WHERE s.name != 'EXTERNAL'
              AND (s.is_exec = 0 OR s.is_initialized = 0)
            """
        ).fetchone()[0]
    )
    if non_exec_or_uninit > 0:
        failures.append(
            f"{non_exec_or_uninit} non-EXTERNAL functions lie in non-exec or uninitialized sections"
        )
    return failures


@extract_rule(
    "pe32_tables_and_physics",
    arch=BinaryArch.PE32,
    requires_extract=True,
)
def _rule_pe32_tables_and_physics(rctx: ExtractCheckContext) -> list[str]:
    failures: list[str] = []
    existing_tables = {
        str(row[0])
        for row in rctx.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    missing_tables = [tbl for tbl in _PE32_TABLES if tbl not in existing_tables]
    if missing_tables:
        return [f"missing PE32 tables: {missing_tables}"]

    for tbl in _PE32_TABLES:
        cnt = int(rctx.conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
        if cnt == 0:
            failures.append(f"PE32 table '{tbl}' is empty")

    fn_cnt = int(rctx.conn.execute("SELECT COUNT(*) FROM functions").fetchone()[0])
    exit_cnt = int(
        rctx.conn.execute("SELECT COUNT(*) FROM pe_function_exits").fetchone()[0]
    )
    if exit_cnt != fn_cnt:
        failures.append(
            f"pe_function_exits conservation mismatch: COUNT={exit_cnt} != functions={fn_cnt}"
        )

    null_reloc_fn = int(
        rctx.conn.execute(
            "SELECT COUNT(*) FROM pe_reloc_code_ptrs WHERE target_function_address IS NULL"
        ).fetchone()[0]
    )
    if null_reloc_fn > 0:
        failures.append(
            f"{null_reloc_fn} pe_reloc_code_ptrs rows have NULL target_function_address"
        )

    staged_path = rctx.binary_path
    if staged_path is None or not staged_path.is_file():
        return failures

    pe_info = inspect_pe32_file(staged_path)

    # 1. Exact IAT slot parity
    db_iat_slots = {
        int(row[0])
        for row in rctx.conn.execute(
            "SELECT iat_slot_address FROM pe_imports"
        ).fetchall()
    }
    pe_iat_slots = {imp.iat_slot_va for imp in pe_info.imports}
    if db_iat_slots != pe_iat_slots:
        missing_iat = sorted(pe_iat_slots - db_iat_slots)
        extra_iat = sorted(db_iat_slots - pe_iat_slots)
        failures.append(
            f"pe_imports IAT mismatch vs PE32: missing={len(missing_iat)} "
            f"({[hex(x) for x in missing_iat[:5]]}), extra={len(extra_iat)} "
            f"({[hex(x) for x in extra_iat[:5]]})"
        )

    # 2. Exact non-exec -> exec HIGHLOW relocation parity (excluding reloc-slot-at-target)
    reloc_slots = {reloc.slot_va for reloc in pe_info.relocs}
    pe_reloc_pairs = {
        (reloc.slot_va, reloc.target_va)
        for reloc in pe_info.relocs
        if not reloc.source_is_exec
        and reloc.target_is_exec
        and reloc.target_va not in reloc_slots
    }
    db_reloc_pairs = {
        (int(row[0]), int(row[1]))
        for row in rctx.conn.execute(
            "SELECT slot_address, target_address FROM pe_reloc_code_ptrs"
        ).fetchall()
    }
    if db_reloc_pairs != pe_reloc_pairs:
        missing_r = sorted(pe_reloc_pairs - db_reloc_pairs)
        extra_r = sorted(db_reloc_pairs - pe_reloc_pairs)
        failures.append(
            f"pe_reloc_code_ptrs mismatch vs PE32: missing={len(missing_r)}, extra={len(extra_r)}"
        )

    # 3. Independent iced-x86 verification of callee_pop_bytes on contiguous functions
    exec_secs = [
        sec for sec in pe_info.sections if sec.is_exec and sec.initialized_size > 0
    ]
    sec_bytes: list[tuple[int, int, bytes]] = []
    with staged_path.open("rb") as stream:
        for sec in exec_secs:
            if sec.raw_offset <= 0:
                continue
            stream.seek(sec.raw_offset)
            data = stream.read(sec.initialized_size)
            sec_bytes.append((sec.va, sec.va + len(data), data))

    mismatches: list[str] = []
    rows = rctx.conn.execute(
        """
        SELECT f.address, f.end_address, f.byte_size, e.callee_pop_bytes
        FROM functions AS f
        INNER JOIN pe_function_exits AS e ON e.function_address = f.address
        WHERE (f.end_address - f.address + 1) = f.byte_size
        """
    ).fetchall()
    for addr_i, end_i, size_i, db_pop in rows:
        lo = int(addr_i)
        hi = int(end_i) + 1
        chunk: bytes | None = None
        for s_lo, s_hi, data in sec_bytes:
            if s_lo <= lo and hi <= s_hi:
                chunk = data[lo - s_lo : hi - s_lo]
                break
        if chunk is None or len(chunk) != int(size_i):
            continue
        imms: set[int] = set()
        has_ret0 = False
        for insn in Decoder(32, chunk, ip=lo):
            if insn.mnemonic == Mnemonic.RET:
                if insn.op_count == 1 and insn.immediate16 > 0:
                    imms.add(int(insn.immediate16))
                else:
                    has_ret0 = True
        expected_pop: int | None
        if len(imms) == 1:
            expected_pop = next(iter(imms))
        elif len(imms) == 0 and has_ret0:
            expected_pop = 0
        else:
            expected_pop = None
        actual_pop = int(db_pop) if db_pop is not None else None
        if actual_pop != expected_pop:
            mismatches.append(f"{hex(lo)} (db={actual_pop}, raw={expected_pop})")

    if mismatches:
        failures.append(
            f"{len(mismatches)} contiguous function(s) disagree with raw iced-x86 callee_pop_bytes: "
            f"{mismatches[:8]}"
        )
    return failures


def _balanced_args(text: str, open_idx: int) -> list[str] | None:
    """Split the top-level arguments of the parenthesis at `open_idx`."""
    depth = 0
    start = open_idx + 1
    args: list[str] = []
    for i in range(open_idx, len(text)):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                tail = text[start:i].strip()
                if tail:
                    args.append(tail)
                return args
        elif ch == "," and depth == 1:
            args.append(text[start:i].strip())
            start = i + 1
    return None


def _pseudocode_prototype(head: str) -> tuple[bool, int] | None:
    """Return `(takes ECX, parameter count)` of a pseudocode function header."""
    clean = _C_COMMENT_RE.sub("", head)
    open_idx = clean.find("(")
    if open_idx < 0:
        return None
    params = _balanced_args(clean, open_idx)
    if params is None:
        return None
    takes_ecx = "__thiscall" in clean or "__fastcall" in clean
    return takes_ecx, 0 if params == ["void"] else len(params)


def _read_exec_chunks(binary_path: Path, pe_info: Pe32Info) -> list[tuple[int, bytes]]:
    chunks: list[tuple[int, bytes]] = []
    with binary_path.open("rb") as stream:
        for sec in pe_info.sections:
            if sec.is_exec and sec.initialized_size > 0 and sec.raw_offset > 0:
                stream.seek(sec.raw_offset)
                chunks.append((sec.va, stream.read(sec.initialized_size)))
    return chunks


def _slice_chunks(chunks: Sequence[tuple[int, bytes]], lo: int, hi: int) -> bytes:
    for base, data in chunks:
        if base <= lo and hi <= base + len(data):
            return data[lo - base : hi - base]
    return b""


def _dereferences_incoming_ecx(code: bytes, address: int) -> bool:
    """True when the entry block reads memory through ECX before anything writes ECX."""
    info = InstructionInfoFactory()
    for insn in Decoder(32, code, ip=address):
        if (
            insn.mnemonic != Mnemonic.LEA
            and insn.memory_base == Register.ECX
            and any(insn.op_kind(i) == OpKind.MEMORY for i in range(insn.op_count))
        ):
            return True
        if insn.flow_control != FlowControl.NEXT:
            return False
        for used in info.info(insn).used_registers():
            if used.register in _ECX_REGISTERS and used.access not in (
                OpAccess.READ,
                OpAccess.COND_READ,
            ):
                return False
    return False


@extract_rule(
    "pe32_register_args",
    arch=BinaryArch.PE32,
    requires_extract=True,
)
def _rule_pe32_register_args(rctx: ExtractCheckContext) -> list[str]:
    """ECX arguments (`this`) stay visible in prototypes and at call sites.

    When Ghidra does not know that a callee takes ECX, it deletes the code computing `this` as
    dead, so the object and its offsets silently vanish from the caller's pseudocode.
    """
    failures: list[str] = []
    prototypes: dict[int, tuple[bool, int]] = {}
    for addr, head in rctx.conn.execute(
        "SELECT function_address, substr(c_code, 1, instr(c_code, '{')) "
        "FROM pseudocode WHERE status = 'ok'"
    ):
        proto = _pseudocode_prototype(str(head))
        if proto is not None:
            prototypes[int(addr)] = proto

    calls = 0
    dropped: list[str] = []
    for addr, code in rctx.conn.execute(
        "SELECT function_address, c_code FROM pseudocode "
        "WHERE status = 'ok' AND (function_address / 16) % ? = 0",
        (_REGISTER_ARG_BODY_STRIDE,),
    ):
        text = str(code)
        body_start = text.find("{")
        for match in _PE32_DEFAULT_CALL_RE.finditer(text, max(body_start, 0)):
            callee = int(match.group(1), 16)
            takes_ecx, param_count = prototypes.get(callee, (False, 0))
            if not takes_ecx:
                continue
            args = _balanced_args(text, match.end() - 1)
            if args is None:
                continue
            calls += 1
            if len(args) < param_count:
                dropped.append(f"{hex(int(addr))} -> {hex(callee)}")
    if calls and len(dropped) / calls > _MAX_DROPPED_REGISTER_ARG_RATIO:
        failures.append(
            f"{len(dropped)}/{calls} sampled calls to ECX-taking functions show fewer "
            f"arguments than the callee takes: {dropped[:5]}"
        )

    if rctx.binary_path is None or not rctx.binary_path.is_file():
        return failures
    chunks = _read_exec_chunks(rctx.binary_path, inspect_pe32_file(rctx.binary_path))
    this_users = 0
    lost: list[str] = []
    for addr, end in rctx.conn.execute("SELECT address, end_address FROM functions"):
        lo = int(addr)
        proto = prototypes.get(lo)
        code = _slice_chunks(chunks, lo, int(end) + 1)
        if proto is None or not _dereferences_incoming_ecx(code, lo):
            continue
        this_users += 1
        if not proto[0]:
            lost.append(hex(lo))
    if this_users and len(lost) / this_users > _MAX_LOST_THIS_RATIO:
        failures.append(
            f"{len(lost)}/{this_users} functions read [ecx+x] in machine code but their "
            f"pseudocode prototype takes no ECX: {lost[:5]}"
        )
    return failures


@extract_rule(
    "pe32_recovered_functions_analyzed",
    arch=BinaryArch.PE32,
    requires_extract=True,
    requires_binary=True,
)
def _rule_pe32_recovered_functions_analyzed(rctx: ExtractCheckContext) -> list[str]:
    """Address constants in code (`push offset`) have xrefs.

    Ghidra's analyzers create those xrefs, disassembly alone does not. A function where every
    one is missing was created after auto-analysis and never handed back to it.
    """
    assert rctx.binary_path is not None
    pe_info = inspect_pe32_file(rctx.binary_path)
    slots = sorted(
        r.slot_va for r in pe_info.relocs if r.source_is_exec and not r.target_is_exec
    )
    slot_set = set(slots)
    chunks = _read_exec_chunks(rctx.binary_path, pe_info)
    sources = {
        int(row[0])
        for row in rctx.conn.execute(
            "SELECT DISTINCT from_address FROM xrefs WHERE ref_type NOT IN ('call', 'jump')"
        )
    }
    checked = 0
    unanalyzed: list[str] = []
    for addr, end in rctx.conn.execute(
        "SELECT address, end_address FROM functions "
        "WHERE end_address - address + 1 = byte_size"
    ):
        lo, hi = int(addr), int(end) + 1
        first = bisect.bisect_left(slots, lo)
        if first == len(slots) or slots[first] >= hi:
            continue
        constants = [
            insn.ip
            for insn in Decoder(32, _slice_chunks(chunks, lo, hi), ip=lo)
            if insn.next_ip - 4 in slot_set
            and any(insn.op_kind(i) == OpKind.IMMEDIATE32 for i in range(insn.op_count))
        ]
        if not constants:
            continue
        checked += 1
        if sources.isdisjoint(constants):
            unanalyzed.append(hex(lo))
    if checked and len(unanalyzed) / checked > _MAX_UNANALYZED_RATIO:
        return [
            f"{len(unanalyzed)}/{checked} functions have no xref for any of their address "
            + f"constants: {unanalyzed[:5]}"
        ]
    return []


@extract_rule(
    "dwarf_completeness_and_injection",
    binaries=(BinaryName.ATTILA_LINUX_64,),
    requires_dwarf=True,
)
def _rule_dwarf_completeness_and_injection(rctx: ExtractCheckContext) -> list[str]:
    failures: list[str] = []
    for tbl in _DWARF_TABLES:
        cnt = int(rctx.conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
        if cnt == 0:
            failures.append(f"DWARF table '{tbl}' is empty")

    if not rctx.has_extract:
        return failures

    missing_funcs = int(
        rctx.conn.execute(
            """
            SELECT COUNT(DISTINCT df.address)
            FROM dwarf_functions AS df
            LEFT JOIN functions AS f ON f.address = df.address
            WHERE df.address IS NOT NULL AND df.is_declaration = 0 AND f.address IS NULL
            """
        ).fetchone()[0]
    )
    if missing_funcs > 0:
        failures.append(
            f"{missing_funcs} concrete DWARF functions missing from Ghidra functions table"
        )

    meta = dict(rctx.conn.execute("SELECT key, value FROM meta").fetchall())
    if "dwarf_injection_report" in meta:
        rep = json.loads(str(meta["dwarf_injection_report"]))
        if int(rep.get("total_errors", 0)) > 0:
            failures.append(
                f"dwarf_injection_report.total_errors={rep['total_errors']} (expected 0)"
            )
        p1_errs = sum(int(v) for v in rep["pass1"].get("error_counts", {}).values())
        if p1_errs > 0:
            failures.append(f"pass1 error total={p1_errs} (expected 0)")
        zero_keys = (
            ("pass2", "vtbl_stamp_err"),
            ("pass2", "global_stamp_err"),
            ("pass3", "unthunk_err"),
            ("pass3", "sig_apply_err"),
            ("pass4", "local_err"),
        )
        for pkey, ename in zero_keys:
            actual = int(rep[pkey].get("error_counts", {}).get(ename, 0))
            if actual > 0:
                failures.append(f"{pkey}.{ename}={actual} (expected 0)")
        zero_counters = (
            ("pass1", "unresolved_fallback"),
            ("pass2", "globals_skipped_block"),
            ("pass2", "globals_skipped_overlap"),
            ("pass2", "member_oob"),
        )
        for pkey, cname in zero_counters:
            actual = int(rep[pkey].get("counts", {}).get(cname, 0))
            if actual > 0:
                failures.append(f"{pkey}.{cname}={actual} (expected 0)")

    badspace_cnt = int(
        rctx.conn.execute(
            "SELECT COUNT(*) FROM pseudocode WHERE c_code LIKE '%BADSPACEBASE%'"
        ).fetchone()[0]
    )
    if badspace_cnt > 0:
        failures.append(f"{badspace_cnt} functions contain BADSPACEBASE warnings")

    active_total, ok_total = rctx.conn.execute(
        "SELECT SUM(CASE WHEN status != 'skipped' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN status = 'ok' THEN 1 ELSE 0 END) FROM pseudocode"
    ).fetchone()
    if active_total and int(active_total) > 0:
        ok_ratio = int(ok_total or 0) / int(active_total)
        if ok_ratio < 0.9998:
            failures.append(
                f"pseudocode ok rate {ok_total}/{active_total} ({ok_ratio:.5%}) below 99.98%"
            )

    placeholders = ",".join("?" for _ in _STATIC_NORETURN_NAMES)
    missed_noreturn = rctx.conn.execute(
        f"""
        SELECT f.name, hex(f.address)
        FROM functions AS f
        INNER JOIN sections AS s ON f.address BETWEEN s.start_address AND s.end_address
        WHERE s.is_exec = 1 AND s.is_initialized = 1
          AND f.name IN ({placeholders}) AND f.is_noreturn = 0
        """,
        _STATIC_NORETURN_NAMES,
    ).fetchall()
    if missed_noreturn:
        failures.append(
            f"static noreturn functions missing is_noreturn=1: {missed_noreturn[:5]}"
        )

    bad_thunk_this = int(
        rctx.conn.execute(
            """
            SELECT COUNT(*)
            FROM dwarf_functions AS df
            INNER JOIN functions AS f ON f.address = df.address
            WHERE (df.linkage_name LIKE '_ZThn%' OR df.linkage_name LIKE '_ZTvn%')
              AND df.has_object_pointer = 1
              AND f.signature NOT LIKE '%void *%'
            """
        ).fetchone()[0]
    )
    if bad_thunk_this > 0:
        failures.append(
            f"{bad_thunk_this} adjusting thunks do not use 'void *' this parameter"
        )
    return failures


@extract_rule(
    "elf_vtable_physics",
    binaries=(BinaryName.ATTILA_LINUX_64,),
    requires_dwarf=True,
    requires_binary=True,
)
def _rule_elf_vtable_physics(rctx: ExtractCheckContext) -> list[str]:
    assert rctx.binary_path is not None
    failures: list[str] = []
    with rctx.binary_path.open("rb") as stream:
        sections = parse_elf64_sections(stream)
        exec_ranges = [
            (s.vaddr, s.vaddr + s.size)
            for s in sections
            if s.flags & SH_FLAGS.SHF_EXECINSTR
        ]

        def _in_exec(addr: int) -> bool:
            return addr >= 0x1000 and any(lo <= addr < hi for lo, hi in exec_ranges)

        primary_rows = rctx.conn.execute(
            "SELECT qualified_name, vtable_address FROM dwarf_types WHERE vtable_address IS NOT NULL"
        ).fetchall()
        bad_primary = []
        for qname, vt_addr in primary_rows:
            va = int(vt_addr)
            off_to_top = _read_elf_i64_at_va(stream, sections, va - 16)
            if off_to_top != 0:
                bad_primary.append((qname, hex(va), off_to_top))
        if bad_primary:
            failures.append(
                f"{len(bad_primary)} primary vtables have word[-2] (offset_to_top) != 0: {bad_primary[:5]}"
            )

        dup_vt = rctx.conn.execute(
            "SELECT hex(vtable_address), COUNT(*) FROM dwarf_types "
            "WHERE vtable_address IS NOT NULL GROUP BY vtable_address HAVING COUNT(*) > 1"
        ).fetchall()
        if dup_vt:
            failures.append(
                f"{len(dup_vt)} duplicate vtable_address values in dwarf_types: {dup_vt[:5]}"
            )

        non_cls_vt = rctx.conn.execute(
            "SELECT kind, qualified_name, hex(vtable_address) FROM dwarf_types "
            "WHERE vtable_address IS NOT NULL AND kind NOT IN ('struct', 'class')"
        ).fetchall()
        if non_cls_vt:
            failures.append(
                f"{len(non_cls_vt)} non-struct/class rows have vtable_address: {non_cls_vt[:5]}"
            )

        sec_rows = rctx.conn.execute(
            "SELECT DISTINCT class_type_id, vtable_address, offset_to_top FROM dwarf_secondary_vtables"
        ).fetchall()
        bad_sec = []
        for ctid, vt_addr, sub_off in sec_rows:
            va = int(vt_addr)
            off_to_top = _read_elf_i64_at_va(stream, sections, va - 16)
            if off_to_top != int(sub_off):
                bad_sec.append((ctid, hex(va), off_to_top, int(sub_off)))
        if bad_sec:
            failures.append(
                f"{len(bad_sec)} secondary vtables mismatch offset_to_top at word[-2]: {bad_sec[:5]}"
            )

        slot_rows = rctx.conn.execute(
            "SELECT class_type_id, slot_index, method_name, target_address "
            "FROM dwarf_vtable_entries WHERE target_address IS NOT NULL"
        ).fetchall()
        bad_slots = [
            (ctid, slot, mname, hex(int(taddr)))
            for ctid, slot, mname, taddr in slot_rows
            if not _in_exec(int(taddr))
        ]
        if bad_slots:
            failures.append(
                f"{len(bad_slots)} vtable slot targets point outside executable sections: {bad_slots[:5]}"
            )

        stream.seek(0)
        elf = ELFFile(stream)
        symtab = elf.get_section_by_name(".symtab")
        if symtab is not None:
            nobits_idxs = {
                idx
                for idx, sec in enumerate(elf.iter_sections())
                if str(sec["sh_type"]) == "SHT_NOBITS"
            }
            readable_ztv = sum(
                1
                for sym in symtab.iter_symbols()
                if sym.name.startswith("_ZTV")
                and int(sym["st_size"]) >= 24
                and isinstance(sym["st_shndx"], int)
                and int(sym["st_shndx"]) not in nobits_idxs
            )
            if readable_ztv > 0:
                link_ratio = len(primary_rows) / readable_ztv
                if link_ratio < 0.995:
                    failures.append(
                        f"linked primary vtables {len(primary_rows)}/{readable_ztv} "
                        f"({link_ratio:.2%}) below 99.5%"
                    )
    return failures


@extract_rule(
    "elf_vtable_slot_names",
    binaries=(BinaryName.ATTILA_LINUX_64,),
    requires_dwarf=True,
    requires_binary=True,
)
def _rule_elf_vtable_slot_names(rctx: ExtractCheckContext) -> list[str]:
    assert rctx.binary_path is not None
    failures: list[str] = []

    func_syms_by_addr: dict[int, set[str]] = defaultdict(set)
    with rctx.binary_path.open("rb") as stream:
        elf = ELFFile(stream)
        for sec in elf.iter_sections():
            if str(sec["sh_type"]) not in ("SHT_SYMTAB", "SHT_DYNSYM"):
                continue
            for sym in sec.iter_symbols():
                val = int(sym["st_value"])
                if val and sym.name and str(sym["st_info"]["type"]) == "STT_FUNC":
                    func_syms_by_addr[val].add(sym.name)

    missing_or_wrong_linkage: list[tuple[int, int, str, str | None, list[str]]] = []
    dtor_tag_mismatch: list[tuple[int, int, str, list[str]]] = []
    fn_name_mismatch: list[tuple[int, int, str, str]] = []

    rows = rctx.conn.execute(
        """
        SELECT e.class_type_id, e.slot_index, e.method_name, e.linkage_name,
               e.target_address, f.qualified_name, f.linkage_name
        FROM dwarf_vtable_entries AS e
        LEFT JOIN dwarf_functions AS f ON f.function_id = e.function_id
        WHERE e.is_pure_virtual = 0 AND e.target_address IS NOT NULL
        """
    ).fetchall()

    for ctid, slot, mname, lname, taddr, fn_qname, fn_linkage in rows:
        syms = func_syms_by_addr.get(int(taddr))
        if not syms or any("__cxa_pure_virtual" in s for s in syms):
            continue

        if lname is None or str(lname) not in syms:
            missing_or_wrong_linkage.append(
                (int(ctid), int(slot), str(mname), lname, sorted(syms)[:2])
            )

        mleaf = str(mname).rsplit("::", 1)[-1]
        is_mname_dtor = mleaf.startswith("~")
        is_mname_deleting = is_mname_dtor and mleaf.endswith("_deleting")
        has_dtor_sym = any(_ITANIUM_DTOR_RE.search(s) for s in syms)
        all_dtor_syms = all(_ITANIUM_DTOR_RE.search(s) for s in syms)
        has_deleting_sym = any(_ITANIUM_DELETING_DTOR_RE.search(s) for s in syms)

        if (
            (is_mname_dtor and not has_dtor_sym)
            or (not is_mname_dtor and all_dtor_syms)
            or (is_mname_deleting and not has_deleting_sym)
        ):
            dtor_tag_mismatch.append(
                (int(ctid), int(slot), str(mname), sorted(syms)[:2])
            )

        if fn_qname is not None:
            fn_leaf = str(fn_qname).rsplit("::", 1)[-1]
            norm_mleaf = mleaf[:-9] if is_mname_deleting else mleaf
            is_covariant_thunk = isinstance(fn_linkage, str) and fn_linkage.startswith(
                ("_ZTch", "_ZTcv")
            )
            both_dtors = norm_mleaf.startswith("~") and fn_leaf.startswith("~")
            if norm_mleaf != fn_leaf and not both_dtors and not is_covariant_thunk:
                fn_name_mismatch.append(
                    (int(ctid), int(slot), str(mname), str(fn_qname))
                )

    if missing_or_wrong_linkage:
        failures.append(
            f"{len(missing_or_wrong_linkage)} non-pure vtable entries have NULL or mismatched "
            f"linkage_name vs .symtab: {missing_or_wrong_linkage[:5]}"
        )
    if dtor_tag_mismatch:
        failures.append(
            f"{len(dtor_tag_mismatch)} non-pure vtable entries disagree on destructor identity "
            f"with .symtab: {dtor_tag_mismatch[:5]}"
        )
    if fn_name_mismatch:
        failures.append(
            f"{len(fn_name_mismatch)} non-pure vtable entries disagree on method_name "
            f"with resolved dwarf_functions.qualified_name: {fn_name_mismatch[:5]}"
        )

    # Abstract / no-_ZTV Itanium ABI virtual-destructor invariants:
    # 1) No Itanium primary vtable can legitimately start at slot >= 2 (slots 0..1 dropped).
    min_ge_2 = rctx.conn.execute(
        """
        SELECT t.type_id, t.qualified_name, MIN(e.slot_index), MAX(e.slot_index)
        FROM dwarf_types AS t
        INNER JOIN dwarf_vtable_entries AS e ON e.class_type_id = t.type_id
        GROUP BY t.type_id
        HAVING MIN(e.slot_index) >= 2
        """
    ).fetchall()
    if min_ge_2:
        failures.append(
            f"{len(min_ge_2)} vtables start at slot >= 2 (missing slots 0..1): {min_ge_2[:5]}"
        )

    # 2) Referenced concrete classes with a direct artificial `_vptr*` at offset 0 must not
    # lose their entire vtable (e.g., destructor-only abstract interfaces).
    vptr_missing_vt = rctx.conn.execute(
        """
        SELECT t.type_id, t.qualified_name
        FROM dwarf_members AS m
        INNER JOIN dwarf_types AS t ON t.type_id = m.parent_type_id
        WHERE m.is_artificial = 1 AND m.name LIKE '_vptr%' AND m.byte_offset = 0
          AND t.is_declaration = 0 AND t.is_referenced = 1
          AND NOT EXISTS (
              SELECT 1 FROM dwarf_vtable_entries AS e WHERE e.class_type_id = t.type_id
          )
        """
    ).fetchall()
    if vptr_missing_vt:
        failures.append(
            f"{len(vptr_missing_vt)} referenced classes with direct _vptr at +0 have 0 vtable "
            f"entries: {vptr_missing_vt[:5]}"
        )

    # 3) No-`_ZTV` classes must not miss an interior `(D1/D2, D0)` destructor pair proven by
    # unanimous primary-derived `_ZTV` descendants inside `0..=max_slot`.
    ztv_tids = {
        int(r[0])
        for r in rctx.conn.execute(
            "SELECT type_id FROM dwarf_types WHERE vtable_address IS NOT NULL"
        ).fetchall()
    }
    slots_by_cls: dict[int, set[int]] = defaultdict(set)
    ztv_entries_by_cls: dict[int, dict[int, tuple[str, str | None]]] = defaultdict(dict)
    for ctid, slot, mname, lname in rctx.conn.execute(
        "SELECT class_type_id, slot_index, method_name, linkage_name FROM dwarf_vtable_entries"
    ).fetchall():
        cid = int(ctid)
        sidx = int(slot)
        slots_by_cls[cid].add(sidx)
        if cid in ztv_tids:
            ztv_entries_by_cls[cid][sidx] = (str(mname), str(lname) if lname else None)

    ztv_dtor_pair: dict[int, tuple[int, int]] = {}
    for cid, emap in ztv_entries_by_cls.items():
        for sidx in sorted(emap):
            if sidx + 1 not in emap:
                continue
            _, l0 = emap[sidx]
            _, l1 = emap[sidx + 1]
            if (
                l0 is not None
                and l1 is not None
                and _ITANIUM_DTOR_RE.search(l0)
                and not _ITANIUM_DELETING_DTOR_RE.search(l0)
                and _ITANIUM_DELETING_DTOR_RE.search(l1)
            ):
                ztv_dtor_pair[cid] = (sidx, sidx + 1)
                break

    wrap_target = {
        int(r[0]): int(r[1])
        for r in rctx.conn.execute(
            "SELECT type_id, target_type_id FROM dwarf_types "
            "WHERE kind IN ('typedef', 'const', 'volatile') AND target_type_id IS NOT NULL"
        ).fetchall()
    }

    def _unwrap_tid(tid: int) -> int:
        for _ in range(10):
            nxt = wrap_target.get(tid)
            if nxt is None:
                return tid
            tid = nxt
        return tid

    pchildren: dict[int, list[int]] = defaultdict(list)
    for dtid, btid in rctx.conn.execute(
        "SELECT derived_type_id, base_type_id FROM dwarf_inheritance "
        "WHERE is_virtual = 0 AND byte_offset = 0"
    ).fetchall():
        du = _unwrap_tid(int(dtid))
        bu = _unwrap_tid(int(btid))
        if du != bu:
            pchildren[bu].append(du)

    missing_interior_dtor: list[tuple[int, tuple[int, int], int]] = []
    for cid, cslots in slots_by_cls.items():
        if cid in ztv_tids or not cslots:
            continue
        max_slot = max(cslots)
        stack = list(pchildren.get(cid, ()))
        seen = {cid}
        pairs: set[tuple[int, int]] = set()
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            if cur in ztv_dtor_pair:
                pairs.add(ztv_dtor_pair[cur])
            stack.extend(pchildren.get(cur, ()))
        if len(pairs) == 1:
            s0, s1 = next(iter(pairs))
            if s1 <= max_slot and (s0 not in cslots or s1 not in cslots):
                missing_interior_dtor.append((cid, (s0, s1), max_slot))
    if missing_interior_dtor:
        failures.append(
            f"{len(missing_interior_dtor)} no-_ZTV vtables miss interior destructor pair "
            f"proven by primary-derived _ZTV: {missing_interior_dtor[:5]}"
        )
    return failures


@extract_rule(
    "sysv_abi_consistency",
    binaries=(BinaryName.ATTILA_LINUX_64,),
    requires_dwarf=True,
)
def _rule_sysv_abi_consistency(rctx: ExtractCheckContext) -> list[str]:
    failures: list[str] = []
    invalid_abi = [
        r
        for r in rctx.conn.execute(
            "SELECT type_id, qualified_name, abi_class FROM dwarf_types WHERE abi_class IS NOT NULL"
        ).fetchall()
        if str(r[2]) not in _VALID_ABI_CLASSES
    ]
    if invalid_abi:
        failures.append(f"invalid abi_class values: {invalid_abi[:5]}")

    non_sret_mem = rctx.conn.execute(
        """
        SELECT f.function_id, f.qualified_name, t.qualified_name
        FROM dwarf_functions AS f
        INNER JOIN dwarf_types AS t ON t.type_id = f.return_type_id
        WHERE f.address IS NOT NULL AND f.is_declaration = 0
          AND f.is_sret = 0 AND t.abi_class = 'memory'
        """
    ).fetchall()
    if non_sret_mem:
        failures.append(
            f"{len(non_sret_mem)} non-sret functions return abi_class='memory': {non_sret_mem[:5]}"
        )

    types_by_id = {
        int(tid): (
            str(kind),
            int(bsz) if bsz is not None else None,
            int(tt) if tt is not None else None,
        )
        for tid, kind, bsz, tt in rctx.conn.execute(
            "SELECT type_id, kind, byte_size, target_type_id FROM dwarf_types"
        ).fetchall()
    }

    def _unwrap_size(tid: int | None) -> int | None:
        cur = tid
        for _ in range(12):
            if cur is None or cur not in types_by_id:
                return None
            kind, bsz, tt = types_by_id[cur]
            if kind in ("typedef", "const", "volatile"):
                cur = tt
                continue
            return bsz
        return None

    sret_rdi = [
        (fid, hex(int(addr)), qn)
        for fid, addr, qn, rtid in rctx.conn.execute(
            """
            SELECT f.function_id, f.address, f.qualified_name, f.return_type_id
            FROM dwarf_functions AS f
            INNER JOIN dwarf_parameters AS p ON p.function_id = f.function_id AND p.ordinal = 0
            WHERE f.address IS NOT NULL AND f.is_declaration = 0
              AND f.is_sret = 1 AND p.dwarf_reg = 5
            """
        ).fetchall()
        if (_sz := _unwrap_size(int(rtid) if rtid is not None else None)) is not None
        and _sz <= 16
    ]
    if sret_rdi:
        failures.append(
            f"{len(sret_rdi)} <=16B RDI-param0 functions marked is_sret=1: {sret_rdi[:5]}"
        )

    missed_nt = rctx.conn.execute(
        """
        SELECT t.type_id, t.qualified_name
        FROM dwarf_functions AS f
        INNER JOIN dwarf_types AS t ON f.return_type_id = t.type_id
        LEFT JOIN dwarf_parameters AS p ON p.function_id = f.function_id AND p.ordinal = 0
        WHERE f.address IS NOT NULL AND f.is_declaration = 0
          AND t.kind IN ('struct', 'class', 'union')
          AND t.byte_size IS NOT NULL AND t.byte_size <= 16
          AND t.is_non_trivial_for_calls = 0
        GROUP BY t.type_id
        HAVING SUM(CASE WHEN p.dwarf_reg = 4 THEN 1 ELSE 0 END) > 0
           AND SUM(CASE WHEN p.dwarf_reg = 5 THEN 1 ELSE 0 END) = 0
        """
    ).fetchall()
    if missed_nt:
        failures.append(
            f"{len(missed_nt)} <=16B RSI-only structs left trivial: {missed_nt[:5]}"
        )

    missed_thunks = rctx.conn.execute(
        """
        SELECT f.function_id, f.linkage_name
        FROM dwarf_functions AS f
        INNER JOIN dwarf_parameters AS p ON p.function_id = f.function_id AND p.ordinal = 0
        WHERE (f.linkage_name LIKE '_ZThn%' OR f.linkage_name LIKE '_ZTvn%')
          AND p.dwarf_reg = 4 AND f.is_sret = 0
        """
    ).fetchall()
    if missed_thunks:
        failures.append(
            f"{len(missed_thunks)} sret adjusting thunks missing is_sret=1: {missed_thunks[:5]}"
        )
    return failures


@extract_rule(
    "struct_member_bounds",
    binaries=(BinaryName.ATTILA_LINUX_64,),
    requires_dwarf=True,
)
def _rule_struct_member_bounds(rctx: ExtractCheckContext) -> list[str]:
    oob = rctx.conn.execute(
        """
        SELECT t.qualified_name, m.name, m.byte_offset, m.byte_size, t.byte_size
        FROM dwarf_members AS m
        INNER JOIN dwarf_types AS t ON t.type_id = m.parent_type_id
        WHERE m.is_layout_conflict = 0
          AND t.byte_size IS NOT NULL AND t.byte_size > 0
          AND (m.byte_offset < 0 OR m.byte_offset + m.byte_size > t.byte_size)
        """
    ).fetchall()
    if oob:
        return [
            f"{len(oob)} non-conflict struct members exceed parent byte_size: {oob[:5]}"
        ]
    return []


@extract_rule(
    "dwarf_globals_and_types_integrity",
    binaries=(BinaryName.ATTILA_LINUX_64,),
    requires_dwarf=True,
    requires_binary=True,
)
def _rule_dwarf_globals_and_types_integrity(rctx: ExtractCheckContext) -> list[str]:
    assert rctx.binary_path is not None
    failures: list[str] = []

    type_rows = {
        int(tid): (
            str(kind),
            str(qname),
            int(bsz) if bsz is not None else None,
            int(tt) if tt is not None else None,
            int(ac) if ac is not None else None,
            int(is_decl),
        )
        for tid, kind, qname, bsz, tt, ac, is_decl in rctx.conn.execute(
            "SELECT type_id, kind, qualified_name, byte_size, target_type_id, "
            "array_count, is_declaration FROM dwarf_types"
        ).fetchall()
    }

    # 1. Zero make_category_path truncation collisions across DTM-registered types
    reg_kinds = {"enum", "struct", "class", "union", "subroutine", "typedef"}
    full_ns_by_cat_leaf: dict[tuple[str, str], set[tuple[str, ...]]] = defaultdict(set)
    for kind, qname, _, _, _, _ in type_rows.values():
        if kind not in reg_kinds or "::" not in qname or len(qname) <= 120:
            continue
        ns, leaf = split_cpp_namespace(qname)
        ns_clean = tuple(p for p in ns if p)
        if not any(len(p) >= 120 for p in ns_clean):
            continue
        cat = str(make_category_path(str, ns_clean))
        full_ns_by_cat_leaf[(cat, leaf)].add(ns_clean)
    cat_collisions = [
        (cat, leaf, len(nss))
        for (cat, leaf), nss in full_ns_by_cat_leaf.items()
        if len(nss) > 1
    ]
    if cat_collisions:
        failures.append(
            f"{len(cat_collisions)} make_category_path truncation collisions across dwarf_types: "
            f"{cat_collisions[:5]}"
        )

    # 2. decltype(nullptr) primitive carries LP64 pointer width (8 B)
    bad_nullptr = [
        (tid, bsz)
        for tid, (kind, qname, bsz, _, _, _) in type_rows.items()
        if kind == "primitive" and qname == "decltype(nullptr)" and bsz != 8
    ]
    if bad_nullptr:
        failures.append(f"decltype(nullptr) primitive byte_size != 8: {bad_nullptr}")

    # 3. Cross-check dwarf_globals against ELF .symtab STT_OBJECT sizes and type kinds
    elf_obj_by_name: dict[str, tuple[int, int]] = {}
    elf_obj_by_addr: dict[int, int] = {}
    with rctx.binary_path.open("rb") as stream:
        elf = ELFFile(stream)
        for sec in elf.iter_sections():
            if str(sec["sh_type"]) not in ("SHT_SYMTAB", "SHT_DYNSYM"):
                continue
            for sym in sec.iter_symbols():
                val = int(sym["st_value"])
                sz = int(sym["st_size"])
                if (
                    val
                    and sz > 0
                    and str(sym["st_shndx"]) != "SHN_UNDEF"
                    and str(sym["st_info"]["type"]) == "STT_OBJECT"
                ):
                    if sym.name:
                        prev = elf_obj_by_name.get(sym.name)
                        if prev is None or sz > prev[1]:
                            elf_obj_by_name[sym.name] = (val, sz)
                    if sz > elf_obj_by_addr.get(val, 0):
                        elf_obj_by_addr[val] = sz

    def _unwrap(
        tid: int, *, include_array: bool
    ) -> tuple[str, str, int | None, int | None, int | None, int] | None:
        cur: int | None = tid
        stop_kinds = (
            ("typedef", "const", "volatile", "array")
            if include_array
            else ("typedef", "const", "volatile")
        )
        for _ in range(12):
            if cur is None or cur not in type_rows:
                return None
            row = type_rows[cur]
            if row[0] in stop_kinds:
                cur = row[3]
                continue
            return row
        return None

    ref_globals: list[tuple[str, str]] = []
    decl_globals: list[tuple[str, str, str]] = []
    oversized_globals: list[tuple[str, str, int, int]] = []
    unbounded_arr_globals: list[tuple[str, str, int, int]] = []

    for addr, lname, qname, tid, bsz in rctx.conn.execute(
        "SELECT address, linkage_name, qualified_name, type_id, byte_size FROM dwarf_globals"
    ).fetchall():
        va = int(addr)
        ut = _unwrap(int(tid), include_array=False)
        elem = _unwrap(int(tid), include_array=True)
        if ut is not None and ut[0] in ("reference", "rvalue_reference"):
            ref_globals.append((hex(va), str(qname)))
        if elem is not None and elem[5] == 1:
            decl_globals.append((hex(va), str(qname), elem[1]))

        elf_sz: int | None = None
        if lname is not None and str(lname) in elf_obj_by_name:
            sym_va, sym_sz = elf_obj_by_name[str(lname)]
            if sym_va == va:
                elf_sz = sym_sz
        if elf_sz is None:
            elf_sz = elf_obj_by_addr.get(va)

        if elf_sz is not None and bsz is not None:
            dg_sz = int(bsz)
            if elf_sz < dg_sz:
                oversized_globals.append((hex(va), str(qname), dg_sz, elf_sz))
            elif (
                ut is not None
                and ut[0] == "array"
                and ut[4] is None
                and dg_sz > 0
                and elf_sz % dg_sz == 0
            ):
                unbounded_arr_globals.append((hex(va), str(qname), dg_sz, elf_sz))

    if ref_globals:
        failures.append(
            f"{len(ref_globals)} reference-typed rows in dwarf_globals: {ref_globals[:5]}"
        )
    if decl_globals:
        failures.append(
            f"{len(decl_globals)} dwarf_globals resolve to declaration-only element types: "
            f"{decl_globals[:5]}"
        )
    if oversized_globals:
        failures.append(
            f"{len(oversized_globals)} dwarf_globals exceed ELF st_size: {oversized_globals[:5]}"
        )
    if unbounded_arr_globals:
        failures.append(
            f"{len(unbounded_arr_globals)} unbounded-array dwarf_globals truncated vs ELF st_size: "
            f"{unbounded_arr_globals[:5]}"
        )
    return failures


def _count_ghidra_sig_params(sig: str | None) -> int | None:
    if not sig:
        return None
    text = sig.rstrip()
    if not text.endswith(")"):
        return None
    depth = 0
    open_idx = -1
    for i in range(len(text) - 1, -1, -1):
        ch = text[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                open_idx = i
                break
    if open_idx < 0:
        return None
    inside = text[open_idx + 1 : -1].strip()
    if not inside or inside == "void":
        return 0
    d_ang = d_par = d_brk = 0
    count = 1
    for ch in inside:
        if ch == "<":
            d_ang += 1
        elif ch == ">":
            d_ang = max(0, d_ang - 1)
        elif ch == "(":
            d_par += 1
        elif ch == ")":
            d_par = max(0, d_par - 1)
        elif ch == "[":
            d_brk += 1
        elif ch == "]":
            d_brk = max(0, d_brk - 1)
        elif ch == "," and d_ang == 0 and d_par == 0 and d_brk == 0:
            count += 1
    return count


@extract_rule(
    "dwarf_ghidra_roundtrip",
    binaries=(BinaryName.ATTILA_LINUX_64,),
    requires_dwarf=True,
    requires_extract=True,
)
def _rule_dwarf_ghidra_roundtrip(rctx: ExtractCheckContext) -> list[str]:
    failures: list[str] = []

    type_rows: dict[
        int, tuple[str, str, int | None, int | None, int, int, int, str | None]
    ] = {
        int(tid): (
            str(kind),
            str(qname),
            int(bsz) if bsz is not None else None,
            int(tt) if tt is not None else None,
            int(is_decl),
            int(is_nt),
            int(is_stl),
            str(abi) if abi is not None else None,
        )
        for tid, kind, qname, bsz, tt, is_decl, is_nt, is_stl, abi in rctx.conn.execute(
            "SELECT type_id, kind, qualified_name, byte_size, target_type_id, "
            "is_declaration, is_non_trivial_for_calls, is_stl_stub, abi_class "
            "FROM dwarf_types"
        ).fetchall()
    }

    def _unwrap(
        tid: int,
    ) -> tuple[int, str, str, int | None, int | None, int, int, int, str | None] | None:
        cur: int | None = tid
        for _ in range(12):
            if cur is None or cur not in type_rows:
                return None
            row = type_rows[cur]
            if row[0] in ("typedef", "const", "volatile"):
                cur = row[3]
                continue
            return (cur, *row)
        return None

    # 1. Verify recursive empty structs carry abi_class = 'no_class' (anti-circular check)
    all_members_by_parent: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
    for ptid, mtid, is_art, mname in rctx.conn.execute(
        "SELECT parent_type_id, member_type_id, is_artificial, name FROM dwarf_members"
    ).fetchall():
        all_members_by_parent[int(ptid)].append((int(mtid), int(is_art), str(mname)))

    all_inh_by_derived: dict[int, list[tuple[int, int | None, int, int, int]]] = (
        defaultdict(list)
    )
    for dtid, btid, boff, is_virt, is_empty, has_tp in rctx.conn.execute(
        "SELECT derived_type_id, base_type_id, byte_offset, is_virtual, "
        "is_empty_base, has_tail_padding_overlap FROM dwarf_inheritance"
    ).fetchall():
        all_inh_by_derived[int(dtid)].append(
            (
                int(btid),
                int(boff) if boff is not None else None,
                int(is_virt),
                int(is_empty),
                int(has_tp),
            )
        )

    empty_memo: dict[int, bool] = {}

    def _is_recursive_empty(tid: int, visiting: set[int] | None = None) -> bool:
        if tid in empty_memo:
            return empty_memo[tid]
        if visiting is None:
            visiting = set()
        if tid in visiting or tid not in type_rows:
            return False
        kind, _, bsz, _, is_decl, is_nt, is_stl, _ = type_rows[tid]
        if (
            kind not in ("struct", "class")
            or is_decl != 0
            or is_nt != 0
            or is_stl != 0
            or bsz is None
            or bsz <= 0
            or bsz > 16
        ):
            empty_memo[tid] = False
            return False
        visiting.add(tid)
        ok_bases = all(
            is_virt == 0 and _is_recursive_empty(btid, visiting)
            for btid, _, is_virt, _, _ in all_inh_by_derived.get(tid, ())
        )
        ok_members = True
        for mtid, is_art, mname in all_members_by_parent.get(tid, ()):
            if is_art and mname.startswith("_vptr"):
                ok_members = False
                break
            um = _unwrap(mtid)
            if um is None or not _is_recursive_empty(um[0], visiting):
                ok_members = False
                break
        visiting.remove(tid)
        empty_memo[tid] = ok_bases and ok_members
        return empty_memo[tid]

    misclassified_empty = [
        (tid, type_rows[tid][1], type_rows[tid][7])
        for tid in type_rows
        if _is_recursive_empty(tid) and type_rows[tid][7] != "no_class"
    ]
    if misclassified_empty:
        failures.append(
            f"{len(misclassified_empty)} recursive empty structs missing abi_class='no_class': "
            f"{misclassified_empty[:5]}"
        )

    def _is_phantom(
        pname: str | None, is_art: int, is_obj: int, skind: str, ptid: int
    ) -> bool:
        if pname == "__in_chrg" and is_art and not is_obj:
            return True
        if skind != "none":
            return False
        ut = _unwrap(ptid)
        if ut is None:
            return False
        if ut[1] == "primitive" and ut[2] == "void":
            return True
        return ut[8] == "no_class"

    # 2. DWARF canonical arity <-> Ghidra `functions.signature` on concrete functions
    gh_sigs: dict[int, str | None] = {
        int(addr): str(sig) if sig is not None else None
        for addr, sig in rctx.conn.execute(
            "SELECT address, signature FROM functions"
        ).fetchall()
    }
    conc_by_addr: dict[int, list[tuple[int, str, int, int]]] = defaultdict(list)
    for fid, addr, qname, is_sret, is_var in rctx.conn.execute(
        "SELECT function_id, address, qualified_name, is_sret, is_variadic "
        "FROM dwarf_functions WHERE address IS NOT NULL AND is_declaration = 0"
    ).fetchall():
        conc_by_addr[int(addr)].append(
            (int(fid), str(qname), int(is_sret), int(is_var))
        )

    params_by_fid: dict[int, list[tuple[str | None, int, int, str, int]]] = defaultdict(
        list
    )
    for fid, pname, is_art, is_obj, skind, ptid in rctx.conn.execute(
        "SELECT function_id, name, is_artificial, is_object_pointer, storage_kind, type_id "
        "FROM dwarf_parameters ORDER BY function_id, ordinal"
    ).fetchall():
        params_by_fid[int(fid)].append(
            (
                str(pname) if pname is not None else None,
                int(is_art),
                int(is_obj),
                str(skind),
                int(ptid),
            )
        )

    arity_mismatches: list[tuple[str, str, int, int]] = []
    for addr, cands in conc_by_addr.items():
        if len(cands) != 1 or addr not in gh_sigs:
            continue
        fid, qname, is_sret, is_var = cands[0]
        if is_var:
            continue
        gh_cnt = _count_ghidra_sig_params(gh_sigs[addr])
        if gh_cnt is None:
            continue
        exp_cnt = 1 if is_sret else 0
        for pname, is_art, is_obj, skind, ptid in params_by_fid.get(fid, ()):
            if not _is_phantom(pname, is_art, is_obj, skind, ptid):
                exp_cnt += 1
        if exp_cnt != gh_cnt:
            arity_mismatches.append((hex(addr), qname, exp_cnt, gh_cnt))
    if arity_mismatches:
        failures.append(
            f"{len(arity_mismatches)} concrete functions disagree on DWARF vs Ghidra signature arity: "
            f"{arity_mismatches[:5]}"
        )

    # 3. Vtable slot canonical arity <-> concrete target `functions.signature`
    vt_arity_diffs: list[tuple[str, int, str, int, int]] = []
    vt_sret_by_fid = {
        int(fid): (int(is_sret), int(is_var))
        for fid, is_sret, is_var in rctx.conn.execute(
            "SELECT DISTINCT f.function_id, f.is_sret, f.is_variadic "
            "FROM dwarf_functions AS f "
            "INNER JOIN dwarf_vtable_entries AS v ON v.function_id = f.function_id"
        ).fetchall()
    }
    for ctid, slot, mname, fid, taddr in rctx.conn.execute(
        "SELECT class_type_id, slot_index, method_name, function_id, target_address "
        "FROM dwarf_vtable_entries "
        "WHERE function_id IS NOT NULL AND target_address IS NOT NULL AND is_pure_virtual = 0"
    ).fetchall():
        fid_i = int(fid)
        taddr_i = int(taddr)
        if fid_i not in vt_sret_by_fid or taddr_i not in gh_sigs:
            continue
        is_sret, is_var = vt_sret_by_fid[fid_i]
        if is_var:
            continue
        gh_cnt = _count_ghidra_sig_params(gh_sigs[taddr_i])
        if gh_cnt is None:
            continue
        slot_cnt = 1 if is_sret else 0
        for pname, is_art, is_obj, skind, ptid in params_by_fid.get(fid_i, ()):
            if not _is_phantom(pname, is_art, is_obj, skind, ptid):
                slot_cnt += 1
        if slot_cnt != gh_cnt:
            cname = type_rows[int(ctid)][1] if int(ctid) in type_rows else str(ctid)
            vt_arity_diffs.append((cname, int(slot), str(mname), slot_cnt, gh_cnt))
    if vt_arity_diffs:
        failures.append(
            f"{len(vt_arity_diffs)} vtable slots disagree on canonical arity vs target signature: "
            f"{vt_arity_diffs[:5]}"
        )

    # 4. Secondary `_vptr` owner resolution + zero untyped `_vptr_*[N](` calls in pseudocode
    vt_classes = {
        int(r[0])
        for r in rctx.conn.execute(
            "SELECT DISTINCT class_type_id FROM dwarf_vtable_entries"
        ).fetchall()
    }
    untyped_vptr_calls = [
        (hex(int(addr)), m.group(0))
        for addr, code in rctx.conn.execute(
            "SELECT function_address, c_code FROM pseudocode "
            "WHERE status = 'ok' AND c_code LIKE '%_vptr_%[%'"
        ).fetchall()
        if code and (m := _UNTYPED_SEC_VPTR_CALL_RE.search(str(code))) is not None
    ]
    if untyped_vptr_calls:
        failures.append(
            f"{len(untyped_vptr_calls)} pseudocode functions invoke untyped secondary _vptr_*[N](: "
            f"{untyped_vptr_calls[:5]}"
        )

    direct_vptrs: dict[int, list[int]] = defaultdict(list)
    for ptid, moff in rctx.conn.execute(
        "SELECT m.parent_type_id, m.byte_offset "
        "FROM dwarf_members AS m "
        "INNER JOIN dwarf_types AS t ON t.type_id = m.parent_type_id "
        "WHERE t.is_referenced = 1 AND t.is_stl_stub = 0 AND t.is_declaration = 0 "
        "  AND m.is_layout_conflict = 0 AND m.is_artificial = 1 AND m.name LIKE '_vptr%'"
    ).fetchall():
        direct_vptrs[int(ptid)].append(int(moff))

    unresolved_sec_vptrs: list[tuple[str, int]] = []
    for root_tid, row in type_rows.items():
        if row[0] not in ("struct", "class") or row[4] != 0 or row[6] != 0:
            continue
        vptr_offs: set[int] = set()

        def _collect_vptr_offs(
            cur_tid: int, base_off: int, seen: set[int], out: set[int] = vptr_offs
        ) -> None:
            if cur_tid in seen:
                return
            seen.add(cur_tid)
            for btid, boff, is_virt, is_empty, has_tp in all_inh_by_derived.get(
                cur_tid, ()
            ):
                if is_virt == 0 and is_empty == 0 and has_tp == 0 and boff is not None:
                    _collect_vptr_offs(btid, base_off + boff, seen, out)
            for moff in direct_vptrs.get(cur_tid, ()):
                off = base_off + moff
                if off > 0:
                    out.add(off)
            seen.remove(cur_tid)

        _collect_vptr_offs(root_tid, 0, set())
        for target_off in sorted(vptr_offs):
            queue: deque[tuple[int, int]] = deque([(root_tid, 0)])
            visited: set[tuple[int, int]] = {(root_tid, 0)}
            found_owner = False
            while queue:
                tid_q, boff_q = queue.popleft()
                if tid_q != root_tid and boff_q == target_off and tid_q in vt_classes:
                    found_owner = True
                    break
                for btid, boff, is_virt, is_empty, _ in all_inh_by_derived.get(
                    tid_q, ()
                ):
                    if is_virt != 0 or is_empty != 0 or boff is None:
                        continue
                    nxt = (btid, boff_q + boff)
                    if nxt[1] <= target_off and nxt not in visited:
                        visited.add(nxt)
                        queue.append(nxt)
            if not found_owner:
                unresolved_sec_vptrs.append((row[1], target_off))
    if unresolved_sec_vptrs:
        failures.append(
            f"{len(unresolved_sec_vptrs)} non-zero _vptr fields have no vtable-bearing owner base: "
            f"{unresolved_sec_vptrs[:5]}"
        )

    return failures


def _infer_spec_for_db(
    ctx: WorkspaceContext, db_path: Path, conn: sqlite3.Connection
) -> BinarySpec:
    tables = {
        str(r[0])
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    }
    if "meta" in tables:
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        if "binary" in meta:
            return BINARY_SPECS[BinaryName(str(meta["binary"]))]
    for bname in BinaryName:
        if bname.value in db_path.name:
            return BINARY_SPECS[bname]
    if "dwarf_functions" in tables:
        return BINARY_SPECS[BinaryName.ATTILA_LINUX_64]
    raise ValueError(
        f"Cannot infer target binary for {db_path}; pass binary name or ensure meta.binary is set."
    )


def check_single_extract_db(
    ctx: WorkspaceContext, db_path: Path, spec: BinarySpec | None = None
) -> bool:
    if not db_path.is_file():
        print(f"[FAIL] Extract DB not found: {db_path}")
        return False

    started = time.monotonic()
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        resolved_spec = spec or _infer_spec_for_db(ctx, db_path, conn)
        tables = frozenset(
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        )
        staged_bin = ctx.paths.staged_binary_path(resolved_spec.name)
        binary_path = staged_bin if staged_bin.is_file() else None
        is_workspace_extract = (
            db_path.resolve().parent == ctx.paths.extract_dir.resolve()
        )
        has_core_tables = (
            "functions" in tables and "pseudocode" in tables and "meta" in tables
        )
        has_populated_extract = False
        if has_core_tables:
            meta_cnt = int(conn.execute("SELECT COUNT(*) FROM meta").fetchone()[0])
            fn_cnt = int(conn.execute("SELECT COUNT(*) FROM functions").fetchone()[0])
            has_populated_extract = is_workspace_extract or meta_cnt > 0 or fn_cnt > 0
        rctx = ExtractCheckContext(
            spec=resolved_spec,
            db_path=db_path,
            conn=conn,
            binary_path=binary_path,
            tables=tables,
            has_extract=has_populated_extract,
        )

        print(
            f"==> Checking extract DB: {db_path} ({resolved_spec.name.value}, {resolved_spec.arch.value})"
        )
        all_passed = True
        ran = 0
        for rule in _RULES:
            if rule.arch is not None and rule.arch is not resolved_spec.arch:
                continue
            if rule.binaries is not None and resolved_spec.name not in rule.binaries:
                continue
            if rule.requires_dwarf and not rctx.has_dwarf:
                continue
            if rule.requires_extract and not rctx.has_extract:
                continue
            if rule.requires_binary and rctx.binary_path is None:
                print(f"  [SKIP] {rule.name} (staged binary not found)")
                continue

            t0 = time.monotonic()
            violations = rule.fn(rctx)
            dt = time.monotonic() - t0
            ran += 1
            if violations:
                all_passed = False
                print(f"  [FAIL] {rule.name} ({dt:.2f}s)")
                for v in violations:
                    print(f"         - {v}")
            else:
                print(f"  [PASS] {rule.name} ({dt:.2f}s)")

        total_dt = time.monotonic() - started
        state = "PASS" if all_passed and ran > 0 else "FAIL"
        print(f"Result [{state}]: {ran} rules checked in {total_dt:.2f}s")
        return all_passed and ran > 0


def _percentile(sorted_values: Sequence[int], ratio: float) -> int | None:
    if not sorted_values:
        return None
    idx = int((len(sorted_values) - 1) * ratio)
    return int(sorted_values[idx])


def _collect_pseudocode_report_sections(
    conn: sqlite3.Connection,
) -> tuple[
    dict[str, int], dict[str, int], list[dict[str, object]], dict[str, int | None]
]:
    statuses = {
        str(status): int(cnt)
        for status, cnt in conn.execute(
            "SELECT status, COUNT(*) FROM pseudocode GROUP BY status ORDER BY status ASC"
        ).fetchall()
    }
    sum_exprs = ", ".join(
        "COALESCE(SUM(CASE WHEN instr(c_code, ?) > 0 THEN 1 ELSE 0 END), 0)"
        for _ in _REPORT_WARNING_SUBSTRINGS
    )
    warn_row = conn.execute(
        f"SELECT {sum_exprs} FROM pseudocode WHERE c_code IS NOT NULL",
        _REPORT_WARNING_SUBSTRINGS,
    ).fetchone()
    warning_counts = {
        token: int(warn_row[idx]) if warn_row is not None else 0
        for idx, token in enumerate(_REPORT_WARNING_SUBSTRINGS)
    }

    error_buckets: Counter[str] = Counter()
    for raw_msg, cnt in conn.execute(
        "SELECT error_message, COUNT(*) FROM pseudocode "
        "WHERE error_message IS NOT NULL GROUP BY error_message"
    ).fetchall():
        first_line = (
            str(raw_msg).strip().splitlines()[0].strip() if str(raw_msg).strip() else ""
        )
        bucket = first_line or "<empty>"
        error_buckets[bucket] += int(cnt)
    top_errors: list[dict[str, object]] = [
        {"message": msg, "count": cnt}
        for msg, cnt in sorted(error_buckets.items(), key=lambda kv: (-kv[1], kv[0]))[
            :10
        ]
    ]

    ms_values = [
        int(row[0])
        for row in conn.execute(
            "SELECT decompile_ms FROM pseudocode WHERE status != 'skipped' ORDER BY decompile_ms ASC"
        ).fetchall()
    ]
    ms_stats: dict[str, int | None] = {
        "count": len(ms_values),
        "p50": _percentile(ms_values, 0.50),
        "p95": _percentile(ms_values, 0.95),
        "max": ms_values[-1] if ms_values else None,
    }
    return statuses, warning_counts, top_errors, ms_stats


def collect_extract_report(
    ctx: WorkspaceContext,
    db_path: Path,
    spec: BinarySpec | None = None,
) -> dict[str, object]:
    """Collect a read-only summary report from an extracted or staging SQLite database."""
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        resolved_spec = spec
        if resolved_spec is None:
            try:
                resolved_spec = _infer_spec_for_db(ctx, db_path, conn)
            except ValueError:
                resolved_spec = None
        tables = sorted(
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        )
        meta: dict[str, str] = (
            {
                str(k): str(v)
                for k, v in conn.execute(
                    "SELECT key, value FROM meta ORDER BY key ASC"
                ).fetchall()
            }
            if "meta" in tables
            else {}
        )
        row_counts: dict[str, int] = {
            tbl: int(conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0])
            for tbl in tables
        }
        if "pseudocode" in tables:
            statuses, warning_counts, top_errors, ms_stats = (
                _collect_pseudocode_report_sections(conn)
            )
        else:
            statuses = {}
            warning_counts = dict.fromkeys(_REPORT_WARNING_SUBSTRINGS, 0)
            top_errors = []
            ms_stats = {"count": 0, "p50": None, "p95": None, "max": None}

    return {
        "binary": resolved_spec.name.value if resolved_spec is not None else None,
        "db_path": str(db_path),
        "file_size_bytes": db_path.stat().st_size,
        "meta": meta,
        "row_counts": row_counts,
        "pseudocode_statuses": statuses,
        "warning_function_counts": warning_counts,
        "top_error_buckets": top_errors,
        "decompile_ms_stats": ms_stats,
    }


def _write_report_json(report_path: Path, payload: dict[str, object]) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = report_path.with_suffix(".report.json.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(report_path)


def _print_extract_report_summary(
    report: dict[str, object], report_path: Path | None
) -> None:
    size_bytes = report["file_size_bytes"]
    row_counts = report["row_counts"]
    statuses = report["pseudocode_statuses"]
    warnings = report["warning_function_counts"]
    top_errors = report["top_error_buckets"]
    ms_stats = report["decompile_ms_stats"]
    assert isinstance(size_bytes, int)
    assert isinstance(row_counts, dict)
    assert isinstance(statuses, dict)
    assert isinstance(warnings, dict)
    assert isinstance(top_errors, list)
    assert isinstance(ms_stats, dict)

    size_mib = size_bytes / (1024 * 1024)
    print(f"  size:       {size_mib:.2f} MiB ({size_bytes} B)")
    core_order = ("sections", "functions", "pseudocode", "symbols", "strings", "xrefs")
    core_summary = ", ".join(
        f"{tbl}={row_counts[tbl]}" for tbl in core_order if tbl in row_counts
    )
    if core_summary:
        print(f"  rows:       {core_summary}")
    extra_tables = [
        f"{tbl}={cnt}"
        for tbl, cnt in row_counts.items()
        if tbl not in (*core_order, "meta")
    ]
    if extra_tables:
        print(f"  extra_rows: {', '.join(extra_tables)}")
    if statuses:
        status_summary = ", ".join(f"{k}={v}" for k, v in statuses.items())
        print(f"  pseudocode: {status_summary}")
    warn_summary = ", ".join(f"{k}={v}" for k, v in warnings.items())
    print(f"  warnings:   {warn_summary}")
    print(
        f"  decompile_ms: count={ms_stats['count']}, p50={ms_stats['p50']}, "
        f"p95={ms_stats['p95']}, max={ms_stats['max']}"
    )
    if top_errors:
        print("  top_errors:")
        for item in top_errors:
            assert isinstance(item, dict)
            print(f"    - ({item['count']}) {item['message']}")
    if report_path is not None:
        print(f"  saved:      {report_path}")


def _parse_args(
    ctx: WorkspaceContext, args: Sequence[str]
) -> tuple[bool, list[tuple[Path, BinarySpec | None, bool]]]:
    report_mode = False
    raw_targets: list[str] = []
    for raw in args:
        if raw == "--report":
            report_mode = True
        elif raw.startswith("-"):
            raise ValueError(f"Unknown option: {raw}")
        else:
            raw_targets.append(raw)

    targets: list[tuple[Path, BinarySpec | None, bool]] = []
    if not raw_targets:
        for bname in active_binaries(ctx.config):
            cand = ctx.paths.extract_db_path(bname)
            if cand.is_file():
                targets.append((cand, BINARY_SPECS[bname], True))
    else:
        for raw in raw_targets:
            if raw in BinaryName._value2member_map_:
                bname = BinaryName(raw)
                targets.append(
                    (ctx.paths.extract_db_path(bname), BINARY_SPECS[bname], True)
                )
            else:
                targets.append((Path(raw), None, False))
    return report_mode, targets


def _run_report(
    ctx: WorkspaceContext, targets: Sequence[tuple[Path, BinarySpec | None, bool]]
) -> int:
    ok = True
    started = time.monotonic()
    for db_path, spec, is_named in targets:
        if not db_path.is_file():
            print(f"[ERROR] Extract DB not found: {db_path}", file=sys.stderr)
            ok = False
            continue
        t0 = time.monotonic()
        label = spec.name.value if spec is not None else db_path.name
        print(f"==> Reporting extract DB: {db_path} ({label})")
        report = collect_extract_report(ctx, db_path, spec)
        report_path = (
            ctx.paths.extract_report_path(spec.name)
            if is_named and spec is not None
            else None
        )
        if report_path is not None:
            _write_report_json(report_path, report)
        _print_extract_report_summary(report, report_path)
        print(f"  done in {time.monotonic() - t0:.2f}s")
    print(f"Report completed in {time.monotonic() - started:.2f}s")
    return 0 if ok else 1


def run_check_extract(repo_root: Path, args: Sequence[str]) -> int:
    ctx = WorkspaceContext.from_root(repo_root)
    try:
        report_mode, targets = _parse_args(ctx, args)
    except ValueError as exc:
        print(
            f"Usage: check extract [--report] [binary_or_db...]\nError: {exc}",
            file=sys.stderr,
        )
        return 2

    if not targets:
        print(f"No extracted SQLite databases found in {ctx.paths.extract_dir}")
        return 1

    if report_mode:
        return _run_report(ctx, targets)

    ok = True
    for db_path, spec, _is_named in targets:
        if not check_single_extract_db(ctx, db_path, spec):
            ok = False
    return 0 if ok else 1
