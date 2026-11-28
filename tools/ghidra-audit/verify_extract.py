#!/usr/bin/env python3
"""Zero-JVM SQLite Golden Set and 100%-binary anomaly census verifier."""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import time
from collections import Counter
from contextlib import closing
from pathlib import Path
from typing import Any

import audit_common

DEFAULT_EXTRACT_DB = (
    audit_common.REPO_ROOT / ".twdll" / "extract" / "ghidra_attila_linux_64.sqlite"
)
DEFAULT_GOLDEN_PATH = audit_common.AUDIT_DIR / "golden_set.json"

_ANOMALY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("in_reg", re.compile(r"\bin_(?:R[A-Z0-9]+|E[A-Z]{2}|XMM\d+)\b")),
    ("extraout", re.compile(r"\bextraout_[A-Za-z0-9_]+\b")),
    ("unaff", re.compile(r"\bunaff_[A-Za-z0-9_]+\b")),
    ("raw_vcall", re.compile(r"\(\*\*\(code \*\*\)\(\*")),
    ("halt_baddata", re.compile(r"\bhalt_baddata\b")),
    ("warning_comment", re.compile(r"/\* WARNING:")),
    ("concat_sub", re.compile(r"\b(?:CONCAT\d+|SUB168)\b")),
    ("field_0x", re.compile(r"\bfield_0x[0-9a-fA-F]+\b")),
)
_DAT_RE = re.compile(r"\bDAT_([0-9a-fA-F]{6,16})\b")


def _connect_readonly(db_path: Path) -> sqlite3.Connection:
    if not db_path.is_file():
        raise FileNotFoundError(f"Extracted SQLite DB not found: {db_path}")
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    return sqlite3.connect(uri, uri=True)


def verify_golden(
    db_path: Path,
    golden_path: Path = DEFAULT_GOLDEN_PATH,
) -> dict[str, Any]:
    """Verify Pass 1-4 error budgets and all pinned Golden Set regex assertions."""
    started = time.monotonic()
    golden = json.loads(golden_path.read_text(encoding="utf-8"))
    failures: list[str] = []

    with closing(_connect_readonly(db_path)) as conn:
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        if meta.get("completed") != "true":
            failures.append(
                f"meta.completed={meta.get('completed')!r} (expected 'true')"
            )

        report_raw = meta.get("dwarf_injection_report")
        if report_raw:
            pass_stats = json.loads(report_raw)
            budgets = golden["pass_error_budgets"]
            p1_errs = sum(pass_stats["pass1"].get("error_counts", {}).values())
            if p1_errs > budgets["pass1_types"]["total"]:
                failures.append(
                    f"pass1 total errors {p1_errs} > {budgets['pass1_types']['total']}"
                )
            for pass_key, budget_map in (
                ("pass2", budgets["pass2_layouts"]),
                ("pass3", budgets["pass3_signatures"]),
                ("pass4", budgets["pass4_locals"]),
            ):
                err_counts = pass_stats[pass_key].get("error_counts", {})
                for err_name, limit in budget_map.items():
                    actual = int(err_counts.get(err_name, 0))
                    if actual > limit:
                        failures.append(f"{pass_key}.{err_name}={actual} > {limit}")

        for item in golden["functions"]:
            addr = int(item["address"], 16)
            row = conn.execute(
                "SELECT status, c_code FROM pseudocode WHERE function_address = ?",
                (addr,),
            ).fetchone()
            if row is None:
                failures.append(f"{item['address']} missing from pseudocode table")
                continue
            status, c_code = str(row[0]), str(row[1] or "")
            if item.get("require_decompile_ok") and status != "ok":
                failures.append(f"{item['address']} ({item['name']}) status={status}")
            for pat in item.get("must_contain_regex", []):
                if not re.search(pat, c_code):
                    failures.append(f"{item['address']} missing pattern {pat!r}")
            for pat in item.get("must_not_contain_regex", []):
                if re.search(pat, c_code):
                    failures.append(
                        f"{item['address']} matched forbidden pattern {pat!r}"
                    )

    return {
        "mode": "golden",
        "db_path": str(db_path),
        "passed": len(failures) == 0,
        "checked_functions": len(golden["functions"]),
        "failures": failures,
        "duration_seconds": round(time.monotonic() - started, 3),
    }


def _load_mutable_data_ranges(conn: sqlite3.Connection) -> list[tuple[int, int]]:
    rows = conn.execute(
        "SELECT name, start_address, end_address FROM sections "
        "WHERE is_write = 1 AND is_exec = 0"
    ).fetchall()
    return [(int(s), int(e)) for _, s, e in rows]


def _in_ranges(addr: int, ranges: list[tuple[int, int]]) -> bool:
    return any(start <= addr <= end for start, end in ranges)


def run_census(db_path: Path, *, top_n: int = 20) -> dict[str, Any]:
    """Stream 100% of extracted functions and compute anomaly counts and top caller clusters."""
    started = time.monotonic()
    status_counts: Counter[str] = Counter()
    anomaly_funcs: Counter[str] = Counter()
    cluster_counts: Counter[tuple[str, str]] = Counter()
    anomalous_addrs: list[tuple[int, str, int]] = []

    with closing(_connect_readonly(db_path)) as conn:
        mutable_ranges = _load_mutable_data_ranges(conn)
        cursor = conn.execute(
            "SELECT p.function_address, p.status, p.c_code, f.name, f.namespace "
            "FROM pseudocode AS p "
            "INNER JOIN functions AS f ON f.address = p.function_address"
        )
        for addr_i, status_s, c_code_s, name_s, ns_s in cursor:
            status = str(status_s)
            status_counts[status] += 1
            if status != "ok" or not c_code_s:
                continue
            c_code = str(c_code_s)
            hits = 0
            for label, pat in _ANOMALY_PATTERNS:
                if pat.search(c_code):
                    anomaly_funcs[label] += 1
                    hits += 1
            if mutable_ranges:
                for m in _DAT_RE.finditer(c_code):
                    if _in_ranges(int(m.group(1), 16), mutable_ranges):
                        anomaly_funcs["dat_mutable"] += 1
                        hits += 1
                        break
            if hits > 0:
                qname = f"{ns_s}::{name_s}" if ns_s else str(name_s)
                tier = audit_common.classify_namespace_tier(qname)
                skel = audit_common.normalize_template_skeleton(qname)
                cluster_counts[(tier, skel)] += 1
                anomalous_addrs.append((int(addr_i), qname, hits))

        anomalous_addrs.sort(key=lambda item: item[2], reverse=True)
        top_callees: list[dict[str, Any]] = []
        for addr_i, qname, hits in anomalous_addrs[:top_n]:
            callers = int(
                conn.execute(
                    "SELECT COUNT(DISTINCT from_function_address) FROM xrefs "
                    "WHERE to_address = ? AND ref_type = 'call'",
                    (addr_i,),
                ).fetchone()[0]
            )
            top_callees.append(
                {
                    "address": hex(addr_i),
                    "name": qname,
                    "anomaly_kinds": hits,
                    "caller_count": callers,
                }
            )

    return {
        "mode": "census",
        "db_path": str(db_path),
        "status_counts": dict(status_counts),
        "anomaly_function_counts": dict(anomaly_funcs),
        "top_clusters": [
            {"tier": tier, "skeleton": skel, "count": cnt}
            for (tier, skel), cnt in cluster_counts.most_common(top_n)
        ],
        "top_anomalous_callees": top_callees,
        "duration_seconds": round(time.monotonic() - started, 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_EXTRACT_DB)
    parser.add_argument("--mode", choices=("golden", "census"), default="golden")
    parser.add_argument("--golden", type=Path, default=DEFAULT_GOLDEN_PATH)
    parser.add_argument("--top", type=int, default=20)
    parser.add_argument("--json", dest="json_output", action="store_true")
    args = parser.parse_args()

    result = (
        verify_golden(args.db, args.golden)
        if args.mode == "golden"
        else run_census(args.db, top_n=args.top)
    )
    if args.json_output:
        print(json.dumps(result, indent=2))
    elif args.mode == "golden":
        state = "PASS" if result["passed"] else "FAIL"
        print(
            f"Golden Gate [{state}]: {result['checked_functions']} functions in "
            f"{result['duration_seconds']:.3f}s"
        )
        for failure in result["failures"]:
            print(f"  - {failure}")
    else:
        print(
            f"Census complete in {result['duration_seconds']:.2f}s | "
            f"status={result['status_counts']}"
        )
        print(
            "Anomalies (functions):",
            json.dumps(result["anomaly_function_counts"], indent=2),
        )
    return 0 if result.get("passed", True) else 1


if __name__ == "__main__":
    sys.exit(main())
