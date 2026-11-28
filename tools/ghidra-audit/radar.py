#!/usr/bin/env python3
"""Zero-LLM Ugliness Radar over 100% of extracted pseudocode + chunk builder for Flash swarm."""

from __future__ import annotations

import argparse
import json
import random
import re
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import audit_common

DEFAULT_EXTRACT_DB = (
    audit_common.REPO_ROOT / ".twdll" / "extract" / "ghidra_attila_linux_64.sqlite"
)
DEFAULT_RUNS_DIR = audit_common.AUDIT_DIR / "runs"
DEFAULT_ALLOWLIST_PATH = audit_common.AUDIT_DIR / "noise_allowlist.json"

_GAMEPLAY_TIERS = frozenset({"core", "engine"})

_RADAR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("in_reg", re.compile(r"\bin_(?:R[A-Z0-9]+|E[A-Z]{2}|XMM\d+)\b")),
    ("extraout", re.compile(r"\bextraout_[A-Za-z0-9_]+\b")),
    ("unaff", re.compile(r"\bunaff_[A-Za-z0-9_]+\b")),
    ("raw_vcall", re.compile(r"\(\*\*\(code \*\*\)\(\*")),
    ("halt_baddata", re.compile(r"\bhalt_baddata\b")),
    ("field_0x", re.compile(r"\bfield_0x[0-9a-fA-F]+\b")),
    ("raw_ptr_offset", re.compile(r"\*\([A-Za-z0-9_ *]+\)\([^;\n]+ \+ 0x[0-9a-fA-F]+\)")),
    ("concat_sub", re.compile(r"\b(?:CONCAT\d+|SUB168)\b")),
)
_DAT_RE = re.compile(r"\b_?DAT_([0-9a-fA-F]{6,16})\b")
_WARNING_RE = re.compile(r"/\*\s*WARNING:\s*([^\n*]+?)\s*\*/")
_HEX_RE = re.compile(r"0x[0-9a-fA-F]+")


def _connect_readonly(db_path: Path) -> sqlite3.Connection:
    if not db_path.is_file():
        raise FileNotFoundError(f"Extracted SQLite DB not found: {db_path}")
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    return sqlite3.connect(uri, uri=True)


def _normalize_warning(raw: str) -> str:
    return _HEX_RE.sub("0xHEX", " ".join(raw.split()))


def _load_mutable_ranges(conn: sqlite3.Connection) -> list[tuple[int, int]]:
    rows = conn.execute(
        "SELECT start_address, end_address FROM sections WHERE is_write = 1 AND is_exec = 0"
    ).fetchall()
    return [(int(s), int(e)) for s, e in rows]


def _in_ranges(addr: int, ranges: list[tuple[int, int]]) -> bool:
    return any(s <= addr <= e for s, e in ranges)


def _find_previous_scoreboard(runs_dir: Path, current_run_dir: Path) -> dict[str, Any] | None:
    if not runs_dir.is_dir():
        return None
    candidates = sorted(
        (p for p in runs_dir.glob("radar_*") if p.is_dir() and p != current_run_dir),
        reverse=True,
    )
    for cand in candidates:
        sb = cand / "scoreboard.json"
        if sb.is_file():
            try:
                return json.loads(sb.read_text(encoding="utf-8"))
            except Exception:
                continue
    return None


def _compute_delta(
    current: dict[str, int],
    previous: dict[str, int] | None,
) -> dict[str, int]:
    if not previous:
        return {}
    keys = set(current) | set(previous)
    return {k: current.get(k, 0) - previous.get(k, 0) for k in sorted(keys)}


def _load_dwarf_facts_for_addrs(
    conn: sqlite3.Connection,
    addrs: list[int],
) -> dict[int, str]:
    if not addrs:
        return {}
    has_dwarf = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dwarf_functions'"
    ).fetchone()
    if not has_dwarf:
        return {}

    facts: dict[int, str] = {}
    placeholders = ",".join("?" for _ in addrs)
    fn_rows = conn.execute(
        f"SELECT function_id, address, qualified_name, byte_size, is_sret "
        f"FROM dwarf_functions WHERE address IN ({placeholders})",
        addrs,
    ).fetchall()
    fn_by_addr: dict[int, tuple[int, str, int | None, int]] = {}
    for fid, addr_val, qn, bsz, is_sret in fn_rows:
        fn_by_addr[int(addr_val)] = (
            int(fid),
            str(qn),
            int(bsz) if bsz is not None else None,
            int(is_sret),
        )

    fids = [v[0] for v in fn_by_addr.values()]
    params_by_fid: dict[int, list[str]] = defaultdict(list)
    if fids:
        p_ph = ",".join("?" for _ in fids)
        for fid, pname, skind, rname in conn.execute(
            f"SELECT function_id, name, storage_kind, reg_name "
            f"FROM dwarf_parameters WHERE function_id IN ({p_ph}) ORDER BY ordinal",
            fids,
        ).fetchall():
            label = pname or "?"
            if rname:
                label = f"{label}:{rname}"
            elif skind and skind != "none":
                label = f"{label}:{skind}"
            params_by_fid[int(fid)].append(label)

    for addr, (fid, qn, bsz, is_sret) in fn_by_addr.items():
        p_str = ", ".join(params_by_fid.get(fid, ())) or "none"
        facts[addr] = (
            f"/* DWARF-FACTS: qualified_name={qn} | dwarf_bytes={bsz} | "
            f"is_sret={is_sret} | params=[{p_str}] */"
        )
    return facts


def run_radar(
    db_path: Path,
    runs_dir: Path,
    *,
    allowlist_path: Path = DEFAULT_ALLOWLIST_PATH,
    targeted_chunks: int = 8,
    blind_chunks: int = 2,
    funcs_per_chunk: int = 12,
    seed: int = 42,
    max_lines: int = 220,
) -> dict[str, Any]:
    started = time.monotonic()
    allowlist = (
        json.loads(allowlist_path.read_text(encoding="utf-8"))
        if allowlist_path.is_file()
        else {}
    )
    ignored_warn_subs: tuple[str, ...] = tuple(allowlist.get("ignored_warning_substrings", ()))

    ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    run_dir = runs_dir / f"radar_{ts}"
    chunks_dir = run_dir / "chunks"
    chunks_dir.mkdir(parents=True, exist_ok=True)

    status_counts: Counter[str] = Counter()
    pattern_counts: Counter[str] = Counter()
    warning_counts: Counter[str] = Counter()
    cluster_counts: Counter[tuple[str, str, str]] = Counter()

    # Candidate pools for sampling: pattern -> list of (priority_gameplay, addr, qname, line_count)
    targeted_pool: dict[str, list[tuple[int, int, str, int]]] = defaultdict(list)
    blind_gameplay_pool: list[tuple[int, str, int]] = []

    with closing(_connect_readonly(db_path)) as conn:
        mutable_ranges = _load_mutable_ranges(conn)
        cursor = conn.execute(
            "SELECT p.function_address, p.status, p.c_code, p.line_count, f.name, f.namespace "
            "FROM pseudocode AS p "
            "INNER JOIN functions AS f ON f.address = p.function_address"
        )
        for addr_i, status_s, c_code_s, line_cnt, name_s, ns_s in cursor:
            status = str(status_s)
            status_counts[status] += 1
            if status != "ok" or not c_code_s:
                continue
            addr = int(addr_i)
            lines = int(line_cnt or 0)
            c_code = str(c_code_s)
            qname = f"{ns_s}::{name_s}" if ns_s else str(name_s)
            tier = audit_common.classify_namespace_tier(qname)
            is_gameplay = 1 if tier in _GAMEPLAY_TIERS else 0
            skel = audit_common.normalize_template_skeleton(qname)

            if is_gameplay and 12 <= lines <= max_lines:
                blind_gameplay_pool.append((addr, qname, lines))

            matched_labels: list[str] = []
            for label, pat in _RADAR_PATTERNS:
                if pat.search(c_code):
                    pattern_counts[label] += 1
                    matched_labels.append(label)

            if mutable_ranges:
                for m in _DAT_RE.finditer(c_code):
                    if _in_ranges(int(m.group(1), 16), mutable_ranges):
                        pattern_counts["dat_mutable"] += 1
                        matched_labels.append("dat_mutable")
                        break

            warn_hit = False
            for wm in _WARNING_RE.finditer(c_code):
                wtxt = _normalize_warning(wm.group(1))
                if any(sub in wtxt for sub in ignored_warn_subs):
                    continue
                warning_counts[wtxt] += 1
                warn_hit = True
            if warn_hit:
                pattern_counts["warning_unfiltered"] += 1
                matched_labels.append("warning_unfiltered")

            for lbl in matched_labels:
                cluster_counts[(lbl, tier, skel)] += 1
                if lines <= max_lines:
                    targeted_pool[lbl].append((is_gameplay, addr, qname, lines))

        rng = random.Random(seed)
        selected_targeted: list[tuple[int, str, str]] = []
        seen_addrs: set[int] = set()
        target_total = targeted_chunks * funcs_per_chunk

        # Allocate targeted slots proportionally to top ugliness patterns, gameplay-first
        ranked_labels = [
            lbl
            for lbl, _ in pattern_counts.most_common()
            if lbl not in ("concat_sub",) and targeted_pool.get(lbl)
        ]
        if ranked_labels and target_total > 0:
            per_label = max(4, target_total // len(ranked_labels))
            for lbl in ranked_labels:
                pool = targeted_pool[lbl]
                gameplay_items = [x for x in pool if x[0] == 1]
                other_items = [x for x in pool if x[0] == 0]
                rng.shuffle(gameplay_items)
                rng.shuffle(other_items)
                ordered = gameplay_items + other_items
                skel_cap: Counter[str] = Counter()
                taken = 0
                for _, addr, qname, _ in ordered:
                    if addr in seen_addrs:
                        continue
                    sk = audit_common.normalize_template_skeleton(qname)
                    if skel_cap[sk] >= 2:
                        continue
                    skel_cap[sk] += 1
                    seen_addrs.add(addr)
                    selected_targeted.append((addr, qname, f"targeted:{lbl}"))
                    taken += 1
                    if taken >= per_label or len(selected_targeted) >= target_total:
                        break
                if len(selected_targeted) >= target_total:
                    break

        selected_blind: list[tuple[int, str, str]] = []
        blind_total = blind_chunks * funcs_per_chunk
        rng.shuffle(blind_gameplay_pool)
        blind_skel_cap: Counter[str] = Counter()
        for addr, qname, _ in blind_gameplay_pool:
            if len(selected_blind) >= blind_total:
                break
            if addr in seen_addrs:
                continue
            sk = audit_common.normalize_template_skeleton(qname)
            if blind_skel_cap[sk] >= 2:
                continue
            blind_skel_cap[sk] += 1
            seen_addrs.add(addr)
            selected_blind.append((addr, qname, "blind:gameplay"))

        all_selected = selected_targeted + selected_blind
        all_addrs = [a for a, _, _ in all_selected]
        code_by_addr: dict[int, tuple[str, int]] = {}
        if all_addrs:
            ph = ",".join("?" for _ in all_addrs)
            for addr_i, c_code_s, line_cnt in conn.execute(
                f"SELECT function_address, c_code, line_count "
                f"FROM pseudocode WHERE function_address IN ({ph})",
                all_addrs,
            ).fetchall():
                code_by_addr[int(addr_i)] = (str(c_code_s or ""), int(line_cnt or 0))
        dwarf_facts = _load_dwarf_facts_for_addrs(conn, all_addrs)

    chunk_files: list[str] = []
    chunk_idx = 0
    for i in range(0, len(all_selected), funcs_per_chunk):
        batch = all_selected[i : i + funcs_per_chunk]
        if not batch:
            continue
        chunk_idx += 1
        chunk_path = chunks_dir / f"chunk_{chunk_idx:03d}.c"
        parts: list[str] = []
        for pos, (addr, qname, reason) in enumerate(batch, start=1):
            c_code, line_cnt = code_by_addr.get(addr, ("", 0))
            header = (
                f"/* === [{pos}/{len(batch)}] {hex(addr)} | {qname} | "
                f"source={reason} | lines={line_cnt} === */"
            )
            fact_line = dwarf_facts.get(addr)
            if fact_line:
                parts.append(f"{header}\n{fact_line}\n{c_code}\n")
            else:
                parts.append(f"{header}\n{c_code}\n")
        chunk_path.write_text("\n".join(parts), encoding="utf-8")
        chunk_files.append(str(chunk_path))

    prev_sb = _find_previous_scoreboard(runs_dir, run_dir)
    prev_patterns = prev_sb.get("pattern_function_counts") if prev_sb else None

    scoreboard: dict[str, Any] = {
        "run_dir": str(run_dir),
        "created_at": datetime.now(UTC).isoformat(),
        "db_path": str(db_path),
        "duration_seconds": round(time.monotonic() - started, 2),
        "status_counts": dict(status_counts),
        "pattern_function_counts": dict(pattern_counts.most_common()),
        "pattern_delta_vs_prev": _compute_delta(dict(pattern_counts), prev_patterns),
        "previous_run_dir": prev_sb.get("run_dir") if prev_sb else None,
        "top_warnings": [
            {"warning": w, "count": cnt} for w, cnt in warning_counts.most_common(15)
        ],
        "top_clusters": [
            {"pattern": lbl, "tier": tier, "skeleton": skel, "count": cnt}
            for (lbl, tier, skel), cnt in cluster_counts.most_common(25)
        ],
        "chunk_files": chunk_files,
        "selected_targeted": len(selected_targeted),
        "selected_blind": len(selected_blind),
    }
    (run_dir / "scoreboard.json").write_text(
        json.dumps(scoreboard, indent=2), encoding="utf-8"
    )
    return scoreboard


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_EXTRACT_DB)
    parser.add_argument("--runs-dir", type=Path, default=DEFAULT_RUNS_DIR)
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST_PATH)
    parser.add_argument("--targeted-chunks", type=int, default=8)
    parser.add_argument("--blind-chunks", type=int, default=2)
    parser.add_argument("--funcs-per-chunk", type=int, default=12)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--json", dest="json_output", action="store_true")
    args = parser.parse_args()

    sb = run_radar(
        args.db,
        args.runs_dir,
        allowlist_path=args.allowlist,
        targeted_chunks=args.targeted_chunks,
        blind_chunks=args.blind_chunks,
        funcs_per_chunk=args.funcs_per_chunk,
        seed=args.seed,
    )
    if args.json_output:
        print(json.dumps(sb, indent=2))
    else:
        print(
            f"Radar complete in {sb['duration_seconds']:.2f}s | run_dir={sb['run_dir']} | "
            f"chunks={len(sb['chunk_files'])} "
            f"(targeted={sb['selected_targeted']}, blind={sb['selected_blind']})"
        )
        print("Patterns:", json.dumps(sb["pattern_function_counts"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
