"""Dynamic run_workflow script: Python Ugliness Radar + Parallel Flash 3.8 Observation Swarm.

Flash workers are strictly eyes & catalogers: they report verbatim C snippets and visible
readability symptoms ONLY. They NEVER propose pipeline fixes or guess root causes.
"""

from __future__ import annotations

import json
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

cfg = args if isinstance(args, dict) else {}

repo_root_cand = cfg.get("repo_root")
if repo_root_cand:
    REPO_ROOT = Path(repo_root_cand)
elif WORKSPACES and (Path(WORKSPACES[0]) / ".twdll").is_dir():
    REPO_ROOT = Path(WORKSPACES[0])
elif (Path.cwd() / ".twdll").is_dir():
    REPO_ROOT = Path.cwd()
else:
    REPO_ROOT = Path("/home/buk/repos/twdll")

PYTHON = REPO_ROOT / ".twdll" / "uv" / "venv" / "bin" / "python"
RADAR_SCRIPT = REPO_ROOT / "tools" / "ghidra-audit" / "radar.py"
ALLOWLIST_PATH = REPO_ROOT / "tools" / "ghidra-audit" / "noise_allowlist.json"
RUNS_DIR = REPO_ROOT / "tools" / "ghidra-audit" / "runs"
targeted_chunks = int(cfg.get("targeted_chunks", 8))
blind_chunks = int(cfg.get("blind_chunks", 2))
funcs_per_chunk = int(cfg.get("funcs_per_chunk", 12))
seed = int(cfg.get("seed", 42))
existing_run_dir = cfg.get("run_dir")

phase("Radar")
if existing_run_dir:
    run_dir = Path(existing_run_dir)
    scoreboard = json.loads((run_dir / "scoreboard.json").read_text(encoding="utf-8"))
    log(f"Reusing existing radar run: {run_dir}")
else:
    cmd = [
        str(PYTHON),
        str(RADAR_SCRIPT),
        "--targeted-chunks",
        str(targeted_chunks),
        "--blind-chunks",
        str(blind_chunks),
        "--funcs-per-chunk",
        str(funcs_per_chunk),
        "--seed",
        str(seed),
        "--json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    scoreboard = json.loads(proc.stdout)
    run_dir = Path(scoreboard["run_dir"])
    log(
        f"Radar scanned 100% of DB in {scoreboard['duration_seconds']}s -> "
        f"{len(scoreboard['chunk_files'])} chunks in {run_dir}"
    )

allowlist = (
    json.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))
    if ALLOWLIST_PATH.is_file()
    else {}
)
ignored_rules = "\n".join(f"- {item}" for item in allowlist.get("ignored_patterns", ()))
chunk_files = [Path(p) for p in scoreboard["chunk_files"]]

WORKER_SCHEMA = {
    "type": "object",
    "properties": {
        "chunk": {"type": "string"},
        "reviewed_count": {"type": "integer"},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "addr": {"type": "string"},
                    "func": {"type": "string"},
                    "category": {
                        "type": "string",
                        "enum": [
                            "DAT_RAW",
                            "VTABLE_RAW",
                            "STRUCT_OFFSET",
                            "ABI_REG",
                            "WARNING_NOISE",
                            "TRUNCATION",
                            "READABILITY_OTHER",
                        ],
                    },
                    "symptom": {"type": "string"},
                    "severity": {"type": "string", "enum": ["HIGH", "MEDIUM", "LOW"]},
                    "snippet": {"type": "string"},
                    "looks_like_compiler_noise": {"type": "boolean"},
                },
                "required": [
                    "addr",
                    "func",
                    "category",
                    "symptom",
                    "severity",
                    "snippet",
                    "looks_like_compiler_noise",
                ],
            },
        },
    },
    "required": ["chunk", "reviewed_count", "findings"],
}


def build_worker_prompt(chunk_path: Path) -> str:
    return f"""Audit Ghidra C pseudocode readability in `{chunk_path}` (READ-ONLY).

You are an **observer and cataloger ONLY**.
- Read `{chunk_path}` and inspect every function in it.
- Report concrete readability defects (ugly raw addresses, raw vtable calls, unmapped struct offsets, unresolved ABI registers like `in_RDI`/`extraout_*`/`unaff_*`, distracting warnings, broken/truncated decompilation, or anything else that hurts 1-to-1 C++ readability).
- **STRICTLY FORBIDDEN:** Do NOT suggest fixes, do NOT guess internal pipeline layers or code changes, and do NOT speculate about how to repair the tool. Only report:
  1. `category` (from the enum)
  2. `symptom`: a crisp 1-sentence description of what looks ugly in the C output
  3. `snippet`: 2-4 verbatim lines from the C code showing the exact issue
  4. `looks_like_compiler_noise`: true if it looks like a natural `-O2` optimization / Ghidra limit rather than missing symbols/types.

Do NOT report these already-accepted non-issues:
{ignored_rules}

When finished, call your `finish` tool with the JSON object matching the schema. Set `chunk` to `"{chunk_path.name}"`.
"""


phase("Flash 3.8 Swarm")
log(f"Launching {len(chunk_files)} parallel Flash workers...")
worker_results = await parallel(
    chunk_files,
    lambda cp: agent(
        build_worker_prompt(cp),
        schema=WORKER_SCHEMA,
        role=f"Audit {cp.name}",
        type_name="research",
        model="flash",
    ),
)

phase("Aggregate Report")
findings_dir = run_dir / "findings"
findings_dir.mkdir(parents=True, exist_ok=True)
all_findings: list[dict[str, object]] = []
total_reviewed = 0

for res in worker_results:
    chunk_name = str(res["chunk"])
    total_reviewed += int(res["reviewed_count"])
    (findings_dir / f"{Path(chunk_name).stem}.json").write_text(
        json.dumps(res, indent=2), encoding="utf-8"
    )
    for f in res["findings"]:
        all_findings.append(f)

real_findings = [f for f in all_findings if not f.get("looks_like_compiler_noise")]
noise_findings = [f for f in all_findings if f.get("looks_like_compiler_noise")]

by_cat: dict[str, list[dict[str, object]]] = defaultdict(list)
for f in real_findings:
    by_cat[str(f["category"])].append(f)

cat_counts = Counter(str(f["category"]) for f in real_findings)

lines: list[str] = [
    f"# Pseudocode Audit Report (`{run_dir.name}`)",
    "",
    f"- **DB:** `{scoreboard['db_path']}`",
    f"- **Radar scan time:** `{scoreboard['duration_seconds']}s` (100% of extracted functions)",
    f"- **Flash swarm reviewed:** `{total_reviewed}` functions across `{len(chunk_files)}` chunks",
    f"- **Cataloged symptoms:** `{len(real_findings)}` readability issues, `{len(noise_findings)}` probable compiler noise",
    "",
    "## 1. Whole-Binary Scoreboard (100% of Functions)",
    "",
    "| Metric | Functions | Delta vs Prev |",
    "| :--- | ---: | ---: |",
]

deltas = scoreboard.get("pattern_delta_vs_prev") or {}
for metric, count in scoreboard["pattern_function_counts"].items():
    d = deltas.get(metric)
    d_str = "—" if d is None else (f"+{d}" if d > 0 else str(d))
    lines.append(f"| `{metric}` | {count:,} | {d_str} |")

lines.extend(["", "## 2. Top Unfiltered Ghidra Warnings (Whole Binary)", ""])
for item in scoreboard.get("top_warnings", [])[:10]:
    lines.append(f"- **{item['count']:,}×** `{item['warning']}`")

lines.extend(["", "## 3. Flash Swarm Findings by Category (Verbatim Evidence)", ""])
for cat, cnt in cat_counts.most_common():
    lines.append(f"### {cat} ({cnt} findings)")
    lines.append("")
    # Sort HIGH -> MEDIUM -> LOW
    sev_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    items = sorted(by_cat[cat], key=lambda x: sev_order.get(str(x["severity"]), 9))
    for f in items[:8]:
        lines.append(
            f"- **[{f['severity']}]** `{f['addr']}` `{f['func']}` — {f['symptom']}"
        )
        lines.append("  ```c")
        for sline in str(f["snippet"]).splitlines():
            lines.append(f"  {sline}")
        lines.append("  ```")
    lines.append("")

if noise_findings:
    lines.extend([f"## 4. Probable Compiler Noise ({len(noise_findings)} items)", ""])
    for f in noise_findings[:10]:
        lines.append(f"- `{f['addr']}` `{f['func']}` (`{f['category']}`): {f['symptom']}")
    lines.append("")

report_text = "\n".join(lines)
report_path = run_dir / "REPORT.md"
latest_path = RUNS_DIR / "latest_report.md"
report_path.write_text(report_text, encoding="utf-8")
latest_path.write_text(report_text, encoding="utf-8")

log(f"Report written to {report_path} and {latest_path}")
print(
    json.dumps(
        {
            "run_dir": str(run_dir),
            "report_path": str(report_path),
            "latest_report_path": str(latest_path),
            "reviewed_functions": total_reviewed,
            "real_findings": len(real_findings),
            "noise_findings": len(noise_findings),
            "category_counts": dict(cat_counts),
        },
        indent=2,
    )
)
