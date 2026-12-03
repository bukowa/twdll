"""Documentation graph, plan hygiene, and RE binary coverage verifier."""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from twdll.domain import BinaryName

_FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"(`+).*?\1")
_COMPLETED_CHECKBOX_RE = re.compile(r"^\s*[-*]\s*\[[xX]\]")
_COMPLETED_STATUS_RE = re.compile(
    r"Status(?:\*\*)?:.*\b(Done|Completed)\b",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def _strip_markdown_code(text: str) -> list[str]:
    """Return lines with fenced code blocks and inline backtick spans removed."""
    cleaned: list[str] = []
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        stripped = line.lstrip()
        if not fence_char:
            open_match = _FENCE_OPEN_RE.match(stripped)
            if open_match:
                fence = open_match.group(1)
                fence_char = fence[0]
                fence_len = len(fence)
                cleaned.append("")
                continue
            cleaned.append(_INLINE_CODE_RE.sub("", line))
        else:
            close_pat = rf"^{re.escape(fence_char)}{{{fence_len},}}\s*$"
            if re.match(close_pat, stripped):
                fence_char = ""
                fence_len = 0
            cleaned.append("")
    return cleaned


def _check_no_completed_plan_items(repo_root: Path) -> list[str]:
    """Fail if PLAN.md or docs/plans/*.md contains completed checkboxes or statuses."""
    plan_files: list[Path] = []
    root_plan = repo_root / "PLAN.md"
    if root_plan.is_file():
        plan_files.append(root_plan)
    plans_dir = repo_root / "docs" / "plans"
    if plans_dir.is_dir():
        plan_files.extend(sorted(plans_dir.glob("*.md")))

    violations: list[str] = []
    for path in plan_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = _strip_markdown_code(path.read_text(encoding="utf-8"))
        for lineno, line in enumerate(lines, start=1):
            if _COMPLETED_CHECKBOX_RE.match(line):
                violations.append(
                    f"{rel}:{lineno}: completed checkbox is forbidden in plans"
                )
            elif _COMPLETED_STATUS_RE.search(line):
                violations.append(
                    f"{rel}:{lineno}: completed status header is forbidden in plans"
                )
    return violations


def _collect_markdown_files(repo_root: Path) -> tuple[list[Path], list[str]]:
    """Collect tracked documentation files and report missing required entrypoints."""
    violations: list[str] = []
    collected: list[Path] = []
    seen: set[Path] = set()

    for required_name in ("AGENTS.md", "PLAN.md"):
        candidate = repo_root / required_name
        if not candidate.is_file():
            violations.append(f"required file missing: {required_name}")
        else:
            seen.add(candidate)
            collected.append(candidate)

    globs = (
        (repo_root / "docs" / "plans", "*.md", False),
        (repo_root / "docs" / "re", "*.md", True),
        (repo_root / ".agents", "*.md", True),
    )
    for base_dir, pattern, recursive in globs:
        if not base_dir.is_dir():
            continue
        it = base_dir.rglob(pattern) if recursive else base_dir.glob(pattern)
        for md_path in sorted(it):
            if md_path.is_file() and md_path not in seen:
                seen.add(md_path)
                collected.append(md_path)

    return collected, violations


def _check_link_and_plan_integrity(repo_root: Path) -> list[str]:
    """Verify all relative Markdown links resolve and no docs/plans/*.md is orphaned."""
    md_files, violations = _collect_markdown_files(repo_root)
    root_plan = (repo_root / "PLAN.md").resolve()
    plan_linked_paths: set[Path] = set()

    for md_file in md_files:
        rel_src = md_file.relative_to(repo_root).as_posix()
        lines = _strip_markdown_code(md_file.read_text(encoding="utf-8"))
        is_root_plan = md_file.resolve() == root_plan
        for lineno, line in enumerate(lines, start=1):
            for match in _MD_LINK_RE.finditer(line):
                target = match.group(1).strip()
                if target.startswith("<") and target.endswith(">"):
                    target = target[1:-1].strip()
                if not target or "://" in target or target.startswith(("mailto:", "#")):
                    continue
                rel_part = target.split("#", 1)[0].strip()
                if not rel_part:
                    continue
                resolved = (md_file.parent / rel_part).resolve()
                if is_root_plan:
                    plan_linked_paths.add(resolved)
                if not resolved.exists():
                    violations.append(
                        f"{rel_src}:{lineno}: broken relative link '{target}'"
                    )

    plans_dir = repo_root / "docs" / "plans"
    if plans_dir.is_dir():
        for plan_file in sorted(plans_dir.glob("*.md")):
            if plan_file.is_file() and plan_file.resolve() not in plan_linked_paths:
                rel_plan = plan_file.relative_to(repo_root).as_posix()
                violations.append(f"{rel_plan}: orphan plan not linked from PLAN.md")

    return violations


def _check_re_binary_coverage(repo_root: Path) -> list[str]:
    """Verify docs/re/<binary>/analysis.md coverage matches BinaryName exactly."""
    re_dir = repo_root / "docs" / "re"
    if not re_dir.is_dir():
        return ["missing directory: docs/re"]

    violations: list[str] = []
    expected_names = {b.value for b in BinaryName}
    for binary in BinaryName:
        analysis_path = re_dir / binary.value / "analysis.md"
        if not analysis_path.is_file():
            violations.append(
                f"missing binary analysis doc: docs/re/{binary.value}/analysis.md"
            )

    for child in sorted(re_dir.iterdir()):
        if child.is_dir() and child.name not in expected_names:
            violations.append(
                f"unexpected subdirectory in docs/re/: docs/re/{child.name}"
            )

    return violations


_RULES: tuple[tuple[str, Callable[[Path], list[str]]], ...] = (
    ("no_completed_plan_items", _check_no_completed_plan_items),
    ("link_and_plan_integrity", _check_link_and_plan_integrity),
    ("re_binary_coverage", _check_re_binary_coverage),
)


def run_check_docs(repo_root: Path, args: Sequence[str] = ()) -> int:
    """Run all documentation invariants against ``repo_root``."""
    if args:
        print(
            f"Usage: check docs\nError: Unknown argument(s): {' '.join(args)}",
            file=sys.stderr,
        )
        return 2

    print(f"==> Checking documentation graph in {repo_root}")
    all_passed = True
    for rule_name, rule_fn in _RULES:
        violations = rule_fn(repo_root)
        if violations:
            all_passed = False
            print(f"  [FAIL] {rule_name}")
            for v in violations:
                print(f"         - {v}")
        else:
            print(f"  [PASS] {rule_name}")

    state = "PASS" if all_passed else "FAIL"
    print(f"Result [{state}]: {len(_RULES)} rules checked")
    return 0 if all_passed else 1
