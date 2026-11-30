"""Developer check runner for twdll (Python CLI + Rust twdll-dwarf)."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_DIR = REPO_ROOT / "cli"
DWARF_DIR = REPO_ROOT / "tools" / "twdll-dwarf"
DWARF_MANIFEST = DWARF_DIR / "Cargo.toml"


def _run(cmd: list[str], *, cwd: Path = REPO_ROOT, env: dict[str, str] | None = None) -> None:
    print(f"==> {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def _rust_env() -> tuple[Path, dict[str, str]]:
    from twdll.domain import HostOS, WorkspaceContext
    from twdll.init import _build_cargo_env

    ctx = WorkspaceContext.from_root(REPO_ROOT)
    host = HostOS.WINDOWS if os.name == "nt" else HostOS.LINUX
    rust_dirs = sorted(ctx.paths.tools_dir.glob("rust-*"))
    if not rust_dirs:
        raise SystemExit(f"Portable Rust toolchain not found under {ctx.paths.tools_dir}")
    rust_dir = rust_dirs[-1]
    return rust_dir, _build_cargo_env(rust_dir, ctx.paths.tools_dir, host)


def run_python() -> None:
    py = sys.executable
    _run([py, "-m", "ruff", "format", "--check", "."], cwd=CLI_DIR)
    _run([py, "-m", "ruff", "check", "."], cwd=CLI_DIR)
    _run([py, "-m", "basedpyright"], cwd=CLI_DIR)
    _run([py, "-m", "importlinter.cli", "--config", str(CLI_DIR / "pyproject.toml")], cwd=CLI_DIR)
    _run([py, "-m", "pytest", "tests"], cwd=CLI_DIR)


def run_rust() -> None:
    rust_dir, env = _rust_env()
    cargo = str(rust_dir / "bin" / ("cargo.exe" if os.name == "nt" else "cargo"))
    _run(
        [
            cargo,
            "clippy",
            "--manifest-path",
            str(DWARF_MANIFEST),
            "--all-targets",
            "--offline",
            "--",
            "-D",
            "warnings",
        ],
        env=env,
    )
    _run(
        [cargo, "test", "--manifest-path", str(DWARF_MANIFEST), "--offline"],
        env=env,
    )


def run_dwarf_export(out_path: Path) -> None:
    from twdll.database import init_extract_staging_db
    from twdll.domain import WorkspaceContext

    rust_dir, env = _rust_env()
    cargo = str(rust_dir / "bin" / ("cargo.exe" if os.name == "nt" else "cargo"))
    _run(
        [cargo, "build", "--release", "--manifest-path", str(DWARF_MANIFEST), "--offline"],
        env=env,
    )
    ctx = WorkspaceContext.from_root(REPO_ROOT)
    elf = ctx.paths.binaries_dir / "attila_linux_64"
    init_extract_staging_db(out_path, include_dwarf=True)
    exe = (
        DWARF_DIR / "target" / "release" / ("twdll-dwarf.exe" if os.name == "nt" else "twdll-dwarf")
    )
    _run([str(exe), str(elf), str(out_path)])
    _verify_dwarf_export(out_path)


def _verify_dwarf_export(db_path: Path) -> None:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        checks: dict[str, object] = {}
        row = conn.execute(
            "SELECT type_id, hex(vtable_address), vtable_address FROM dwarf_types "
            "WHERE qualified_name = 'EMPIRECAMPAIGN::CAMPAIGN_MISSION_OBJECTIVE_IMPL_DIPLOMACY'"
        ).fetchone()
        slots = (
            conn.execute(
                "SELECT COUNT(*) FROM dwarf_vtable_entries WHERE class_type_id = ?",
                (row[0],),
            ).fetchone()[0]
            if row
            else 0
        )
        checks["diplomacy_vtable"] = (hex(row[2]) if row and row[2] else None, slots)

        garrison = conn.execute(
            "SELECT vtable_address FROM dwarf_types WHERE qualified_name = 'EMPIRECAMPAIGN::GarrisonForceReviewInterface'"
        ).fetchone()
        checks["garrison_vtable"] = hex(garrison[0]) if garrison and garrison[0] else None

        cak = conn.execute(
            "SELECT COUNT(*) FROM dwarf_secondary_vtables sv "
            "JOIN dwarf_types t ON t.type_id = sv.class_type_id "
            "WHERE t.qualified_name = 'CAkSequenceCtx'"
        ).fetchone()[0]
        checks["cak_secondary_vtable_rows"] = cak

        add_pair_params = conn.execute(
            "SELECT COUNT(*) FROM dwarf_parameters p "
            "JOIN dwarf_functions f ON f.function_id = p.function_id "
            "WHERE f.qualified_name = 'EMPIRECAMPAIGN::SOURCED_EFFECT_LIST::add_pair' "
            "AND f.is_declaration = 0"
        ).fetchone()[0]
        checks["add_pair_param_count"] = add_pair_params

        tup = conn.execute(
            "SELECT is_non_trivial_for_calls, abi_class FROM dwarf_types "
            "WHERE qualified_name = 'std::tuple<EMPIRECAMPAIGN::LOGICAL_POSITION, unsigned int, float>'"
        ).fetchone()
        checks["tuple_12b_abi"] = tup

        bad_non_sret = conn.execute(
            "SELECT COUNT(*) FROM dwarf_functions f "
            "JOIN dwarf_types t ON t.type_id = f.return_type_id "
            "WHERE f.is_declaration = 0 AND f.is_sret = 0 AND t.abi_class = 'memory'"
        ).fetchone()[0]
        checks["non_sret_with_memory_abi"] = bad_non_sret

        for k, v in checks.items():
            print(f"  {k}: {v}")
    finally:
        conn.close()


def main(argv: list[str]) -> int:
    target = argv[1] if len(argv) > 1 else "all"
    if target == "py":
        run_python()
    elif target == "rust":
        run_rust()
    elif target == "dwarf-export":
        out = Path(argv[2]) if len(argv) > 2 else Path("/tmp/twdll_verify/attila_dwarf.sqlite")
        run_dwarf_export(out)
    elif target == "all":
        run_python()
        run_rust()
    else:
        print(f"Usage: {argv[0]} [all|py|rust|dwarf-export [out.sqlite]]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
