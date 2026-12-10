"""Developer check runner for twdll (`all`, `py`, `rust`, `agents`, `binaries`, `analyze`, `extract`)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_DIR = REPO_ROOT / "cli"
DWARF_DIR = REPO_ROOT / "tools" / "twdll-dwarf"
DWARF_MANIFEST = DWARF_DIR / "Cargo.toml"


def _run(
    cmd: list[str], *, cwd: Path = REPO_ROOT, env: dict[str, str] | None = None
) -> None:
    print(f"==> {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def _rust_env() -> tuple[Path, dict[str, str]]:
    from twdll.domain import HostOS, WorkspaceContext
    from twdll.init import build_cargo_env

    ctx = WorkspaceContext.from_root(REPO_ROOT)
    host = HostOS.WINDOWS if os.name == "nt" else HostOS.LINUX
    rust_dirs = sorted(ctx.paths.tools_dir.glob("rust-*"))
    if not rust_dirs:
        raise SystemExit(
            f"Portable Rust toolchain not found under {ctx.paths.tools_dir}"
        )
    rust_dir = rust_dirs[-1]
    return rust_dir, build_cargo_env(rust_dir, ctx.paths.tools_dir, host)


def run_python() -> None:
    py = sys.executable
    _run([py, "-m", "ruff", "format", "--check", "."], cwd=CLI_DIR)
    _run([py, "-m", "ruff", "check", "."], cwd=CLI_DIR)
    _run([py, "-m", "ruff", "format", "--check", "tools"], cwd=REPO_ROOT)
    _run([py, "-m", "ruff", "check", "tools"], cwd=REPO_ROOT)
    _run([py, "-m", "basedpyright"], cwd=CLI_DIR)
    _run(
        [py, "-m", "importlinter.cli", "--config", str(CLI_DIR / "pyproject.toml")],
        cwd=CLI_DIR,
    )
    _run([py, "-m", "pytest", "tests"], cwd=CLI_DIR)

    import check_agents

    if check_agents.run_check_agents(REPO_ROOT, ()) != 0:
        raise SystemExit(1)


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


def main(argv: list[str]) -> int:
    target = argv[1] if len(argv) > 1 else "all"
    rest = argv[2:]
    if target == "py":
        run_python()
        return 0
    if target == "rust":
        run_rust()
        return 0
    if target == "all":
        run_python()
        run_rust()
        return 0
    if target == "agents":
        import check_agents

        return check_agents.run_check_agents(REPO_ROOT, rest)
    if target == "binaries":
        import check_binaries

        return check_binaries.run_check_binaries(REPO_ROOT, rest)
    if target == "analyze":
        import check_analyze

        return check_analyze.run_check_analyze(REPO_ROOT, rest)
    if target == "extract":
        import check_extract

        return check_extract.run_check_extract(REPO_ROOT, rest)

    print(
        f"Usage: {argv[0]} [all|py|rust|agents [--sync]|binaries [--report] [binary...]|"
        "analyze [--report] [binary...]|extract [--report] [binary_or_db...]]",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
