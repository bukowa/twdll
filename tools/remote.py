#!/usr/bin/env python3
"""Generic SSH workflow runner (`./tools/remote`) for offloaded twdll tasks."""

from __future__ import annotations

import argparse
import base64
import os
import shlex
import subprocess
import sys
import tempfile
import time
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

RemoteOS = Literal["windows", "linux"]
RemoteOSChoice = Literal["auto", "windows", "linux"]

_REMOTE_PY_WIN = r".\.twdll\uv\venv\Scripts\python.exe"
_REMOTE_PY_LINUX = "./.twdll/uv/venv/bin/python"
_DB_SUFFIXES = (".sqlite", ".gpr", ".rep", ".meta.json", ".report.json")

_KEEP_AWAKE_PS = r"""
if (-not ('W.PK' -as [type])) {
    Add-Type -MemberDefinition '[DllImport("kernel32.dll")] public static extern int SetThreadExecutionState(int f);' -Name PK -Namespace W | Out-Null
}
[void][W.PK]::SetThreadExecutionState([int]0x80000001)
""".strip()


@dataclass(frozen=True, slots=True)
class RemoteConfig:
    """Resolved non-repository SSH and Wake-on-LAN target configuration."""

    host: str
    remote_dir: str
    remote_os: RemoteOSChoice = "auto"
    wake_cmd: tuple[str, ...] = ()
    wake_timeout_seconds: int = 24
    wake_poll_interval_seconds: int = 2


@dataclass(frozen=True, slots=True)
class _PartialConfig:
    host: str | None = None
    remote_dir: str | None = None
    remote_os: RemoteOSChoice | None = None
    wake_cmd: tuple[str, ...] | None = None
    wake_timeout_seconds: int | None = None
    wake_poll_interval_seconds: int | None = None


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _encode_ps(script: str) -> str:
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def _parse_wake_cmd(raw: object, source: str) -> tuple[str, ...]:
    if isinstance(raw, str):
        return tuple(shlex.split(raw))
    if isinstance(raw, list) and all(isinstance(item, str) for item in raw):
        return tuple(raw)
    raise SystemExit(
        f"Invalid 'wake_cmd' in {source}: expected string or list of strings."
    )


def _parse_remote_os(raw: object, source: str) -> RemoteOSChoice:
    if raw in ("auto", "windows", "linux"):
        return raw
    raise SystemExit(
        f"Invalid 'remote_os' in {source}: expected 'auto', 'windows', or 'linux'."
    )


def _parse_pos_int(raw: object, field: str, source: str) -> int:
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 1:
        return raw
    raise SystemExit(f"Invalid '{field}' in {source}: expected integer >= 1.")


def _load_toml_layer(path: Path) -> _PartialConfig:
    if not path.is_file():
        return _PartialConfig()
    parsed = tomllib.loads(path.read_text(encoding="utf-8"))
    section = parsed.get("remote") if isinstance(parsed.get("remote"), dict) else parsed
    src = str(path)
    host = section.get("host")
    if host is not None and not isinstance(host, str):
        raise SystemExit(f"Invalid 'host' in {src}: expected string.")
    remote_dir = section.get("remote_dir")
    if remote_dir is not None and not isinstance(remote_dir, str):
        raise SystemExit(f"Invalid 'remote_dir' in {src}: expected string.")
    remote_os_raw = section.get("remote_os")
    remote_os = (
        _parse_remote_os(remote_os_raw, src) if remote_os_raw is not None else None
    )
    wake_raw = section.get("wake_cmd")
    wake_cmd = _parse_wake_cmd(wake_raw, src) if wake_raw is not None else None
    timeout_raw = section.get("wake_timeout_seconds")
    wake_timeout = (
        _parse_pos_int(timeout_raw, "wake_timeout_seconds", src)
        if timeout_raw is not None
        else None
    )
    poll_raw = section.get("wake_poll_interval_seconds")
    wake_poll = (
        _parse_pos_int(poll_raw, "wake_poll_interval_seconds", src)
        if poll_raw is not None
        else None
    )
    return _PartialConfig(
        host=host,
        remote_dir=remote_dir,
        remote_os=remote_os,
        wake_cmd=wake_cmd,
        wake_timeout_seconds=wake_timeout,
        wake_poll_interval_seconds=wake_poll,
    )


def _user_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "twdll" / "remote.toml"


def resolve_config(
    *,
    root: Path | None,
    host: str | None = None,
    remote_dir: str | None = None,
    remote_os: RemoteOSChoice | None = None,
    wake_cmd: str | None = None,
) -> RemoteConfig:
    """Merge CLI flags > env vars > `.twdll/remote.toml` > `~/.config/twdll/remote.toml`."""
    layers: list[_PartialConfig] = [_load_toml_layer(_user_config_path())]
    if root is not None:
        layers.append(_load_toml_layer(root / ".twdll" / "remote.toml"))

    env_wake = os.environ.get("TWDLL_REMOTE_WAKE_CMD")
    env_os = os.environ.get("TWDLL_REMOTE_OS")
    layers.append(
        _PartialConfig(
            host=os.environ.get("TWDLL_REMOTE_HOST") or None,
            remote_dir=os.environ.get("TWDLL_REMOTE_DIR") or None,
            remote_os=_parse_remote_os(env_os, "TWDLL_REMOTE_OS") if env_os else None,
            wake_cmd=_parse_wake_cmd(env_wake, "TWDLL_REMOTE_WAKE_CMD")
            if env_wake
            else None,
        )
    )
    layers.append(
        _PartialConfig(
            host=host,
            remote_dir=remote_dir,
            remote_os=remote_os,
            wake_cmd=_parse_wake_cmd(wake_cmd, "--wake-cmd")
            if wake_cmd is not None
            else None,
        )
    )

    merged_host: str | None = None
    merged_dir = root.name if root is not None else "twdll"
    merged_os: RemoteOSChoice = "auto"
    merged_wake: tuple[str, ...] = ()
    merged_timeout = 24
    merged_poll = 2

    for layer in layers:
        if layer.host is not None:
            merged_host = layer.host
        if layer.remote_dir is not None:
            merged_dir = layer.remote_dir
        if layer.remote_os is not None:
            merged_os = layer.remote_os
        if layer.wake_cmd is not None:
            merged_wake = layer.wake_cmd
        if layer.wake_timeout_seconds is not None:
            merged_timeout = layer.wake_timeout_seconds
        if layer.wake_poll_interval_seconds is not None:
            merged_poll = layer.wake_poll_interval_seconds

    if not merged_host:
        raise SystemExit(
            "No remote host configured. Set --host, TWDLL_REMOTE_HOST, "
            f".twdll/remote.toml, or {_user_config_path()} (see tools/remote.toml.example)."
        )

    return RemoteConfig(
        host=merged_host,
        remote_dir=merged_dir,
        remote_os=merged_os,
        wake_cmd=merged_wake,
        wake_timeout_seconds=merged_timeout,
        wake_poll_interval_seconds=merged_poll,
    )


def repo_root() -> Path:
    """Return the enclosing Git repository root."""
    res = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=True,
    )
    return Path(res.stdout.strip())


def _ssh_probe(host: str) -> bool:
    res = subprocess.run(
        ["ssh", "-o", "ConnectTimeout=3", "-o", "BatchMode=yes", host, "exit 0"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return res.returncode == 0


def ensure_awake(cfg: RemoteConfig) -> None:
    """Ensure the remote host responds to SSH, running `wake_cmd` if configured."""
    if _ssh_probe(cfg.host):
        return
    if not cfg.wake_cmd:
        raise SystemExit(
            f"Remote host {cfg.host!r} is unreachable via SSH and no wake_cmd is configured."
        )
    subprocess.run(list(cfg.wake_cmd), check=True)
    deadline = time.monotonic() + cfg.wake_timeout_seconds
    while time.monotonic() < deadline:
        if _ssh_probe(cfg.host):
            return
        time.sleep(cfg.wake_poll_interval_seconds)
    raise SystemExit(
        f"Timed out waiting for SSH on {cfg.host!r} after running wake_cmd."
    )


def detect_remote_os(cfg: RemoteConfig) -> RemoteOS:
    """Resolve explicit remote OS or probe via SSH (`uname` succeeds on POSIX, fails on Win32)."""
    if cfg.remote_os != "auto":
        return cfg.remote_os
    ensure_awake(cfg)
    probe = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", cfg.host, "uname"],
        capture_output=True,
        text=True,
        check=False,
    )
    return "linux" if probe.returncode == 0 and probe.stdout.strip() else "windows"


def run_remote_shell(
    cfg: RemoteConfig,
    remote_os: RemoteOS,
    body: str,
    *,
    keep_awake: bool = True,
    create_dir: bool = False,
) -> int:
    """Execute a script in `cfg.remote_dir` on the target host."""
    ensure_awake(cfg)
    if remote_os == "windows":
        dir_expr = _ps_quote(cfg.remote_dir)
        setup_dir = (
            f"New-Item -ItemType Directory -Force -Path {dir_expr} | Out-Null\n"
            if create_dir
            else ""
        )
        parts = [
            "$ProgressPreference = 'SilentlyContinue'",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
            f"{setup_dir}Set-Location {dir_expr}",
            "$env:PYTHONUNBUFFERED = '1'",
            "$env:PYTHONIOENCODING = 'utf-8'",
            body,
        ]
        if keep_awake:
            parts.insert(0, _KEEP_AWAKE_PS)
        encoded = _encode_ps("\n".join(parts))
        res = subprocess.run(
            [
                "ssh",
                "-o",
                "ServerAliveInterval=30",
                "-o",
                "ServerAliveCountMax=6",
                cfg.host,
                "powershell",
                "-NoProfile",
                "-InputFormat",
                "None",
                "-OutputFormat",
                "Text",
                "-EncodedCommand",
                encoded,
            ],
            check=False,
        )
        return res.returncode

    q_dir = shlex.quote(cfg.remote_dir)
    setup_dir = f"mkdir -p {q_dir} && " if create_dir else ""
    shell_script = f"{setup_dir}cd {q_dir} && export PYTHONUNBUFFERED=1 PYTHONIOENCODING=utf-8\n{body}"
    remote_cmd = ["bash", "-se"]
    if keep_awake:
        wrapped = (
            "if command -v systemd-inhibit >/dev/null 2>&1; then "
            "exec systemd-inhibit --what=sleep --why=twdll-remote bash -se; "
            "else exec bash -se; fi"
        )
        remote_cmd = ["sh", "-c", wrapped]
    res = subprocess.run(
        [
            "ssh",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ServerAliveCountMax=6",
            cfg.host,
            *remote_cmd,
        ],
        input=shell_script,
        text=True,
        check=False,
    )
    return res.returncode


def sync_workspace(root: Path, cfg: RemoteConfig, remote_os: RemoteOS) -> None:
    """Transfer working-tree files (respecting `.gitignore`, excluding `.twdll/`) to remote."""
    ensure_awake(cfg)
    ls = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-co", "--exclude-standard", "-z"],
        capture_output=True,
        check=True,
    )
    files = [
        item
        for item in ls.stdout.split(b"\0")
        if item and (root / os.fsdecode(item)).exists()
    ]
    if not files:
        return

    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tmp:
        local_archive = Path(tmp.name)

    remote_archive = ".twdll-sync.tar.gz"
    try:
        subprocess.run(
            ["tar", "-C", str(root), "--null", "-T", "-", "-czf", str(local_archive)],
            input=b"\0".join(files) + b"\0",
            check=True,
        )
        subprocess.run(
            ["scp", "-q", str(local_archive), f"{cfg.host}:{remote_archive}"],
            check=True,
        )
        if remote_os == "windows":
            unpack_body = f"""
$arc = Join-Path $env:USERPROFILE {_ps_quote(remote_archive)}
try {{
    & tar -C . -xzf $arc
    if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
}} finally {{
    Remove-Item -Force -ErrorAction SilentlyContinue $arc
}}
"""
        else:
            q_arc = shlex.quote(remote_archive)
            unpack_body = (
                f'arc="$HOME/{q_arc}"\n'
                "trap 'rm -f \"$arc\"' EXIT\n"
                'tar -C . -xzf "$arc"\n'
            )
        rc = run_remote_shell(
            cfg, remote_os, unpack_body, keep_awake=False, create_dir=True
        )
        if rc != 0:
            raise SystemExit(rc)
    finally:
        local_archive.unlink(missing_ok=True)


def push_workspace(
    root: Path,
    cfg: RemoteConfig,
    *,
    branch: str | None = None,
    force: bool = False,
    stash: bool = True,
) -> int:
    """Ensure remote host is awake, optionally stash unstaged changes, and git push."""
    ensure_awake(cfg)
    remote_os = detect_remote_os(cfg)

    if branch is None:
        rev = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
        branch = rev.stdout.strip()
        if branch == "HEAD":
            raise SystemExit("Cannot push detached HEAD; specify --branch explicitly.")

    if stash:
        run_remote_shell(
            cfg,
            remote_os,
            'git stash push -u -m "remote-auto-stash-before-push"',
            keep_awake=False,
        )

    remotes = subprocess.run(
        ["git", "-C", str(root), "remote"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()

    remote_target = cfg.host if cfg.host in remotes else f"{cfg.host}:{cfg.remote_dir}"
    push_cmd = ["git", "-C", str(root), "push"]
    if force:
        push_cmd.append("--force")
    push_cmd.extend([remote_target, branch])

    print(f"[twdll-remote] Pushing {branch} to {remote_target}...", flush=True)
    res = subprocess.run(push_cmd, check=False)
    return res.returncode


def run_remote_py(
    root: Path,
    cfg: RemoteConfig,
    py_args: list[str],
    *,
    sync: bool,
) -> int:
    """Sync workspace (unless disabled), ensure remote `.twdll/uv` exists, and run Python."""
    remote_os = detect_remote_os(cfg)
    if sync:
        sync_workspace(root, cfg, remote_os)

    if remote_os == "windows":
        ps_args = ", ".join(_ps_quote(a) for a in py_args)
        body = f"""
$sw = [System.Diagnostics.Stopwatch]::StartNew()
if (-not (Test-Path {_REMOTE_PY_WIN})) {{
    [Console]::Error.WriteLine("[twdll-remote] Bootstrapping .twdll/uv via twdll.cmd...")
    & .\\twdll.cmd --help | Out-Null
    if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
}}
$cmdArgs = @({ps_args})
& {_REMOTE_PY_WIN} @cmdArgs
$rc = $LASTEXITCODE
$sw.Stop()
$secs = [math]::Round($sw.Elapsed.TotalSeconds, 1)
[Console]::Error.WriteLine("[twdll-remote] Completed in ${{secs}}s (exit $rc)")
exit $rc
"""
    else:
        q_args = " ".join(shlex.quote(a) for a in py_args)
        body = f"""
start_ts=$(date +%s)
if [ ! -x {_REMOTE_PY_LINUX} ]; then
    echo "[twdll-remote] Bootstrapping .twdll/uv via ./twdll..." >&2
    ./twdll --help >/dev/null
fi
{_REMOTE_PY_LINUX} {q_args}
rc=$?
elapsed=$(($(date +%s) - start_ts))
echo "[twdll-remote] Completed in ${{elapsed}}s (exit $rc)" >&2
exit $rc
"""
    return run_remote_shell(cfg, remote_os, body, keep_awake=True)


def normalize_binary_target(target: str) -> str:
    """Strip common `.twdll/analyze` or `.twdll/extract` artifact suffixes."""
    for suffix in _DB_SUFFIXES:
        if target.endswith(suffix):
            return target[: -len(suffix)]
    return target


def _ensure_cli_import(root: Path) -> None:
    cli_src = root / "cli" / "src"
    if str(cli_src) not in sys.path:
        sys.path.insert(0, str(cli_src))


def resolve_target_binaries(
    root: Path, targets: Sequence[str]
) -> tuple[list[str], bool]:
    """Resolve CLI target names into validated binary names and an `is_all` flag."""
    _ensure_cli_import(root)
    from twdll.domain import BinaryName, WorkspaceContext, active_binaries

    if not targets or any(t.lower() == "all" for t in targets):
        try:
            ctx = WorkspaceContext.from_root(root)
            active = [b.value for b in active_binaries(ctx.config)]
            all_known = [b.value for b in BinaryName]
            ordered = list(dict.fromkeys([*active, *all_known]))
            return ordered, True
        except (OSError, ValueError, KeyError):
            return [b.value for b in BinaryName], True

    valid_names = set(BinaryName._value2member_map_)
    resolved: list[str] = []
    for raw in targets:
        name = normalize_binary_target(raw)
        if name not in valid_names:
            valid_str = ", ".join(sorted(valid_names))
            raise SystemExit(
                f"Unknown binary target '{raw}'. Valid binaries: {valid_str} (or 'all')."
            )
        if name not in resolved:
            resolved.append(name)
    return resolved, False


def build_pack_script(
    remote_os: Literal["windows", "linux"],
    binaries: Sequence[str],
    *,
    is_all: bool,
    only: Literal["all", "analyze", "extract"],
    remote_archive: str,
) -> tuple[str, str]:
    """Generate (pack_body, cleanup_body) scripts for remote database pulling."""
    if remote_os == "windows":
        if is_all:
            checks: list[str] = []
            for name in binaries:
                if only in ("all", "extract"):
                    opt = ", ".join(
                        _ps_quote(p)
                        for p in [
                            f".twdll/extract/{name}.meta.json",
                            f".twdll/extract/{name}.report.json",
                            f".twdll/extract/{name}.gpr",
                            f".twdll/extract/{name}.rep",
                        ]
                    )
                    checks.append(
                        f"""if (Test-Path {_ps_quote(f".twdll/extract/{name}.sqlite")}) {{
    $files.Add({_ps_quote(f".twdll/extract/{name}.sqlite")})
    foreach ($opt in @({opt})) {{
        if (Test-Path $opt) {{ $files.Add($opt) }}
    }}
}}"""
                    )
                if only in ("all", "analyze"):
                    opt = ", ".join(
                        _ps_quote(p)
                        for p in [
                            f".twdll/analyze/{name}.meta.json",
                            f".twdll/analyze/{name}.report.json",
                        ]
                    )
                    checks.append(
                        f"""if (Test-Path {_ps_quote(f".twdll/analyze/{name}.gpr")}) {{
    $files.Add({_ps_quote(f".twdll/analyze/{name}.gpr")})
    if (Test-Path {_ps_quote(f".twdll/analyze/{name}.rep")}) {{
        $files.Add({_ps_quote(f".twdll/analyze/{name}.rep")})
    }}
    foreach ($opt in @({opt})) {{
        if (Test-Path $opt) {{ $files.Add($opt) }}
    }}
}}"""
                    )
            checks_body = "\n".join(checks)
            pack_body = f"""
$files = New-Object System.Collections.Generic.List[string]
{checks_body}
if ($files.Count -eq 0) {{
    Write-Error "No remote database artifacts found to pull."
    exit 1
}}
$arc = Join-Path $env:USERPROFILE {_ps_quote(remote_archive)}
[Console]::WriteLine("[twdll-remote] Packing $($files.Count) artifact(s) with zstd:")
foreach ($f in $files) {{
    [Console]::WriteLine("  + $f")
}}
& tar --zstd -cf $arc @files
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
$mb = [math]::Round((Get-Item $arc).Length / 1MB, 1)
[Console]::WriteLine("[twdll-remote] Archive ready: $mb MB")
exit 0
"""
        else:
            required_groups: list[list[str]] = []
            optional_paths: list[str] = []
            for name in binaries:
                if only in ("all", "extract"):
                    required_groups.append([f".twdll/extract/{name}.sqlite"])
                    optional_paths.extend(
                        [
                            f".twdll/extract/{name}.meta.json",
                            f".twdll/extract/{name}.report.json",
                            f".twdll/extract/{name}.gpr",
                            f".twdll/extract/{name}.rep",
                        ]
                    )
                if only in ("all", "analyze"):
                    required_groups.append(
                        [f".twdll/analyze/{name}.gpr", f".twdll/analyze/{name}.rep"]
                    )
                    optional_paths.extend(
                        [
                            f".twdll/analyze/{name}.meta.json",
                            f".twdll/analyze/{name}.report.json",
                        ]
                    )
            ps_groups = ", ".join(
                "@(" + ", ".join(_ps_quote(p) for p in group) + ")"
                for group in required_groups
            )
            ps_optional = ", ".join(_ps_quote(p) for p in optional_paths)
            pack_body = f"""
$files = New-Object System.Collections.Generic.List[string]
foreach ($group in @({ps_groups})) {{
    foreach ($f in $group) {{
        if (-not (Test-Path $f)) {{
            Write-Error "Missing remote database artifact: $f"
            exit 1
        }}
        $files.Add($f)
    }}
}}
foreach ($f in @({ps_optional})) {{
    if (Test-Path $f) {{
        $files.Add($f)
    }}
}}
$arc = Join-Path $env:USERPROFILE {_ps_quote(remote_archive)}
[Console]::WriteLine("[twdll-remote] Packing $($files.Count) artifact(s) with zstd:")
foreach ($f in $files) {{
    [Console]::WriteLine("  + $f")
}}
& tar --zstd -cf $arc @files
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
$mb = [math]::Round((Get-Item $arc).Length / 1MB, 1)
[Console]::WriteLine("[twdll-remote] Archive ready: $mb MB")
exit 0
"""
        cleanup_body = (
            "Remove-Item -Force -ErrorAction SilentlyContinue "
            f"(Join-Path $env:USERPROFILE {_ps_quote(remote_archive)})"
        )
    else:
        if is_all:
            checks = []
            for name in binaries:
                if only in ("all", "extract"):
                    q_sql = shlex.quote(f".twdll/extract/{name}.sqlite")
                    q_opts = " ".join(
                        shlex.quote(p)
                        for p in [
                            f".twdll/extract/{name}.meta.json",
                            f".twdll/extract/{name}.report.json",
                            f".twdll/extract/{name}.gpr",
                            f".twdll/extract/{name}.rep",
                        ]
                    )
                    checks.append(
                        f"""if [ -e {q_sql} ]; then
    set -- "$@" {q_sql}
    for opt in {q_opts}; do
        if [ -e "$opt" ]; then
            set -- "$@" "$opt"
        fi
    done
fi"""
                    )
                if only in ("all", "analyze"):
                    q_gpr = shlex.quote(f".twdll/analyze/{name}.gpr")
                    q_rep = shlex.quote(f".twdll/analyze/{name}.rep")
                    q_opts = " ".join(
                        shlex.quote(p)
                        for p in [
                            f".twdll/analyze/{name}.meta.json",
                            f".twdll/analyze/{name}.report.json",
                        ]
                    )
                    checks.append(
                        f"""if [ -e {q_gpr} ]; then
    set -- "$@" {q_gpr}
    if [ -e {q_rep} ]; then
        set -- "$@" {q_rep}
    fi
    for opt in {q_opts}; do
        if [ -e "$opt" ]; then
            set -- "$@" "$opt"
        fi
    done
fi"""
                    )
            q_arc = shlex.quote(remote_archive)
            checks_body = "\n".join(checks)
            pack_body = f"""
set -e
set --
{checks_body}
if [ $# -eq 0 ]; then
    echo "No remote database artifacts found to pull." >&2
    exit 1
fi
arc="$HOME/{q_arc}"
echo "[twdll-remote] Packing $# artifact(s) with zstd:"
for f in "$@"; do
    echo "  + $f"
done
tar --zstd -cf "$arc" "$@"
mb=$(du -m "$arc" | cut -f1)
echo "[twdll-remote] Archive ready: ${{mb}} MB"
"""
        else:
            required_groups = []
            optional_paths = []
            for name in binaries:
                if only in ("all", "extract"):
                    required_groups.append([f".twdll/extract/{name}.sqlite"])
                    optional_paths.extend(
                        [
                            f".twdll/extract/{name}.meta.json",
                            f".twdll/extract/{name}.report.json",
                            f".twdll/extract/{name}.gpr",
                            f".twdll/extract/{name}.rep",
                        ]
                    )
                if only in ("all", "analyze"):
                    required_groups.append(
                        [f".twdll/analyze/{name}.gpr", f".twdll/analyze/{name}.rep"]
                    )
                    optional_paths.extend(
                        [
                            f".twdll/analyze/{name}.meta.json",
                            f".twdll/analyze/{name}.report.json",
                        ]
                    )
            required_flat = [path for group in required_groups for path in group]
            q_req = " ".join(shlex.quote(p) for p in required_flat)
            q_opt = " ".join(shlex.quote(p) for p in optional_paths)
            q_arc = shlex.quote(remote_archive)
            pack_body = f"""
set -e
set --
for f in {q_req}; do
    if [ ! -e "$f" ]; then
        echo "Missing remote database artifact: $f" >&2
        exit 1
    fi
    set -- "$@" "$f"
done
for f in {q_opt}; do
    if [ -e "$f" ]; then
        set -- "$@" "$f"
    fi
done
arc="$HOME/{q_arc}"
echo "[twdll-remote] Packing $# artifact(s) with zstd:"
for f in "$@"; do
    echo "  + $f"
done
tar --zstd -cf "$arc" "$@"
mb=$(du -m "$arc" | cut -f1)
echo "[twdll-remote] Archive ready: ${{mb}} MB"
"""
        cleanup_body = f'rm -f "$HOME/{q_arc}"'

    return pack_body, cleanup_body


def pull_databases(
    root: Path,
    cfg: RemoteConfig,
    targets: Sequence[str],
    *,
    only: Literal["all", "analyze", "extract"] = "all",
) -> int:
    """Pack and download `.twdll/analyze` and/or `.twdll/extract` artifacts from remote."""
    remote_os = detect_remote_os(cfg)
    binaries, is_all = resolve_target_binaries(root, targets)

    remote_archive = ".twdll-pull.tar.zst"
    pack_body, cleanup_body = build_pack_script(
        remote_os,
        binaries,
        is_all=is_all,
        only=only,
        remote_archive=remote_archive,
    )

    rc = run_remote_shell(cfg, remote_os, pack_body, keep_awake=True)
    if rc != 0:
        return rc

    with tempfile.NamedTemporaryFile(suffix=".tar.zst", delete=False) as tmp:
        local_archive = Path(tmp.name)

    try:
        print("[twdll-remote] Downloading archive via scp...", flush=True)
        subprocess.run(
            ["scp", f"{cfg.host}:{remote_archive}", str(local_archive)],
            check=True,
        )
        print(f"[twdll-remote] Extracting into {root}...", flush=True)
        subprocess.run(
            ["tar", "--zstd", "-xf", str(local_archive), "-C", str(root)],
            check=True,
        )
    finally:
        local_archive.unlink(missing_ok=True)
        run_remote_shell(cfg, remote_os, cleanup_body, keep_awake=False)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for `./tools/remote`."""
    parser = argparse.ArgumentParser(
        prog="tools/remote",
        description="Run twdll workflows on a remote SSH compute host.",
    )
    parser.add_argument(
        "--host", help="Remote SSH host or alias (overrides config/env)."
    )
    parser.add_argument(
        "--remote-dir", help="Remote repo directory (overrides config/env)."
    )
    parser.add_argument(
        "--remote-os",
        choices=("auto", "windows", "linux"),
        help="Remote host OS (default: auto).",
    )
    parser.add_argument("--wake-cmd", help="Local Wake-on-LAN command string.")

    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser(
        "wake", help="Wake remote host (if wake_cmd is set) and wait for SSH."
    )
    sub.add_parser(
        "sync", help="Sync working tree files (excluding .gitignore) to remote host."
    )

    push_p = sub.add_parser(
        "push",
        help="Push current Git branch to remote host and update working tree.",
    )
    push_p.add_argument(
        "--branch", help="Git branch to push (default: current HEAD branch)."
    )
    push_p.add_argument("--force", "-f", action="store_true", help="Force push.")
    push_p.add_argument(
        "--no-stash",
        action="store_true",
        help="Skip remote 'git stash' before pushing.",
    )

    run_p = sub.add_parser(
        "run", help="Sync code and run `python -m twdll.cli <args...>`."
    )
    run_p.add_argument("--no-sync", action="store_true", help="Skip workspace sync.")
    run_p.add_argument(
        "args", nargs=argparse.REMAINDER, help="Arguments passed to twdll.cli."
    )

    chk_p = sub.add_parser(
        "check", help="Sync code and run `tools/check.py <args...>`."
    )
    chk_p.add_argument("--no-sync", action="store_true", help="Skip workspace sync.")
    chk_p.add_argument(
        "args", nargs=argparse.REMAINDER, help="Arguments passed to tools/check.py."
    )

    pull_p = sub.add_parser(
        "pull-db",
        help="Copy .twdll/analyze/<binary>.* and .twdll/extract/<binary>.sqlite locally.",
    )
    pull_p.add_argument(
        "--only",
        choices=("all", "analyze", "extract"),
        default="all",
        help="Which database artifact set to pull (default: all).",
    )
    pull_p.add_argument(
        "targets",
        nargs="*",
        default=["all"],
        help="Binary names (e.g. attila_linux_64) or 'all' (default: all).",
    )

    shell_p = sub.add_parser(
        "shell",
        aliases=["ps"],
        help="Run a PowerShell (Windows) or Bash (Linux) command inside remote_dir.",
    )
    shell_p.add_argument("script", help="Shell snippet to execute in remote_dir.")
    return parser


def main(argv: list[str]) -> int:
    """CLI entrypoint for `./tools/remote`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    root = repo_root()
    cfg = resolve_config(
        root=root,
        host=args.host,
        remote_dir=args.remote_dir,
        remote_os=args.remote_os,
        wake_cmd=args.wake_cmd,
    )

    if args.cmd == "wake":
        ensure_awake(cfg)
        return 0
    if args.cmd == "sync":
        sync_workspace(root, cfg, detect_remote_os(cfg))
        return 0
    if args.cmd == "push":
        return push_workspace(
            root,
            cfg,
            branch=args.branch,
            force=args.force,
            stash=not args.no_stash,
        )
    if args.cmd == "run":
        cli_args = args.args[1:] if args.args[:1] == ["--"] else args.args
        if not cli_args:
            parser.error(
                "Provide twdll.cli arguments, e.g. `tools/remote run analyze <binary>`."
            )
        return run_remote_py(
            root, cfg, ["-u", "-m", "twdll.cli", *cli_args], sync=not args.no_sync
        )
    if args.cmd == "check":
        chk_args = args.args[1:] if args.args[:1] == ["--"] else args.args
        return run_remote_py(
            root, cfg, ["tools/check.py", *chk_args], sync=not args.no_sync
        )
    if args.cmd == "pull-db":
        return pull_databases(root, cfg, args.targets, only=args.only)
    if args.cmd in ("shell", "ps"):
        return run_remote_shell(
            cfg, detect_remote_os(cfg), args.script, keep_awake=True
        )
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
