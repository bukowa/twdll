"""`twdll init`, `twdll status`, and `twdll clean` implementation (`cli/src/twdll/init.py`).

Maps 1-to-1 to `.twdll/init/` (`tools/` and `binaries/<name>/`) and `twdll.toml`.
"""

from __future__ import annotations

import importlib
import os
import shutil
import ssl
import subprocess
import tarfile
import urllib.request
import zipfile
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from dataclasses import replace
from pathlib import Path
from typing import cast

import certifi
import vdf

from twdll.database import read_extract_db_meta
from twdll.domain import (
    BINARY_SPECS,
    C_TOOLCHAIN_PORTABLE_SPECS,
    CARGO_HOME_DIR_NAME,
    DWARF_EXPORTER_DIR_NAME,
    DWARF_EXPORTER_EXECUTABLES,
    DWARF_EXPORTER_SOURCE_REL_DIR,
    GHIDRA_PORTABLE_SPEC,
    JDK_PORTABLE_SPECS,
    RUST_PORTABLE_SPECS,
    STEAM_CONSOLE_URL,
    AnalyzeStatus,
    ArtifactState,
    BinaryArch,
    BinaryName,
    BinarySource,
    BinarySpec,
    BinaryStatus,
    CleanResult,
    CleanTarget,
    ExtractStatus,
    HostOS,
    InitResult,
    PortableArchiveSpec,
    ProgressCallback,
    ProgressEvent,
    ProgressKind,
    StepName,
    StepSummary,
    ToolchainStatus,
    ToolName,
    WorkspaceConfig,
    WorkspaceContext,
    WorkspaceName,
    WorkspaceStatus,
    active_binaries,
    compute_file_sha256,
    default_steam_roots,
    default_steamapps_subdirs,
    noop_progress,
    optional_path,
    parse_utc_timestamp,
    read_analyze_meta,
    read_ghidra_version,
    resolve_toolchain,
    verify_binary_header,
)

__all__ = [
    "build_cargo_env",
    "clean",
    "discover_steam_binaries",
    "init",
    "open_depot_console",
    "status",
]

Downloader = Callable[[str, Path, ProgressCallback], None]
_VdfLoads = Callable[[str], dict[str, object]]


def _escape_toml_path(path: Path | None) -> str:
    raw = str(path) if path is not None else ""
    escaped = raw.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def format_config_toml(config: WorkspaceConfig) -> str:
    """Serialize `WorkspaceConfig` to deterministic TOML."""
    targets_toml = ", ".join(f'"{t.value}"' for t in config.targets)
    save_ghidra_toml = "true" if config.save_ghidra_projects else "false"
    lines = [
        "# Selected 32-bit target binaries (attila_linux_64 reference is always included)",
        f"targets = [{targets_toml}]",
        "# Save enriched Ghidra projects during extract for manual GUI browsing (~5 GB for",
        "# attila_linux_64); leave false if you do not plan to browse databases manually in Ghidra",
        f"save_ghidra_projects = {save_ghidra_toml}",
        "",
        "[binaries]",
        "# Optional explicit file paths (auto-discovered from Steam if empty)",
    ]
    for name in BinaryName:
        lines.append(f"{name.value} = {_escape_toml_path(config.binaries.get(name))}")
    lines.extend(
        [
            "",
            "[toolchain]",
            "# Optional explicit tool directory overrides (never resolved from user PATH)",
            f"ghidra_dir = {_escape_toml_path(config.toolchain.ghidra_dir)}",
            f"java_home = {_escape_toml_path(config.toolchain.java_home)}",
            f"rust_dir = {_escape_toml_path(config.toolchain.rust_dir)}",
            "",
        ]
    )
    return "\n".join(lines)


def save_config(ctx: WorkspaceContext) -> Path:
    """Write `twdll.toml` to `ctx.paths.config_file`."""
    ctx.paths.config_file.write_text(format_config_toml(ctx.config), encoding="utf-8")
    return ctx.paths.config_file


def clean(ctx: WorkspaceContext, target: CleanTarget) -> CleanResult:
    """Remove `.twdll/<step>/` directories for `target`, keeping `.twdll/uv/` and `twdll.toml`."""
    removed: list[Path] = []
    for step in target.steps():
        step_dir = ctx.paths.step_dir(step)
        if step_dir.exists():
            shutil.rmtree(step_dir)
            removed.append(step_dir)
    return CleanResult(target=target, removed_directories=tuple(removed))


def inspect_step_directories(ctx: WorkspaceContext) -> tuple[StepSummary, ...]:
    """Summarize each `.twdll/<step>/` directory for `twdll status`."""
    summaries: list[StepSummary] = []
    for step in StepName:
        step_dir = ctx.paths.step_dir(step)
        if step_dir.is_dir():
            entries = tuple(sorted(child.name for child in step_dir.iterdir()))
            summaries.append(
                StepSummary(step=step, directory=step_dir, exists=True, entries=entries)
            )
        else:
            summaries.append(StepSummary(step=step, directory=step_dir, exists=False, entries=()))
    return tuple(summaries)


def _create_ssl_context() -> ssl.SSLContext:
    """Return default SSL context, falling back to certifi only when no CA certs are loaded."""
    context = ssl.create_default_context()
    if context.cert_store_stats()["x509_ca"] == 0:
        context.load_verify_locations(cafile=certifi.where())
    return context


def _default_download(
    url: str,
    destination: Path,
    on_progress: ProgressCallback = noop_progress,
) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    task_key = f"download:{destination.name}"
    label = f"Downloading {destination.name}"
    context = _create_ssl_context()
    with (
        urllib.request.urlopen(url, context=context) as response,
        destination.open("wb") as out_file,
    ):
        raw_len = response.headers.get("Content-Length")
        total = int(raw_len) if raw_len is not None and raw_len.isdigit() else None
        completed = 0
        on_progress(ProgressEvent(ProgressKind.DOWNLOAD, task_key, label, 0, total))
        while chunk := response.read(64 * 1024):
            out_file.write(chunk)
            completed += len(chunk)
            on_progress(ProgressEvent(ProgressKind.DOWNLOAD, task_key, label, completed, total))


def _unpack_tar(archive_path: Path, tools_dir: Path, on_progress: ProgressCallback) -> None:
    task_key = f"extract:{archive_path.name}"
    label = f"Extracting {archive_path.name}"
    mode = "r:xz" if archive_path.name.endswith(".tar.xz") else "r:gz"
    with tarfile.open(archive_path, mode) as tar:
        members = tar.getmembers()
        total = len(members)
        on_progress(ProgressEvent(ProgressKind.EXTRACT_ARCHIVE, task_key, label, 0, total))
        for idx, member in enumerate(members, start=1):
            tar.extract(member, tools_dir, set_attrs=True, filter="data")
            if idx == total or idx % 50 == 0:
                on_progress(
                    ProgressEvent(ProgressKind.EXTRACT_ARCHIVE, task_key, label, idx, total)
                )


def _extract_zip_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, tools_dir: Path) -> None:
    extracted = Path(zf.extract(info, tools_dir))
    unix_mode = (info.external_attr >> 16) & 0o777
    if unix_mode and extracted.is_file():
        extracted.chmod(unix_mode)


def _unpack_zip(archive_path: Path, tools_dir: Path, on_progress: ProgressCallback) -> None:
    task_key = f"extract:{archive_path.name}"
    label = f"Extracting {archive_path.name}"
    with zipfile.ZipFile(archive_path, "r") as zf:
        members = zf.infolist()
        total = len(members)
        on_progress(ProgressEvent(ProgressKind.EXTRACT_ARCHIVE, task_key, label, 0, total))
        for idx, info in enumerate(members, start=1):
            _extract_zip_member(zf, info, tools_dir)
            if idx == total or idx % 50 == 0:
                on_progress(
                    ProgressEvent(ProgressKind.EXTRACT_ARCHIVE, task_key, label, idx, total)
                )


def unpack_portable_archive(
    archive_path: Path,
    tools_dir: Path,
    on_progress: ProgressCallback = noop_progress,
) -> None:
    """Extract `.tar.gz`, `.tar.xz`, or `.zip` into `tools_dir` with progress."""
    if archive_path.name.endswith((".tar.gz", ".tar.xz")):
        _unpack_tar(archive_path, tools_dir, on_progress)
        return
    _unpack_zip(archive_path, tools_dir, on_progress)


_RUST_INSTALL_SUBDIRS = frozenset({"bin", "lib", "libexec", "etc"})
_CARGO_BUILD_TIMEOUT_SECONDS = 600


def _rewrite_rust_member_path(raw_name: str, target_prefix: str) -> str | None:
    parts = Path(raw_name).parts
    if len(parts) >= 3 and parts[2] in _RUST_INSTALL_SUBDIRS:
        return "/".join((target_prefix, *parts[2:]))
    return None


def _extract_rust_member(
    tar: tarfile.TarFile,
    member: tarfile.TarInfo,
    staging_name: str,
    tools_dir: Path,
) -> None:
    new_name = _rewrite_rust_member_path(member.name, staging_name)
    if new_name is None:
        return
    member.name = new_name
    if member.islnk():
        new_link = _rewrite_rust_member_path(member.linkname, staging_name)
        if new_link is not None:
            member.linkname = new_link
    tar.extract(member, tools_dir, set_attrs=True, filter="data")


def _unpack_rust_tar_gz(
    archive_path: Path,
    target_prefix: str,
    tools_dir: Path,
    on_progress: ProgressCallback,
) -> None:
    """Merge official Rust standalone tarball component trees atomically into `tools_dir`."""
    task_key = f"extract:{archive_path.name}"
    label = f"Extracting {archive_path.name}"
    staging_name = f".{target_prefix}.staging"
    staging_dir = tools_dir / staging_name
    final_dir = tools_dir / target_prefix
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    try:
        with tarfile.open(archive_path, "r:gz") as tar:
            members = tar.getmembers()
            total = len(members)
            on_progress(ProgressEvent(ProgressKind.EXTRACT_ARCHIVE, task_key, label, 0, total))
            for idx, member in enumerate(members, start=1):
                _extract_rust_member(tar, member, staging_name, tools_dir)
                if idx == total or idx % 50 == 0:
                    on_progress(
                        ProgressEvent(ProgressKind.EXTRACT_ARCHIVE, task_key, label, idx, total)
                    )
        if final_dir.exists():
            shutil.rmtree(final_dir)
        staging_dir.replace(final_dir)
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise


def _download_and_extract(
    spec: PortableArchiveSpec,
    tools_dir: Path,
    downloader: Downloader,
    on_progress: ProgressCallback,
) -> None:
    tools_dir.mkdir(parents=True, exist_ok=True)
    archive_path = tools_dir / spec.archive_name
    downloader(spec.url, archive_path, on_progress)
    try:
        if spec.tool is ToolName.RUST and spec.archive_name.endswith(".tar.gz"):
            _unpack_rust_tar_gz(archive_path, spec.extracted_prefix, tools_dir, on_progress)
        else:
            unpack_portable_archive(archive_path, tools_dir, on_progress)
    finally:
        if archive_path.is_file():
            archive_path.unlink()


_LINUX_CC_WRAPPER_SCRIPT = """\
#!/bin/sh
ZIG_EXE="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)/zig"
for arg do
    case "$arg" in
        --target=*-unknown-linux-gnu)
            p1="${arg%%-unknown-*}"
            p2="${arg##*-unknown-}"
            set -- "$@" "$p1-$p2"
            ;;
        *)
            set -- "$@" "$arg"
            ;;
    esac
    shift
done
exec "$ZIG_EXE" cc "$@"
"""

_LINUX_AR_WRAPPER_SCRIPT = """\
#!/bin/sh
ZIG_EXE="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)/zig"
exec "$ZIG_EXE" ar "$@"
"""


def _ensure_linux_zig_wrappers(bin_dir: Path, zig_exe: Path) -> None:
    if (zig_exe.stat().st_mode & 0o111) == 0:
        zig_exe.chmod(zig_exe.stat().st_mode | 0o755)
    bin_dir.mkdir(parents=True, exist_ok=True)
    cc_path = bin_dir / "cc"
    ar_path = bin_dir / "ar"
    if not cc_path.is_file():
        cc_path.write_text(_LINUX_CC_WRAPPER_SCRIPT, encoding="utf-8")
        cc_path.chmod(0o755)
    if not ar_path.is_file():
        ar_path.write_text(_LINUX_AR_WRAPPER_SCRIPT, encoding="utf-8")
        ar_path.chmod(0o755)


def _find_linux_zig_bin(tools_dir: Path) -> Path | None:
    if not tools_dir.is_dir():
        return None
    prefix = C_TOOLCHAIN_PORTABLE_SPECS[HostOS.LINUX].extracted_prefix
    candidates = sorted(
        (d for d in tools_dir.iterdir() if d.is_dir() and d.name.startswith(prefix)),
        key=lambda p: p.name,
        reverse=True,
    )
    for candidate in candidates:
        zig_exe = candidate / "zig"
        if zig_exe.is_file():
            bin_dir = candidate / "bin"
            _ensure_linux_zig_wrappers(bin_dir, zig_exe)
            return bin_dir
    return None


def _find_windows_mingw_bin(tools_dir: Path) -> Path | None:
    if not tools_dir.is_dir():
        return None
    prefix = C_TOOLCHAIN_PORTABLE_SPECS[HostOS.WINDOWS].extracted_prefix
    candidates = sorted(
        (d for d in tools_dir.iterdir() if d.is_dir() and d.name.startswith(prefix)),
        key=lambda p: p.name,
        reverse=True,
    )
    for candidate in candidates:
        bin_dir = candidate / "bin"
        if (bin_dir / "gcc.exe").is_file():
            return bin_dir
    return None


def _find_c_toolchain_bin(tools_dir: Path, host_os: HostOS) -> Path | None:
    match host_os:
        case HostOS.WINDOWS:
            return _find_windows_mingw_bin(tools_dir)
        case HostOS.LINUX:
            return _find_linux_zig_bin(tools_dir)


def _provision_c_toolchain(
    ctx: WorkspaceContext,
    downloader: Downloader,
    on_progress: ProgressCallback,
) -> None:
    if ctx.config.toolchain.rust_dir is not None:
        return
    if _find_c_toolchain_bin(ctx.paths.tools_dir, ctx.host_os) is None:
        _download_and_extract(
            C_TOOLCHAIN_PORTABLE_SPECS[ctx.host_os],
            ctx.paths.tools_dir,
            downloader,
            on_progress,
        )
        _find_c_toolchain_bin(ctx.paths.tools_dir, ctx.host_os)


def provision_toolchain(
    ctx: WorkspaceContext,
    downloader: Downloader = _default_download,
    on_progress: ProgressCallback = noop_progress,
) -> ToolchainStatus:
    """Provision missing portable Ghidra 12.2, JDK 25, and Rust into `.twdll/init/tools/`."""
    current = resolve_toolchain(ctx)
    if current.ready:
        _provision_c_toolchain(ctx, downloader, on_progress)
        return current

    by_name = {tool.name: tool for tool in current.tools}
    if not by_name[ToolName.GHIDRA].ready and ctx.config.toolchain.ghidra_dir is None:
        _download_and_extract(GHIDRA_PORTABLE_SPEC, ctx.paths.tools_dir, downloader, on_progress)
    if not by_name[ToolName.JAVA].ready and ctx.config.toolchain.java_home is None:
        _download_and_extract(
            JDK_PORTABLE_SPECS[ctx.host_os],
            ctx.paths.tools_dir,
            downloader,
            on_progress,
        )
    rust_tool = by_name.get(ToolName.RUST)
    if rust_tool is not None and not rust_tool.ready and ctx.config.toolchain.rust_dir is None:
        _download_and_extract(
            RUST_PORTABLE_SPECS[ctx.host_os],
            ctx.paths.tools_dir,
            downloader,
            on_progress,
        )
    _provision_c_toolchain(ctx, downloader, on_progress)

    return resolve_toolchain(ctx)


def _is_dwarf_exporter_stale(source_dir: Path, staged_bin: Path) -> bool:
    if not staged_bin.is_file():
        return True
    bin_mtime = staged_bin.stat().st_mtime_ns
    candidates = [source_dir / "Cargo.toml", source_dir / "Cargo.lock"]
    src_dir = source_dir / "src"
    if src_dir.is_dir():
        candidates.extend(src_dir.rglob("*.rs"))
    return any(path.is_file() and path.stat().st_mtime_ns > bin_mtime for path in candidates)


def _apply_windows_cargo_env(
    env: dict[str, str], path_entries: list[str], rust_dir: Path, tools_dir: Path
) -> None:
    mingw_bin = rust_dir / "lib" / "rustlib" / "x86_64-pc-windows-gnu" / "bin"
    if mingw_bin.is_dir():
        path_entries.append(str(mingw_bin))
    portable_mingw = _find_windows_mingw_bin(tools_dir)
    if portable_mingw is not None:
        env["CC"] = str(portable_mingw / "gcc.exe")
        ar_exe = portable_mingw / "ar.exe"
        if ar_exe.is_file():
            env["AR"] = str(ar_exe)


def _apply_linux_cargo_env(env: dict[str, str], path_entries: list[str], tools_dir: Path) -> None:
    portable_zig = _find_linux_zig_bin(tools_dir)
    if portable_zig is not None:
        path_entries.append(str(portable_zig))
        env["CC"] = str(portable_zig / "cc")
        ar_exe = portable_zig / "ar"
        if ar_exe.is_file():
            env["AR"] = str(ar_exe)


def build_cargo_env(rust_dir: Path, tools_dir: Path, host_os: HostOS) -> dict[str, str]:
    """Build an isolated Cargo environment using provisioned Rust and C toolchains."""
    env = os.environ.copy()
    bin_dir = rust_dir / "bin"
    rustc_exe = "rustc.exe" if host_os is HostOS.WINDOWS else "rustc"
    path_entries = [str(bin_dir)]
    match host_os:
        case HostOS.WINDOWS:
            _apply_windows_cargo_env(env, path_entries, rust_dir, tools_dir)
        case HostOS.LINUX:
            _apply_linux_cargo_env(env, path_entries, tools_dir)
    existing_path = env.get("PATH", "")
    if existing_path:
        path_entries.append(existing_path)
    env["PATH"] = os.pathsep.join(path_entries)
    env["RUSTC"] = str(bin_dir / rustc_exe)
    env["CARGO_HOME"] = str(tools_dir / CARGO_HOME_DIR_NAME)
    env.pop("CARGO_TARGET_DIR", None)
    return env


def ensure_dwarf_exporter_built(
    ctx: WorkspaceContext,
    toolchain: ToolchainStatus,
    on_progress: ProgressCallback = noop_progress,
) -> Path | None:
    """Build and stage `twdll-dwarf` when sources exist, Rust is ready, and binary is stale."""
    source_dir = ctx.root.joinpath(*DWARF_EXPORTER_SOURCE_REL_DIR)
    manifest = source_dir / "Cargo.toml"
    if not manifest.is_file():
        return None

    rust_dir = next(
        (t.path for t in toolchain.tools if t.name is ToolName.RUST and t.ready and t.path),
        None,
    )
    if rust_dir is None:
        return None

    exe = DWARF_EXPORTER_EXECUTABLES[ctx.host_os]
    staged_bin = ctx.paths.tools_dir / DWARF_EXPORTER_DIR_NAME / exe
    if not _is_dwarf_exporter_stale(source_dir, staged_bin):
        return staged_bin

    on_progress(ProgressEvent(ProgressKind.STEP, "build:twdll-dwarf", "Building twdll-dwarf", 0, 1))
    cargo_exe = "cargo.exe" if ctx.host_os is HostOS.WINDOWS else "cargo"
    env = build_cargo_env(rust_dir, ctx.paths.tools_dir, ctx.host_os)
    try:
        proc = subprocess.run(
            [
                str(rust_dir / "bin" / cargo_exe),
                "build",
                "--release",
                "--manifest-path",
                str(manifest),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=_CARGO_BUILD_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        msg = f"twdll-dwarf cargo build timed out after {_CARGO_BUILD_TIMEOUT_SECONDS}s"
        raise RuntimeError(msg) from exc
    if proc.returncode != 0:
        tail = "\n".join(proc.stderr.strip().splitlines()[-15:])
        msg = f"twdll-dwarf cargo build failed (exit {proc.returncode}):\n{tail}"
        raise RuntimeError(msg)

    built_bin = source_dir / "target" / "release" / exe
    if not built_bin.is_file():
        msg = f"twdll-dwarf build succeeded but expected binary was not found: {built_bin}"
        raise RuntimeError(msg)
    staged_bin.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built_bin, staged_bin)
    os.utime(staged_bin, None)
    on_progress(ProgressEvent(ProgressKind.STEP, "build:twdll-dwarf", "Building twdll-dwarf", 1, 1))
    return staged_bin


def _query_winreg_key(
    mod_dict: dict[str, object],
    root_name: str,
    subkey: str,
    value_name: str,
) -> Path | None:
    root_key = mod_dict.get(root_name)
    open_fn = mod_dict.get("OpenKey")
    query_fn = mod_dict.get("QueryValueEx")
    if root_key is None or not callable(open_fn) or not callable(query_fn):
        return None
    open_key = cast("Callable[[object, str], AbstractContextManager[object]]", open_fn)
    query_val = cast("Callable[[object, str], tuple[object, object]]", query_fn)
    try:
        with open_key(root_key, subkey) as handle:
            raw_val, _ = query_val(handle, value_name)
            return optional_path(raw_val)
    except OSError:
        return None


def _windows_registry_steam_roots() -> tuple[Path, ...]:
    try:
        winreg_mod = importlib.import_module("winreg")
    except ImportError:
        return ()
    mod_dict = vars(winreg_mod)
    queries = (
        ("HKEY_CURRENT_USER", r"Software\Valve\Steam", "SteamPath"),
        ("HKEY_LOCAL_MACHINE", r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
        ("HKEY_LOCAL_MACHINE", r"SOFTWARE\Valve\Steam", "InstallPath"),
    )
    paths = (_query_winreg_key(mod_dict, r, sub, val) for r, sub, val in queries)
    return tuple(p for p in paths if p is not None)


def candidate_steam_roots(
    host_os: HostOS,
    home_dir: Path | None = None,
    extra_roots: Sequence[Path] | None = None,
) -> tuple[Path, ...]:
    """Return deduplicated candidate Steam root directories for `host_os`."""
    resolved_home = home_dir if home_dir is not None else Path.home()
    candidates: list[Path] = list(extra_roots) if extra_roots else []
    if host_os is HostOS.WINDOWS:
        candidates.extend(_windows_registry_steam_roots())
    candidates.extend(default_steam_roots(host_os, resolved_home))
    return tuple(dict.fromkeys(candidates))


def _parse_vdf_dict(text: str) -> dict[str, object]:
    loads_fn = cast("_VdfLoads", vdf.loads)
    return loads_fn(text)


def _extract_vdf_library_path(entry: object) -> Path | None:
    if isinstance(entry, dict):
        entry_dict = cast("dict[str, object]", entry)
        raw = entry_dict.get("path")
    elif isinstance(entry, str):
        raw = entry
    else:
        return None
    if not isinstance(raw, str) or not raw.strip():
        return None
    return Path(raw.strip().replace("\\\\", "\\"))


def parse_library_folders(vdf_text: str) -> tuple[Path, ...]:
    """Parse Steam `libraryfolders.vdf` text into library root `Path`s."""
    try:
        parsed = _parse_vdf_dict(vdf_text)
    except Exception:
        return ()
    folders_obj = parsed.get("libraryfolders") or parsed.get("LibraryFolders")
    if not isinstance(folders_obj, dict):
        return ()
    folders = cast("dict[str, object]", folders_obj)
    extracted = (_extract_vdf_library_path(entry) for entry in folders.values())
    return tuple(p for p in extracted if p is not None)


def discover_steamapps_dirs(
    steam_roots: Sequence[Path],
    host_os: HostOS | None = None,
) -> tuple[Path, ...]:
    """Expand Steam root directories into existing `steamapps` directories."""
    resolved_os = host_os if host_os is not None else HostOS.current()
    subdirs = default_steamapps_subdirs(resolved_os)
    candidates: list[Path] = []
    for root in steam_roots:
        candidates.extend(root / subdir for subdir in subdirs)
        for rel in (
            Path("steamapps") / "libraryfolders.vdf",
            Path("config") / "libraryfolders.vdf",
        ):
            vdf_file = root / rel
            if vdf_file.is_file():
                text = vdf_file.read_text(encoding="utf-8", errors="replace")
                candidates.extend(lib / "steamapps" for lib in parse_library_folders(text))
    return tuple(dict.fromkeys(d for d in candidates if d.is_dir()))


def parse_acf_installdir(acf_text: str) -> str | None:
    """Extract `installdir` from a Steam `appmanifest_<appid>.acf` file's text."""
    try:
        parsed = _parse_vdf_dict(acf_text)
    except Exception:
        return None
    app_state_obj = parsed.get("AppState") or parsed.get("appstate")
    if not isinstance(app_state_obj, dict):
        return None
    app_state = cast("dict[str, object]", app_state_obj)
    installdir = app_state.get("installdir")
    if isinstance(installdir, str) and installdir.strip():
        return installdir.strip()
    return None


def _candidate_binary_paths_in_library(steamapps_dir: Path, spec: BinarySpec) -> tuple[Path, ...]:
    candidates: list[Path] = []
    acf_path = steamapps_dir / f"appmanifest_{spec.steam_app_id}.acf"
    if acf_path.is_file():
        acf_dir = parse_acf_installdir(acf_path.read_text(encoding="utf-8", errors="replace"))
        if acf_dir:
            candidates.append(steamapps_dir / "common" / acf_dir / spec.file_name)

    candidates.append(steamapps_dir / "common" / spec.default_install_dir / spec.file_name)

    content_dir = steamapps_dir / "content" / f"app_{spec.steam_app_id}"
    if content_dir.is_dir():
        depots = sorted(
            (d for d in content_dir.iterdir() if d.is_dir() and d.name.startswith("depot_")),
            key=lambda p: p.name,
        )
        candidates.extend(depot / spec.file_name for depot in depots)
    return tuple(dict.fromkeys(candidates))


def find_binary_in_steam(spec: BinarySpec, steamapps_dirs: Sequence[Path]) -> Path | None:
    """Find the first header-verified binary matching `spec` across `steamapps_dirs`."""
    for steamapps_dir in steamapps_dirs:
        for candidate in _candidate_binary_paths_in_library(steamapps_dir, spec):
            if verify_binary_header(candidate, spec.arch):
                return candidate
    return None


def discover_steam_binaries(host_os: HostOS) -> dict[BinaryName, Path]:
    """Return header-verified Steam binary paths keyed by `BinaryName` for `host_os`."""
    steamapps_dirs = discover_steamapps_dirs(candidate_steam_roots(host_os), host_os=host_os)
    found: dict[BinaryName, Path] = {}
    for name, spec in BINARY_SPECS.items():
        path = find_binary_in_steam(spec, steamapps_dirs)
        if path is not None:
            found[name] = path
    return found


def _missing_binary_instruction(
    spec: BinarySpec,
    *,
    console_opened: bool = False,
    clipboard_copied: bool = False,
) -> str:
    config_name = WorkspaceName.CONFIG_FILE.value
    if spec.depot_command is None:
        return (
            f"Install {spec.default_install_dir} via Steam or set "
            f"[binaries].{spec.name.value} in {config_name}, then re-run 'twdll init'."
        )
    if console_opened and clipboard_copied:
        return (
            f"Opened Steam Console ({STEAM_CONSOLE_URL}) and copied '{spec.depot_command}' "
            "to clipboard. Paste and run it in Steam Console, wait for download to finish, "
            f"then re-run 'twdll init' (or set [binaries].{spec.name.value} in {config_name})."
        )
    if console_opened:
        return (
            f"Opened Steam Console ({STEAM_CONSOLE_URL}). Run '{spec.depot_command}', "
            "wait for download to finish, then re-run 'twdll init' "
            f"(or set [binaries].{spec.name.value} in {config_name})."
        )
    return (
        f"Run '{spec.depot_command}' in Steam Console ({STEAM_CONSOLE_URL}) and "
        f"re-run 'twdll init', or set [binaries].{spec.name.value} in {config_name}."
    )


def _linux_clipboard_commands() -> tuple[tuple[str, ...], ...]:
    return (
        ("wl-copy",),
        ("xclip", "-selection", "clipboard"),
        ("xsel", "--clipboard", "--input"),
    )


def copy_to_clipboard(text: str, host_os: HostOS) -> bool:
    """Copy `text` to the system clipboard on Windows or Linux without raising."""
    match host_os:
        case HostOS.WINDOWS:
            commands: tuple[tuple[str, ...], ...] = (("clip.exe",),)
        case HostOS.LINUX:
            commands = tuple(
                cmd for cmd in _linux_clipboard_commands() if shutil.which(cmd[0]) is not None
            )
    for cmd in commands:
        try:
            proc = subprocess.run(
                cmd,
                input=text,
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0:
            return True
    return False


def _linux_steam_console_command(url: str) -> tuple[str, ...] | None:
    steam_bin = shutil.which("steam")
    if steam_bin is not None:
        return (steam_bin, "-console", url)
    for root in candidate_steam_roots(HostOS.LINUX):
        steam_sh = root / "steam.sh"
        if steam_sh.is_file():
            return (str(steam_sh), "-console", url)
    flatpak_bin = shutil.which("flatpak")
    flatpak_dir = Path.home() / ".var" / "app" / "com.valvesoftware.Steam"
    if flatpak_bin is not None and flatpak_dir.is_dir():
        return (flatpak_bin, "run", "com.valvesoftware.Steam", "-console", url)
    return None


def _open_windows_steam_console(url: str) -> bool:
    startfile_obj = getattr(os, "startfile", None)
    if callable(startfile_obj):
        startfile = cast("Callable[[str], None]", startfile_obj)
        try:
            startfile(url)
        except OSError:
            pass
        else:
            return True
    try:
        subprocess.Popen(
            ("rundll32.exe", "url.dll,FileProtocolHandler", url),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return False
    return True


def _open_linux_steam_console(url: str) -> bool:
    cmd = _linux_steam_console_command(url)
    if cmd is None:
        return False
    systemd_run = shutil.which("systemd-run")
    try:
        if systemd_run is not None:
            proc = subprocess.run(
                (systemd_run, "--user", "--collect", "--no-block", "--", *cmd),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=5,
            )
            return proc.returncode == 0
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return True


def open_steam_console(host_os: HostOS, url: str = STEAM_CONSOLE_URL) -> bool:
    """Open `steam://open/console` via the Steam client directly without raising."""
    match host_os:
        case HostOS.WINDOWS:
            return _open_windows_steam_console(url)
        case HostOS.LINUX:
            return _open_linux_steam_console(url)


def open_depot_console(depot_command: str, host_os: HostOS) -> tuple[bool, bool]:
    """Copy `depot_command` to clipboard and open the Steam Console."""
    copied = copy_to_clipboard(depot_command, host_os)
    opened = open_steam_console(host_os, STEAM_CONSOLE_URL)
    return opened, copied


def _evaluate_sha256(spec: BinarySpec, path: Path | None) -> tuple[str | None, bool | None]:
    if path is None:
        return None, None
    digest = compute_file_sha256(path)
    if digest is None or spec.expected_sha256 is None:
        return digest, None
    return digest, digest.lower() == spec.expected_sha256.lower()


def _sha256_mismatch_warning(spec: BinarySpec, digest: str) -> str:
    expected = spec.expected_sha256 or ""
    return (
        f"SHA-256 mismatch (got {digest[:12]}..., expected {expected[:12]}...). "
        "The game may have been updated; twdll targets a specific build and may need "
        "its expected SHA-256 and offsets updated."
    )


def _binary_instruction(
    spec: BinarySpec,
    *,
    staged_ok: bool,
    source: BinarySource,
    digest: str | None,
    sha256_match: bool | None,
) -> str | None:
    if sha256_match is False and digest is not None:
        return _sha256_mismatch_warning(spec, digest)
    if staged_ok:
        return None
    if source in (BinarySource.STEAM, BinarySource.TOML):
        return f"Discovered via {source.value}; run 'twdll init' to stage."
    return _missing_binary_instruction(spec)


def resolve_binary(
    spec: BinarySpec,
    configured_path: Path | None,
    staged_path: Path,
    steamapps_dirs: Sequence[Path],
) -> BinaryStatus:
    """Read-only resolution of a single binary from config, Steam, or existing staged file."""
    discovered: Path | None = None
    source = BinarySource.MISSING
    header_ok = False

    if configured_path is not None:
        header_ok = verify_binary_header(configured_path, spec.arch)
        discovered = configured_path if header_ok else None
        source = BinarySource.TOML if header_ok else BinarySource.TOML_INVALID
    else:
        steam_match = find_binary_in_steam(spec, steamapps_dirs)
        if steam_match is not None:
            discovered = steam_match
            header_ok = True
            source = BinarySource.STEAM

    staged_ok = verify_binary_header(staged_path, spec.arch)
    if staged_ok and source is BinarySource.MISSING:
        source = BinarySource.STAGED

    hash_target = staged_path if staged_ok else discovered
    digest, sha256_match = _evaluate_sha256(spec, hash_target)
    return BinaryStatus(
        name=spec.name,
        arch=spec.arch,
        staged=staged_ok,
        staged_path=staged_path if staged_ok else None,
        discovered_path=discovered,
        source=source,
        valid_header=header_ok or staged_ok,
        depot_command=spec.depot_command,
        instruction=_binary_instruction(
            spec,
            staged_ok=staged_ok,
            source=source,
            digest=digest,
            sha256_match=sha256_match,
        ),
        sha256=digest,
        sha256_match=sha256_match,
    )


def _is_same_file_snapshot(source: Path, target: Path) -> bool:
    try:
        src_stat = source.stat()
        dst_stat = target.stat()
    except OSError:
        return False
    return src_stat.st_size == dst_stat.st_size and int(src_stat.st_mtime) == int(dst_stat.st_mtime)


def stage_binary(
    binary_status: BinaryStatus,
    target_path: Path,
    arch: BinaryArch,
    on_progress: ProgressCallback = noop_progress,
) -> BinaryStatus:
    """Copy a discovered valid binary into `.twdll/init/binaries/<name>/` and return status."""
    if binary_status.discovered_path is None:
        return binary_status
    if binary_status.staged and (
        binary_status.sha256_match is True
        or _is_same_file_snapshot(binary_status.discovered_path, target_path)
    ):
        return binary_status
    task_key = f"stage:{binary_status.name.value}"
    label = f"Staging {binary_status.name.value} ({target_path.name})"
    on_progress(ProgressEvent(ProgressKind.STAGE_BINARY, task_key, label, 0, 1))
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if not target_path.exists() or target_path.resolve() != binary_status.discovered_path.resolve():
        shutil.copy2(binary_status.discovered_path, target_path)
    staged_ok = verify_binary_header(target_path, arch)
    on_progress(ProgressEvent(ProgressKind.STAGE_BINARY, task_key, label, 1, 1))
    spec = BINARY_SPECS[binary_status.name]
    digest, sha256_match = _evaluate_sha256(
        spec,
        target_path if staged_ok else binary_status.discovered_path,
    )
    return BinaryStatus(
        name=binary_status.name,
        arch=binary_status.arch,
        staged=staged_ok,
        staged_path=target_path if staged_ok else None,
        discovered_path=binary_status.discovered_path,
        source=binary_status.source,
        valid_header=binary_status.valid_header or staged_ok,
        depot_command=binary_status.depot_command,
        instruction=_binary_instruction(
            spec,
            staged_ok=staged_ok,
            source=binary_status.source,
            digest=digest,
            sha256_match=sha256_match,
        ),
        sha256=digest,
        sha256_match=sha256_match,
    )


def _launch_missing_depot_consoles(
    binaries: Sequence[BinaryStatus],
    host_os: HostOS,
) -> tuple[BinaryStatus, ...]:
    updated: list[BinaryStatus] = []
    launched = False
    for item in binaries:
        if not launched and not item.staged and item.depot_command is not None:
            opened, copied = open_depot_console(item.depot_command, host_os)
            launched = True
            spec = BINARY_SPECS[item.name]
            instruction = _missing_binary_instruction(
                spec,
                console_opened=opened,
                clipboard_copied=copied,
            )
            updated.append(replace(item, instruction=instruction))
        else:
            updated.append(item)
    return tuple(updated)


def resolve_all_binaries(
    ctx: WorkspaceContext,
    steamapps_dirs: Sequence[Path],
    stage: bool,
    on_progress: ProgressCallback = noop_progress,
) -> tuple[BinaryStatus, ...]:
    """Resolve active Warscape binaries (reference + selected targets) and optionally stage them."""
    results: list[BinaryStatus] = []
    for name in active_binaries(ctx.config):
        spec = BINARY_SPECS[name]
        staged_path = ctx.paths.staged_binary_path(name)
        item = resolve_binary(spec, ctx.config.binaries.get(name), staged_path, steamapps_dirs)
        if stage:
            item = stage_binary(item, staged_path, spec.arch, on_progress=on_progress)
        results.append(item)
    return tuple(results)


def _expected_ghidra_version(toolchain: ToolchainStatus) -> str | None:
    for tool in toolchain.tools:
        if tool.name is ToolName.GHIDRA and tool.ready and tool.path is not None:
            return read_ghidra_version(tool.path)
    return None


def _artifact_mismatch_reason(
    binary: BinaryStatus,
    recorded_sha256: str | None,
    recorded_ghidra_version: str | None,
    expected_ghidra_version: str | None,
) -> str | None:
    if not binary.staged or binary.sha256 is None:
        return "binary not staged"
    if recorded_sha256 != binary.sha256:
        return "binary SHA-256 mismatch"
    if (
        expected_ghidra_version is not None
        and recorded_ghidra_version is not None
        and recorded_ghidra_version != expected_ghidra_version
    ):
        return f"Ghidra version mismatch ({recorded_ghidra_version} != {expected_ghidra_version})"
    return None


def _inspect_analyze_status(
    ctx: WorkspaceContext,
    binary: BinaryStatus,
    expected_ghidra_version: str | None,
) -> AnalyzeStatus:
    gpr_path = ctx.paths.ghidra_gpr_path(binary.name)
    rep_dir = ctx.paths.ghidra_rep_dir(binary.name)
    meta_path = ctx.paths.analyze_meta_path(binary.name)
    if not (gpr_path.exists() or rep_dir.exists() or meta_path.exists()):
        return AnalyzeStatus(
            binary=binary.name,
            state=ArtifactState.MISSING,
            ready=False,
            project_path=None,
        )

    meta = read_analyze_meta(meta_path)
    ghidra_version = meta.get("ghidra_version") if meta else None
    analyzed_at = meta.get("analyzed_at") if meta else None
    present_gpr = gpr_path if gpr_path.is_file() else None

    missing_parts: list[str] = []
    if present_gpr is None:
        missing_parts.append(gpr_path.name)
    if not rep_dir.is_dir():
        missing_parts.append(f"{rep_dir.name}/")
    if not meta_path.is_file():
        missing_parts.append(meta_path.name)
    if missing_parts:
        return AnalyzeStatus(
            binary=binary.name,
            state=ArtifactState.INCOMPLETE,
            ready=False,
            project_path=present_gpr,
            ghidra_version=ghidra_version,
            analyzed_at=analyzed_at,
            reason=f"missing {', '.join(missing_parts)}",
        )

    if meta is None or meta.get("binary") != binary.name.value:
        return AnalyzeStatus(
            binary=binary.name,
            state=ArtifactState.INCOMPLETE,
            ready=False,
            project_path=present_gpr,
            ghidra_version=ghidra_version,
            analyzed_at=analyzed_at,
            reason=f"invalid {meta_path.name}",
        )

    mismatch = _artifact_mismatch_reason(
        binary,
        meta.get("binary_sha256"),
        ghidra_version,
        expected_ghidra_version,
    )
    if mismatch is not None:
        return AnalyzeStatus(
            binary=binary.name,
            state=ArtifactState.STALE,
            ready=False,
            project_path=present_gpr,
            ghidra_version=ghidra_version,
            analyzed_at=analyzed_at,
            reason=mismatch,
        )

    return AnalyzeStatus(
        binary=binary.name,
        state=ArtifactState.READY,
        ready=True,
        project_path=present_gpr,
        ghidra_version=ghidra_version,
        analyzed_at=analyzed_at,
    )


def _inspect_extract_status(
    ctx: WorkspaceContext,
    binary: BinaryStatus,
    analyze_status: AnalyzeStatus,
    expected_ghidra_version: str | None,
) -> ExtractStatus:
    db_path = ctx.paths.extract_db_path(binary.name)
    if not db_path.exists():
        return ExtractStatus(
            binary=binary.name,
            state=ArtifactState.MISSING,
            ready=False,
            db_path=None,
        )

    meta = read_extract_db_meta(db_path)
    present_db = db_path if db_path.is_file() else None
    ghidra_version = (meta.get("ghidra_version") or None) if meta else None
    extracted_at = (meta.get("extracted_at") or None) if meta else None

    if meta is None or meta.get("completed") != "true" or meta.get("binary") != binary.name.value:
        return ExtractStatus(
            binary=binary.name,
            state=ArtifactState.INCOMPLETE,
            ready=False,
            db_path=present_db,
            ghidra_version=ghidra_version,
            extracted_at=extracted_at,
            reason="incomplete or unreadable SQLite DB",
        )

    mismatch = _artifact_mismatch_reason(
        binary,
        meta.get("binary_sha256") or None,
        ghidra_version,
        expected_ghidra_version,
    )
    if mismatch is not None:
        return ExtractStatus(
            binary=binary.name,
            state=ArtifactState.STALE,
            ready=False,
            db_path=present_db,
            ghidra_version=ghidra_version,
            extracted_at=extracted_at,
            reason=mismatch,
        )

    analyzed_dt = parse_utc_timestamp(analyze_status.analyzed_at)
    extracted_dt = parse_utc_timestamp(extracted_at)
    if analyzed_dt is not None and (extracted_dt is None or extracted_dt < analyzed_dt):
        return ExtractStatus(
            binary=binary.name,
            state=ArtifactState.STALE,
            ready=False,
            db_path=present_db,
            ghidra_version=ghidra_version,
            extracted_at=extracted_at,
            reason="older than latest analyze",
        )

    return ExtractStatus(
        binary=binary.name,
        state=ArtifactState.READY,
        ready=True,
        db_path=present_db,
        ghidra_version=ghidra_version,
        extracted_at=extracted_at,
    )


def status(
    ctx: WorkspaceContext,
    steam_roots: Sequence[Path] | None = None,
) -> WorkspaceStatus:
    """Read-only workspace status inspection (`twdll status`)."""
    roots = tuple(steam_roots) if steam_roots is not None else candidate_steam_roots(ctx.host_os)
    steamapps_dirs = discover_steamapps_dirs(roots, host_os=ctx.host_os)
    toolchain = resolve_toolchain(ctx)
    binaries = resolve_all_binaries(ctx, steamapps_dirs, stage=False)
    expected_ghidra_version = _expected_ghidra_version(toolchain)
    analyzed = tuple(
        _inspect_analyze_status(ctx, binary, expected_ghidra_version) for binary in binaries
    )
    extracted = tuple(
        _inspect_extract_status(ctx, binary, analyze_item, expected_ghidra_version)
        for binary, analyze_item in zip(binaries, analyzed, strict=True)
    )
    return WorkspaceStatus(
        root=ctx.root,
        config_file=ctx.paths.config_file,
        config_exists=ctx.paths.config_file.is_file(),
        host_os=ctx.host_os,
        toolchain=toolchain,
        binaries=binaries,
        steps=inspect_step_directories(ctx),
        analyzed=analyzed,
        extracted=extracted,
    )


def init(
    ctx: WorkspaceContext,
    *,
    persist_config: bool = False,
    skip_toolchain: bool = False,
    skip_binaries: bool = False,
    on_progress: ProgressCallback = noop_progress,
) -> InitResult:
    """Initialize `twdll.toml`, `.twdll/init/binaries/`, and `.twdll/init/tools/` (`twdll init`)."""
    config_existed = ctx.paths.config_file.is_file()
    if not config_existed or persist_config:
        save_config(ctx)

    ctx.paths.init_dir.mkdir(parents=True, exist_ok=True)
    steamapps_dirs = discover_steamapps_dirs(
        candidate_steam_roots(ctx.host_os),
        host_os=ctx.host_os,
    )
    binaries = resolve_all_binaries(
        ctx,
        steamapps_dirs,
        stage=not skip_binaries,
        on_progress=on_progress,
    )
    if not skip_binaries:
        binaries = _launch_missing_depot_consoles(binaries, ctx.host_os)

    toolchain = (
        resolve_toolchain(ctx)
        if skip_toolchain
        else provision_toolchain(ctx, on_progress=on_progress)
    )
    if not skip_toolchain:
        ensure_dwarf_exporter_built(ctx, toolchain, on_progress=on_progress)
    return InitResult(
        config_file=ctx.paths.config_file,
        config_created=not config_existed,
        toolchain=toolchain,
        binaries=binaries,
    )
