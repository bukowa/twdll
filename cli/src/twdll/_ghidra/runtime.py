"""Shared PyGhidra/JVM runtime, project staging, Java bridge, and pass telemetry helpers."""

from __future__ import annotations

import ctypes
import hashlib
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from collections import Counter
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from twdll.domain import (
    Address,
    BinaryName,
    DwarfInjectionReport,
    DwarfParameterRow,
    DwarfPassName,
    DwarfTypeRow,
    HostOS,
    PassStats,
    ProgressCallback,
    ProgressEvent,
    ProgressKind,
    ToolName,
    WorkspaceContext,
    resolve_toolchain,
)

_MAX_DETERMINATE_TOTAL = 100_000_000
_GIB = 1024 * 1024 * 1024
_LOW_RAM_THRESHOLD_BYTES = 16 * _GIB
MAX_DECOMPILE_WORKERS = 8
# The analysis leaves out a function that is not decompiled in time and counts it as an error. The
# slowest function known needs 7 minutes on a busy Ryzen 9 5900X: the limit only stops one that
# would never end, so the result does not depend on how fast or how busy the computer is.
ANALYSIS_DECOMPILE_TIMEOUT_SECONDS = 1800
# A few functions may fail without harm. More than one step in a thousand means that the pass itself
# is broken, for example by an update of Ghidra. `twdll extract` refuses a database in the same way.
MAX_ERROR_SHARE = 0.001

_PROGRAM_DWARF_TYPES: dict[int, tuple[dict[int, Any], dict[int, DwarfTypeRow]]] = {}


def set_program_dwarf_types(
    program: Any,
    type_map: dict[int, Any],
    type_rows: dict[int, DwarfTypeRow],
) -> None:
    """Bind materialized DWARF `type_map` and `type_rows` to `program` for downstream passes."""
    _PROGRAM_DWARF_TYPES[id(program)] = (type_map, type_rows)


def get_program_dwarf_types(program: Any) -> tuple[dict[int, Any], dict[int, DwarfTypeRow]]:
    """Retrieve materialized DWARF `type_map` and `type_rows` bound to `program`."""
    cached = _PROGRAM_DWARF_TYPES.get(id(program))
    if cached is None:
        msg = "DWARF type shells have not been materialized for this ProgramDB instance."
        raise RuntimeError(msg)
    return cached


def clear_program_dwarf_types(program: Any) -> None:
    """Release any cached DWARF type dictionaries bound to `program`."""
    _PROGRAM_DWARF_TYPES.pop(id(program), None)


def split_cpp_namespace(qualified_name: str) -> tuple[tuple[str, ...], str]:
    """Split a C++ qualified name at top-level `::` into `(namespace_parts, leaf)`."""
    parts: list[str] = []
    angle = 0
    paren = 0
    start = 0
    i = 0
    n = len(qualified_name)
    while i < n:
        ch = qualified_name[i]
        if ch == "<":
            angle += 1
        elif ch == ">" and angle > 0:
            angle -= 1
        elif ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == ":" and angle == 0 and paren == 0 and qualified_name[i : i + 2] == "::":
            seg = qualified_name[start:i].replace("/", "_")
            if seg:
                parts.append(seg)
            i += 2
            start = i
            continue
        i += 1
    leaf = qualified_name[start:].replace("/", "_") or "unnamed"
    return tuple(parts), leaf


_CATEGORY_SEGMENT_MAX_LEN = 120
_CATEGORY_HASH_BYTES = 6  # 12 hex chars -> 107 + 1 + 12 = 120


def _sanitize_category_segment(seg: str) -> str:
    if len(seg) <= _CATEGORY_SEGMENT_MAX_LEN:
        return seg
    digest = hashlib.blake2b(seg.encode("utf-8"), digest_size=_CATEGORY_HASH_BYTES).hexdigest()
    prefix_len = _CATEGORY_SEGMENT_MAX_LEN - len(digest) - 1
    return f"{seg[:prefix_len]}_{digest}"


def make_category_path(category_path_cls: Any, ns_parts: tuple[str, ...]) -> Any:
    """Build a Ghidra `/dwarf/...` `CategoryPath` from namespace segments."""
    safe = [_sanitize_category_segment(p) for p in ns_parts if p]
    if not safe:
        return category_path_cls("/dwarf")
    return category_path_cls("/dwarf/" + "/".join(safe))


def unwrap_type_row(tid: int | None, type_rows: dict[int, DwarfTypeRow]) -> DwarfTypeRow | None:
    """Follow `typedef`/`const`/`volatile` wrappers up to 8 hops."""
    cur = tid
    for _ in range(8):
        if cur is None or cur not in type_rows:
            return None
        t = type_rows[cur]
        if t.kind in ("typedef", "const", "volatile"):
            cur = t.target_type_id
            continue
        return t
    return None


def is_ptr_to_member_func(t: DwarfTypeRow, type_rows: dict[int, DwarfTypeRow]) -> bool:
    """Return True if a `ptr_to_member` targets a subroutine (16-byte Itanium ABI)."""
    if t.target_type_id is not None:
        target = unwrap_type_row(t.target_type_id, type_rows)
        if target is not None:
            return target.kind == "subroutine"
    return t.byte_size == 16


def unwrap_type_size(tid: int | None, type_rows: dict[int, DwarfTypeRow]) -> int | None:
    """Return ABI byte size after unwrapping `typedef`/`const`/`volatile`."""
    t = unwrap_type_row(tid, type_rows)
    if t is None:
        return None
    if t.kind in ("pointer", "reference", "rvalue_reference"):
        return 8
    if t.kind == "ptr_to_member":
        return 16 if is_ptr_to_member_func(t, type_rows) else 8
    return t.byte_size


def is_phantom_param(pr: DwarfParameterRow, type_rows: dict[int, DwarfTypeRow]) -> bool:
    """Return True if a DWARF parameter occupies no SysV AMD64 ABI register or stack slot."""
    if pr.name == "__in_chrg" and pr.is_artificial and not pr.is_object_pointer:
        return True
    if pr.storage_kind != "none":
        return False
    ut = unwrap_type_row(pr.type_id, type_rows)
    if ut is None:
        return False
    if ut.kind == "primitive" and ut.qualified_name == "void":
        return True
    return ut.abi_class == "no_class"


class _WindowsMemoryStatusEx(ctypes.Structure):
    _fields_ = (
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    )


def _detect_linux_ram_bytes(meminfo_path: Path, *, available: bool = False) -> int | None:
    try:
        text = meminfo_path.read_text(encoding="utf-8")
    except OSError:
        return None
    if not available:
        for line in text.splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1]) * 1024
        return None

    mem_free = 0
    buffers = 0
    cached = 0
    for line in text.splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) * 1024
        elif line.startswith("MemFree:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                mem_free = int(parts[1]) * 1024
        elif line.startswith("Buffers:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                buffers = int(parts[1]) * 1024
        elif line.startswith("Cached:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                cached = int(parts[1]) * 1024
    fallback = mem_free + buffers + cached
    return fallback if fallback > 0 else None


def _detect_windows_ram_bytes(*, available: bool = False) -> int | None:
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None
    status = _WindowsMemoryStatusEx()
    status.dwLength = ctypes.sizeof(_WindowsMemoryStatusEx)
    if not windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return int(status.ullAvailPhys if available else status.ullTotalPhys)


def detect_host_ram_bytes(
    host_os: HostOS,
    *,
    available: bool = False,
    meminfo_path: Path | None = None,
) -> int | None:
    """Detect host RAM in bytes (total or available) using stdlib only (None if unavailable)."""
    match host_os:
        case HostOS.LINUX:
            return _detect_linux_ram_bytes(
                meminfo_path or Path("/proc/meminfo"), available=available
            )
        case HostOS.WINDOWS:
            return _detect_windows_ram_bytes(available=available)


def detect_available_ram_bytes(
    host_os: HostOS,
    *,
    meminfo_path: Path | None = None,
) -> int | None:
    """Detect available physical host RAM in bytes via stdlib (None if unavailable)."""
    return detect_host_ram_bytes(host_os, available=True, meminfo_path=meminfo_path)


def recommended_jvm_heap_gb(avail_ram_bytes: int | None) -> int:
    """Return bounded JVM `-Xmx` heap size in GiB based on available host RAM."""
    env_override = os.environ.get("TWDLL_JVM_HEAP_GB")
    if env_override:
        try:
            val = int(env_override)
            if val >= 1:
                return val
        except ValueError:
            pass
    if avail_ram_bytes is None:
        return 8
    avail_gb = avail_ram_bytes // _GIB
    # Retain 3 GiB headroom for OS, JVM Metaspace, and native decompiler processes.
    # Empirical bounds: 4 GiB minimum safe for ELF64 Attila; 16 GiB peak throughput plateau.
    return max(4, min(avail_gb - 3, 16))


def recommended_worker_count(
    host_os: HostOS,
    cpu_count: int | None,
    avail_ram_bytes: int | None,
) -> int:
    """Return bounded decompiler worker count safe for available RAM and CPU cores."""
    env_override = os.environ.get("TWDLL_DECOMPILE_WORKERS")
    if env_override:
        try:
            val = int(env_override)
            if val >= 1:
                return val
        except ValueError:
            pass
    _ = host_os
    cpu_workers = max(1, (cpu_count or 2) // 2)
    if avail_ram_bytes is None:
        return min(cpu_workers, MAX_DECOMPILE_WORKERS)
    avail_gb = avail_ram_bytes // _GIB
    heap_gb = recommended_jvm_heap_gb(avail_ram_bytes)
    ram_headroom_gb = max(0, avail_gb - heap_gb)
    # Allocate 512 MiB safe headroom per native decompiler process (2 workers per free GiB).
    ram_workers = max(1, ram_headroom_gb * 2)
    return min(ram_workers, cpu_workers, MAX_DECOMPILE_WORKERS)


def redirect_java_stdout_to_stderr() -> None:
    """Redirect `java.lang.System.out` to `java.lang.System.err` for clean CLI `--json` output."""
    java_system = jclass("java.lang.System")
    java_system.setOut(java_system.err)


class _GhidraProgressMonitor:
    """Forwards Ghidra `TaskMonitor` updates to `ProgressCallback`."""

    def __init__(
        self,
        binary: BinaryName,
        on_progress: ProgressCallback,
        task_key: str = "ghidra_detail",
        on_message: Callable[[str], None] | None = None,
    ) -> None:
        self._binary = binary
        self._on_progress = on_progress
        self._task_key = task_key
        self._on_message = on_message
        self._message = "initializing..."
        self._maximum = 0
        self._progress = 0
        self._indeterminate = False
        self._cancelled = False
        self._cancel_enabled = False
        self._last_emit = 0.0

    def _emit(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_emit) < 0.25:
            return
        self._last_emit = now
        total = (
            self._maximum
            if (0 < self._maximum <= _MAX_DETERMINATE_TOTAL and not self._indeterminate)
            else None
        )
        completed = min(self._progress, total) if total is not None else self._progress
        self._on_progress(
            ProgressEvent(
                kind=ProgressKind.STEP,
                task_key=self._task_key,
                label=f"{self._binary.value}: {self._message}",
                completed=completed,
                total=total,
            )
        )

    def isCancelled(self) -> bool:
        return self._cancelled

    def setShowProgressValue(self, _show: bool) -> None:
        pass

    def setMessage(self, message: object) -> None:
        text = " ".join(str(message).split()) if message is not None else ""
        if text and text != self._message:
            self._message = text
            if self._on_message is not None:
                self._on_message(text)
            self._emit(force=True)

    def getMessage(self) -> str:
        return self._message

    def initialize(self, max_value: int, message: object = None) -> None:
        new_max = max(0, int(max_value))
        same_max = new_max == self._maximum and new_max > 0
        self._maximum = new_max
        self._progress = 0
        msg_changed = False
        if message is not None:
            text = str(message).strip()
            if text and text != self._message:
                self._message = text
                msg_changed = True
                if self._on_message is not None:
                    self._on_message(text)
        self._emit(force=msg_changed or not same_max)

    def setMaximum(self, max_value: int) -> None:
        self._maximum = max(0, int(max_value))
        self._emit()

    def getMaximum(self) -> int:
        return self._maximum

    def setIndeterminate(self, indeterminate: bool) -> None:
        self._indeterminate = bool(indeterminate)
        self._emit(force=True)

    def isIndeterminate(self) -> bool:
        return self._indeterminate

    def setProgress(self, value: int) -> None:
        self._progress = max(0, int(value))
        self._emit()

    def getProgress(self) -> int:
        return self._progress

    def incrementProgress(self, amount: int = 1) -> None:
        self._progress += int(amount)
        self._emit()

    def increment(self, amount: int = 1) -> None:
        self._progress += int(amount)
        self._emit()

    def checkCancelled(self) -> None:
        pass

    def cancel(self) -> None:
        self._cancelled = True

    def addCancelledListener(self, _listener: object) -> None:
        pass

    def removeCancelledListener(self, _listener: object) -> None:
        pass

    def setCancelEnabled(self, enabled: bool) -> None:
        self._cancel_enabled = bool(enabled)

    def isCancelEnabled(self) -> bool:
        return self._cancel_enabled

    def clearCancelled(self) -> None:
        self._cancelled = False


def make_task_monitor(
    binary: BinaryName,
    on_progress: ProgressCallback,
    task_key: str = "ghidra_detail",
    on_message: Callable[[str], None] | None = None,
) -> Any:
    """Create a Ghidra `TaskMonitor` proxy forwarding updates to `on_progress`."""
    try:
        import jpype

        proxy = jpype.JProxy(
            "ghidra.util.task.TaskMonitor",
            inst=_GhidraProgressMonitor(
                binary,
                on_progress,
                task_key=task_key,
                on_message=on_message,
            ),
        )
        return jpype.JObject(proxy, "ghidra.util.task.TaskMonitor")
    except Exception:
        import pyghidra

        return cast("Any", pyghidra).task_monitor()


def jclass(name: str) -> Any:
    """Load a Java class by fully-qualified name via `jpype.JClass`."""
    import jpype

    return cast("Any", jpype).JClass(name)


def jarray(cls_name: str, items: Sequence[Any]) -> Any:
    """Construct a typed Java array from `items` via `jpype.JArray`."""
    import jpype

    jp = cast("Any", jpype)
    return jp.JArray(jp.JClass(cls_name))(list(items))


class StatsCollector:
    """Mutable pass-local telemetry accumulator exporting frozen `PassStats`."""

    def __init__(self, pass_name: str, max_samples: int = 10) -> None:
        self._pass_name = str(pass_name)
        self._max_samples = max_samples
        self._counts: Counter[str] = Counter()
        self._error_counts: Counter[str] = Counter()
        self._sample_errors: list[str] = []
        self._started = time.monotonic()

    def inc(self, key: str, amount: int = 1) -> None:
        self._counts[key] += amount

    def record_error(self, key: str, context: str, exc: Exception) -> None:
        self._error_counts[key] += 1
        if len(self._sample_errors) < self._max_samples:
            self._sample_errors.append(f"{context}: {type(exc).__name__}: {exc}")

    def freeze(self) -> PassStats:
        return PassStats(
            pass_name=self._pass_name,
            counts=tuple(sorted(self._counts.items())),
            error_counts=tuple(sorted(self._error_counts.items())),
            sample_errors=tuple(self._sample_errors),
            duration_seconds=round(time.monotonic() - self._started, 3),
        )


def require_few_errors(stats: PassStats) -> None:
    """Raise when a pass failed so often that its result must not replace an earlier project."""
    errors = sum(count for _, count in stats.error_counts)
    handled = errors + sum(count for _, count in stats.counts)
    if errors > handled * MAX_ERROR_SHARE:
        samples = "".join(f"\n  {sample}" for sample in stats.sample_errors)
        raise RuntimeError(
            f"{stats.pass_name}: {errors} of {handled} steps failed, "
            f"the project was not saved{samples}"
        )


def build_injection_report(
    pass1: PassStats,
    pass2: PassStats,
    pass3: PassStats,
    pass4: PassStats,
) -> DwarfInjectionReport:
    """Aggregate Pass 1-4 telemetry into an immutable `DwarfInjectionReport`."""
    total_errors = sum(count for s in (pass1, pass2, pass3, pass4) for _, count in s.error_counts)
    return DwarfInjectionReport(
        pass1=pass1,
        pass2=pass2,
        pass3=pass3,
        pass4=pass4,
        total_errors=total_errors,
    )


def build_injection_report_from_passes(stats_seq: Sequence[PassStats]) -> DwarfInjectionReport:
    """Build `DwarfInjectionReport` from a sequence of DWARF enrich `PassStats`."""
    by_name = {s.pass_name: s for s in stats_seq}
    p1 = by_name.get(DwarfPassName.PASS1_TYPES.value, PassStats(DwarfPassName.PASS1_TYPES))
    p2 = by_name.get(DwarfPassName.PASS2_LAYOUTS.value, PassStats(DwarfPassName.PASS2_LAYOUTS))
    p3 = by_name.get(
        DwarfPassName.PASS3_SIGNATURES.value, PassStats(DwarfPassName.PASS3_SIGNATURES)
    )
    p4 = by_name.get(DwarfPassName.PASS4_LOCALS.value, PassStats(DwarfPassName.PASS4_LOCALS))
    return build_injection_report(p1, p2, p3, p4)


def collect_program_function_addresses(program: Any) -> tuple[Address, ...]:
    """Return non-external memory function entry addresses from `program`."""
    addrs: list[Address] = []
    for fn in program.getFunctionManager().getFunctions(True):
        entry = fn.getEntryPoint()
        if bool(entry.isMemoryAddress()):
            addrs.append(Address(int(entry.getOffset())))
    return tuple(addrs)


def require_ghidra_toolchain(ctx: WorkspaceContext) -> tuple[Path, Path]:
    """Resolve and validate the Ghidra and JDK directories for `ctx`."""
    tools = {tool.name: tool.path for tool in resolve_toolchain(ctx).tools}
    ghidra_dir = tools.get(ToolName.GHIDRA)
    if ghidra_dir is None or not ghidra_dir.is_dir():
        raise FileNotFoundError(
            "Ghidra installation not found; run 'twdll init' or set ghidra_dir."
        )
    java_home = tools.get(ToolName.JAVA)
    if java_home is None or not java_home.is_dir():
        raise FileNotFoundError("JDK installation not found; run 'twdll init' or set java_home.")
    return ghidra_dir, java_home


def analyze_address_set(program: Any, addresses: Any) -> None:
    """Run every enabled auto-analyzer over `addresses` only.

    Functions a pass creates after auto-analysis get no operand references, switch tables or
    stack analysis until the analyzers are told about them.
    """
    monitor = jclass("ghidra.util.task.TaskMonitor").DUMMY
    manager = jclass("ghidra.app.plugin.core.analysis.AutoAnalysisManager").getAnalysisManager(
        program
    )
    # Some analyzers run Ghidra scripts, which need the script bundle host to exist.
    script_util = jclass("ghidra.app.script.GhidraScriptUtil")
    script_util.acquireBundleHostReference()
    tx_id = program.startTransaction("Analyze recovered code")
    committed = False
    try:
        manager.reAnalyzeAll(addresses)
        manager.startAnalysis(monitor, False)
        committed = True
    finally:
        program.endTransaction(tx_id, committed)
        script_util.releaseBundleHostReference()


def start_ghidra(ctx: WorkspaceContext, *, redirect_stdout: bool = False) -> Path:
    """Configure JVM environment variables and start `pyghidra` idempotently."""
    ghidra_dir, java_home = require_ghidra_toolchain(ctx)
    os.environ["JAVA_HOME"] = str(java_home)
    os.environ["JAVA_HOME_OVERRIDE"] = str(java_home)
    import pyghidra

    pyg = cast("Any", pyghidra)
    started_fn = getattr(pyg, "started", None)
    already_started = bool(started_fn()) if callable(started_fn) else False
    if not already_started:
        heap_gb = recommended_jvm_heap_gb(detect_available_ram_bytes(ctx.host_os))
        launcher_cls = getattr(pyg, "HeadlessPyGhidraLauncher", None)
        if launcher_cls is not None:
            launcher = launcher_cls(install_dir=ghidra_dir)
            launcher.add_vmargs(f"-Xmx{heap_gb}G")
            launcher.start()
        else:
            pyg.start(install_dir=ghidra_dir)
    if redirect_stdout:
        redirect_java_stdout_to_stderr()
    return ghidra_dir


def remove_ghidra_project(gpr_path: Path, rep_dir: Path) -> None:
    """Remove `.gpr` and `.rep/` artifacts if they exist."""
    gpr_path.unlink(missing_ok=True)
    if rep_dir.exists():
        shutil.rmtree(rep_dir)


def replace_ghidra_project(src_gpr: Path, src_rep: Path, dst_gpr: Path, dst_rep: Path) -> None:
    """Install a finished `.gpr`/`.rep` pair over `dst_*`, restoring the prior project on error."""
    dst_gpr.parent.mkdir(parents=True, exist_ok=True)
    new_gpr = dst_gpr.with_name(f"{dst_gpr.name}.new")
    new_rep = dst_rep.with_name(f"{dst_rep.name}.new")
    old_gpr = dst_gpr.with_name(f"{dst_gpr.name}.old")
    old_rep = dst_rep.with_name(f"{dst_rep.name}.old")

    remove_ghidra_project(new_gpr, new_rep)
    remove_ghidra_project(old_gpr, old_rep)

    moved_old_gpr = False
    moved_old_rep = False
    try:
        shutil.copy2(src_gpr, new_gpr)
        shutil.copytree(src_rep, new_rep)
        if dst_gpr.exists():
            dst_gpr.rename(old_gpr)
            moved_old_gpr = True
        if dst_rep.exists():
            dst_rep.rename(old_rep)
            moved_old_rep = True
        new_gpr.rename(dst_gpr)
        new_rep.rename(dst_rep)
    except Exception:
        remove_ghidra_project(new_gpr, new_rep)
        if moved_old_gpr:
            dst_gpr.unlink(missing_ok=True)
            if old_gpr.exists():
                old_gpr.rename(dst_gpr)
        if moved_old_rep:
            if dst_rep.exists():
                shutil.rmtree(dst_rep)
            if old_rep.exists():
                old_rep.rename(dst_rep)
        raise
    remove_ghidra_project(old_gpr, old_rep)


@contextmanager
def ghidra_temp_dir(host_os: HostOS) -> Generator[Path]:
    """Yield a dot-free temporary directory for Ghidra project staging."""
    match host_os:
        case HostOS.LINUX:
            var_tmp = Path("/var/tmp")
            base_dir = var_tmp if var_tmp.is_dir() and os.access(var_tmp, os.W_OK) else None
            with tempfile.TemporaryDirectory(prefix="twdll_ghidra_", dir=base_dir) as tmp_str:
                yield Path(tmp_str)
        case HostOS.WINDOWS:
            # Python 3.12+ `TemporaryDirectory` applies a protected `0o700` DACL (`OWNER RIGHTS`
            # only), locking out non-elevated desktop sessions when projects built over elevated
            # SSH are moved into `.twdll/`. Create with default inherited ACLs from `%TEMP%`.
            tmp_dir = Path(tempfile.gettempdir()) / f"twdll_ghidra_{uuid.uuid4().hex}"
            tmp_dir.mkdir(parents=True, exist_ok=False)
            try:
                yield tmp_dir
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)


@dataclass(frozen=True, slots=True)
class AnalyzeSessionOptions:
    loader_args: tuple[tuple[str, str], ...] = ()
    configure_program: Callable[[Any], None] | None = None
    passes: tuple[Callable[[Any], PassStats], ...] = ()


def analyze_and_save_project(
    tmp_dir: Path,
    staged_path: Path,
    project_name: str,
    monitor: Any,
    options: AnalyzeSessionOptions | None = None,
) -> tuple[PassStats, ...]:
    """Create, load, configure, analyze, run passes, and save a Ghidra project inside `tmp_dir`."""
    import pyghidra

    opts = options or AnalyzeSessionOptions()
    pyg = cast("Any", pyghidra)
    pass_stats: list[PassStats] = []
    with pyg.open_project(tmp_dir, project_name, create=True) as project:
        loader = pyg.program_loader().project(project).source(str(staged_path))
        for arg_name, arg_value in opts.loader_args:
            loader = loader.addLoaderArg(arg_name, arg_value)
        with loader.load() as load_results:
            load_results.save(monitor)
        with pyg.program_context(project, f"/{staged_path.name}") as program:
            if opts.configure_program is not None:
                opts.configure_program(program)
            pyg.analyze(program, monitor=monitor)
            for pass_fn in opts.passes:
                stats = pass_fn(program)
                require_few_errors(stats)
                pass_stats.append(stats)
            monitor.setMessage("Saving project...")
            program.save("twdll initial analysis", monitor)
    return tuple(pass_stats)


def _link_or_copy_readonly_project(tmp_dir: Path, gpr_path: Path, rep_dir: Path) -> None:
    """Expose `.gpr`/`.rep` in a dot-free temp dir via zero-copy symlinks (copy fallback)."""
    dst_gpr = tmp_dir / gpr_path.name
    dst_rep = tmp_dir / rep_dir.name
    try:
        dst_gpr.symlink_to(gpr_path.resolve())
        dst_rep.symlink_to(rep_dir.resolve(), target_is_directory=True)
    except OSError:
        dst_gpr.unlink(missing_ok=True)
        if dst_rep.is_symlink():
            dst_rep.unlink()
        shutil.copy2(gpr_path, dst_gpr)
        shutil.copytree(rep_dir, dst_rep)


@contextmanager
def open_ghidra_program_readonly(
    gpr_path: Path,
    rep_dir: Path,
    program_name: str,
    host_os: HostOS,
) -> Generator[Any]:
    """Open a `.gpr`/`.rep` program read-only with zero-copy symlinks and no project `.lock`."""
    default_project_data_cls = jclass("ghidra.framework.data.DefaultProjectData")
    domain_file_cls = jclass("ghidra.framework.model.DomainFile")
    project_locator_cls = jclass("ghidra.framework.model.ProjectLocator")
    task_monitor_cls = jclass("ghidra.util.task.TaskMonitor")
    java_object_cls = jclass("java.lang.Object")

    with ghidra_temp_dir(host_os) as tmp_dir:
        _link_or_copy_readonly_project(tmp_dir, gpr_path, rep_dir)
        locator = project_locator_cls(str(tmp_dir), gpr_path.stem)
        project_data = default_project_data_cls(locator, False, False)
        try:
            domain_file = project_data.getFile(f"/{program_name}")
            if domain_file is None:
                msg = f"Program '/{program_name}' not found in Ghidra project '{gpr_path}'."
                raise FileNotFoundError(msg)
            consumer = java_object_cls()
            program = domain_file.getImmutableDomainObject(
                consumer, domain_file_cls.DEFAULT_VERSION, task_monitor_cls.DUMMY
            )
            try:
                yield program
            finally:
                program.release(consumer)
        finally:
            project_data.close()


def _has_dot_path_segment(path: Path) -> bool:
    return any(part.startswith(".") for part in path.parts)


def _is_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return callable(is_junction) and bool(is_junction())


def _dot_free_gui_link_root(host_os: HostOS) -> Path:
    """Return a persistent, dot-free directory root for Ghidra GUI project links."""
    candidates: list[Path] = []
    match host_os:
        case HostOS.LINUX:
            getuid = getattr(os, "getuid", None)
            dir_name = (
                f"twdll_ghidra_projects_{getuid()}" if callable(getuid) else "twdll_ghidra_projects"
            )
            var_tmp = Path("/var/tmp")
            if var_tmp.is_dir() and os.access(var_tmp, os.W_OK):
                candidates.append(var_tmp / dir_name)
            candidates.append(Path(tempfile.gettempdir()) / dir_name)
        case HostOS.WINDOWS:
            local_app_data = os.environ.get("LOCALAPPDATA")
            if local_app_data:
                candidates.append(Path(local_app_data) / "twdll" / "projects")
            candidates.append(Path(tempfile.gettempdir()) / "twdll_ghidra_projects")
    for candidate in candidates:
        probe = candidate.resolve() if candidate.exists() else candidate
        if not _has_dot_path_segment(probe):
            return candidate
    checked = ", ".join(str(c) for c in candidates)
    msg = f"Could not find a dot-free directory for Ghidra GUI project link; checked: {checked}"
    raise RuntimeError(msg)


def _ensure_directory_link(link_dir: Path, target_dir: Path, host_os: HostOS) -> None:
    """Create or refresh a directory symlink (Linux) or NTFS junction (Windows) to `target_dir`."""
    target_resolved = target_dir.resolve()
    if link_dir.exists() or _is_reparse_or_symlink(link_dir):
        if _is_reparse_or_symlink(link_dir):
            try:
                if link_dir.resolve() == target_resolved:
                    return
            except OSError:
                pass
            if link_dir.is_symlink():
                link_dir.unlink()
            else:
                link_dir.rmdir()
        else:
            msg = f"Refusing to overwrite non-link path for Ghidra GUI project link: {link_dir}"
            raise RuntimeError(msg)

    link_dir.parent.mkdir(parents=True, exist_ok=True)
    match host_os:
        case HostOS.LINUX:
            link_dir.symlink_to(target_resolved, target_is_directory=True)
        case HostOS.WINDOWS:
            proc = subprocess.run(
                ["cmd.exe", "/c", "mklink", "/J", str(link_dir), str(target_resolved)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                try:
                    link_dir.symlink_to(target_resolved, target_is_directory=True)
                except OSError as exc:
                    detail = (proc.stderr or proc.stdout).strip()
                    msg = (
                        f"Failed to create Windows junction or symlink {link_dir} -> "
                        f"{target_resolved}: {detail or exc}"
                    )
                    raise RuntimeError(msg) from exc


def resolve_gui_project_path(gpr_path: Path, host_os: HostOS) -> Path:
    """Return a dot-free `.gpr` path acceptable to Ghidra's `ProjectLocator`.

    Ghidra rejects any path containing a dot-prefixed directory (such as `.twdll`).
    When `gpr_path` lies under a dot-prefixed segment, expose its parent directory
    via a stable OS directory link (symlink on Linux, NTFS junction on Windows)
    so edits save directly back into `.twdll/extract/` with zero disk duplication.
    """
    resolved = gpr_path.resolve()
    if not _has_dot_path_segment(resolved.parent):
        return resolved
    link_root = _dot_free_gui_link_root(host_os)
    digest = hashlib.sha256(str(resolved.parent).encode("utf-8")).hexdigest()[:16]
    link_dir = link_root / f"ws_{digest}"
    _ensure_directory_link(link_dir, resolved.parent, host_os)
    return link_dir / resolved.name


def launch_ghidra_gui(ctx: WorkspaceContext, gpr_path: Path) -> Path:
    """Launch the configured Ghidra GUI (`ghidraRun`) on `gpr_path` in a detached process."""
    ghidra_dir, java_home = require_ghidra_toolchain(ctx)
    launcher_name = "ghidraRun.bat" if ctx.host_os is HostOS.WINDOWS else "ghidraRun"
    launcher = ghidra_dir / launcher_name
    if not launcher.is_file():
        msg = f"Ghidra GUI launcher not found: {launcher}"
        raise FileNotFoundError(msg)
    launch_gpr = resolve_gui_project_path(gpr_path, ctx.host_os)
    env = os.environ.copy()
    env["JAVA_HOME"] = str(java_home)
    env["JAVA_HOME_OVERRIDE"] = str(java_home)
    subprocess.Popen(
        [str(launcher), str(launch_gpr)],
        env=env,
        start_new_session=True,
    )
    return launcher


@contextmanager
def open_ghidra_program_copy(
    gpr_path: Path,
    rep_dir: Path,
    program_name: str,
    host_os: HostOS,
    *,
    save_to: tuple[Path, Path] | None = None,
    save_comment: str = "twdll enriched analysis",
) -> Generator[Any]:
    """Copy a `.gpr`/`.rep` project into `ghidra_temp_dir` and yield its open `ProgramDB`."""
    import pyghidra

    pyg = cast("Any", pyghidra)
    saved = False
    with ghidra_temp_dir(host_os) as tmp_dir:
        tmp_gpr = tmp_dir / gpr_path.name
        tmp_rep = tmp_dir / rep_dir.name
        shutil.copy2(gpr_path, tmp_gpr)
        shutil.copytree(rep_dir, tmp_rep)
        with (
            pyg.open_project(tmp_dir, gpr_path.stem, create=False) as project,
            pyg.program_context(project, f"/{program_name}") as program,
        ):
            try:
                yield program
                if save_to is not None:
                    monitor = jclass("ghidra.util.task.TaskMonitor").DUMMY
                    program.save(save_comment, monitor)
                    saved = True
            finally:
                clear_program_dwarf_types(program)
        if saved and save_to is not None:
            dst_gpr, dst_rep = save_to
            replace_ghidra_project(tmp_gpr, tmp_rep, dst_gpr, dst_rep)
