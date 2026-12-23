"""Extract pass slot: bounded-window parallel Ghidra decompiler worker pool."""

from __future__ import annotations

import contextlib
import os
import re
import threading
import time
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

from twdll._ghidra import runtime
from twdll.database import ExtractStagingWriter
from twdll.domain import (
    Address,
    DecompileStatus,
    ExtractPassName,
    PassStats,
    ProgressCallback,
    ProgressEvent,
    ProgressKind,
    PseudocodeRow,
    WorkspaceContext,
    noop_progress,
)

_MIN_DECOMPILE_PAYLOAD_MB = 512
_BATCH_SIZE = 500
_DEFAULT_RETRY_TIMEOUT_SECONDS = 600
# The name of an "Override Signature" shows up where the call is also a jump target.
_CALL_OVERRIDE_LABEL = re.compile(r"\boverride_prt_([0-9a-f]+)_[0-9a-f]+\b")


@dataclass(frozen=True, slots=True)
class DecompileOptions:
    timeout_seconds: int = 30
    retry_timeout_seconds: int = _DEFAULT_RETRY_TIMEOUT_SECONDS
    recycle_every: int = 2000
    max_workers: int = 1
    max_payload_mb: int = _MIN_DECOMPILE_PAYLOAD_MB


def _configure_decompiler_payload(decomp: Any, program: Any, max_payload_mb: int) -> None:
    opts = runtime.jclass("ghidra.app.decompiler.DecompileOptions")()
    opts.grabFromProgram(program)
    opts.setMaxPayloadMBytes(max_payload_mb)
    decomp.setOptions(opts)


class _DecompileWorker:
    """Single-thread `DecompInterface` + `TaskMonitorAdapter` lifecycle wrapper."""

    def __init__(
        self,
        program: Any,
        max_payload_mb: int = _MIN_DECOMPILE_PAYLOAD_MB,
    ) -> None:
        self.decomp = runtime.jclass("ghidra.app.decompiler.DecompInterface")()
        self.monitor = runtime.jclass("ghidra.util.task.TaskMonitorAdapter")(True)
        _configure_decompiler_payload(self.decomp, program, max_payload_mb)
        self.decomp.openProgram(program)
        self.count = 0

    def decompile_function(self, gh_func: Any, timeout_seconds: int) -> Any:
        # This call also empties the cache of the native decompiler. Keeping the cache saves no time
        # and carries the types of global variables over into the functions that follow.
        return self.decomp.decompileFunction(gh_func, timeout_seconds, self.monitor)

    def cancel(self) -> None:
        with contextlib.suppress(Exception):
            self.monitor.cancel()

    def dispose(self) -> None:
        with contextlib.suppress(Exception):
            self.decomp.dispose()


def _result_to_row(addr: Address, res: Any, elapsed_ms: int) -> tuple[PseudocodeRow, bool]:
    if res is None:
        row = PseudocodeRow(
            addr, DecompileStatus.ERROR, None, "null DecompileResults", 0, elapsed_ms
        )
        return row, True
    if bool(res.isTimedOut()):
        msg = str(res.getErrorMessage() or "decompile timed out").strip()
        row = PseudocodeRow(addr, DecompileStatus.TIMEOUT, None, msg, 0, elapsed_ms)
        return row, True
    if not bool(res.decompileCompleted()):
        msg = str(res.getErrorMessage() or "decompile failed").strip()
        row = PseudocodeRow(addr, DecompileStatus.ERROR, None, msg, 0, elapsed_ms)
        return row, True
    decomp_fn = res.getDecompiledFunction()
    # Ghidra ends lines the way the host system does; the database must not depend on the host.
    c_code = str(decomp_fn.getC()).replace("\r\n", "\n") if decomp_fn is not None else ""
    c_code = _CALL_OVERRIDE_LABEL.sub(r"LAB_\1", c_code)
    line_count = c_code.count("\n") + (1 if c_code else 0)
    row = PseudocodeRow(addr, DecompileStatus.OK, c_code, None, line_count, elapsed_ms)
    return row, False


def _is_worth_retrying(row: PseudocodeRow) -> bool:
    """A dead native decompiler says nothing about the function: a new process often succeeds."""
    return row.status == DecompileStatus.TIMEOUT or (
        row.status == DecompileStatus.ERROR and "process died" in (row.error_message or "")
    )


class _WorkerPoolState:
    """Thread-local worker manager with global cancellation and disposal registry."""

    def __init__(
        self,
        program: Any,
        options: DecompileOptions,
    ) -> None:
        self._program = program
        self._options = options
        self._addr_space = program.getAddressFactory().getDefaultAddressSpace()
        self._memory = program.getMemory()
        self._fm = program.getFunctionManager()
        self._local = threading.local()
        self._lock = threading.Lock()
        self._workers: list[_DecompileWorker] = []
        self._cancelled = threading.Event()

    def _get_worker(self) -> _DecompileWorker:
        worker: _DecompileWorker | None = getattr(self._local, "worker", None)
        if worker is None:
            worker = _DecompileWorker(self._program, self._options.max_payload_mb)
            self._local.worker = worker
            with self._lock:
                self._workers.append(worker)
        return worker

    def _recycle_worker(self) -> None:
        worker: _DecompileWorker | None = getattr(self._local, "worker", None)
        if worker is not None:
            worker.dispose()
            self._local.worker = None

    def _execute_retry(
        self,
        gh_func: Any,
        addr: Address,
        started: float,
    ) -> PseudocodeRow | None:
        if self._cancelled.is_set():
            return None
        if self._options.retry_timeout_seconds <= self._options.timeout_seconds:
            return None
        try:
            retry_worker = self._get_worker()
            if self._cancelled.is_set():
                self._recycle_worker()
                return None
            res = retry_worker.decompile_function(gh_func, self._options.retry_timeout_seconds)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            retry_row, retry_failed = _result_to_row(addr, res, elapsed_ms)
            retry_worker.count += 1
            if retry_failed or retry_worker.count >= self._options.recycle_every:
                self._recycle_worker()
            return retry_row
        except Exception as retry_exc:
            self._recycle_worker()
            elapsed_ms = int((time.monotonic() - started) * 1000)
            retry_msg = f"{type(retry_exc).__name__}: {retry_exc}"
            status = (
                DecompileStatus.TIMEOUT if "timeout" in retry_msg.lower() else DecompileStatus.ERROR
            )
            return PseudocodeRow(addr, status, None, retry_msg, 0, elapsed_ms)

    def _handle_decompile_exception(
        self,
        exc: Exception,
        addr: Address,
        started: float,
        gh_func: Any = None,
    ) -> PseudocodeRow:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        self._recycle_worker()
        msg = f"{type(exc).__name__}: {exc}"
        is_timeout = "timeout" in msg.lower()
        if is_timeout and gh_func is not None:
            retried = self._execute_retry(gh_func, addr, started)
            if retried is not None:
                return retried
        status = DecompileStatus.TIMEOUT if is_timeout else DecompileStatus.ERROR
        return PseudocodeRow(addr, status, None, msg, 0, elapsed_ms)

    def decompile_one(self, addr: Address) -> PseudocodeRow:
        started = time.monotonic()
        gh_func: Any = None
        try:
            gh_addr = self._addr_space.getAddress(int(addr))
            block = self._memory.getBlock(gh_addr)
            if block is not None and not bool(block.isInitialized()):
                return PseudocodeRow(addr, DecompileStatus.SKIPPED, None, None, 0, 0)
            gh_func = self._fm.getFunctionAt(gh_addr)
            if gh_func is None:
                return PseudocodeRow(addr, DecompileStatus.SKIPPED, None, None, 0, 0)
            worker = self._get_worker()
            res = worker.decompile_function(gh_func, self._options.timeout_seconds)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            row, failed = _result_to_row(addr, res, elapsed_ms)
            worker.count += 1
            if failed or worker.count >= self._options.recycle_every:
                self._recycle_worker()

            if _is_worth_retrying(row):
                retried = self._execute_retry(gh_func, addr, started)
                if retried is not None:
                    return retried
            return row
        except Exception as exc:
            return self._handle_decompile_exception(exc, addr, started, gh_func)

    def cancel_all(self) -> None:
        self._cancelled.set()
        with self._lock:
            workers = list(self._workers)
        for worker in workers:
            worker.cancel()

    def dispose_all(self) -> None:
        with self._lock:
            workers = list(self._workers)
            self._workers.clear()
        for worker in workers:
            worker.dispose()


def iter_pseudocode(
    program: Any,
    addresses: Sequence[Address],
    options: DecompileOptions,
) -> Iterator[PseudocodeRow]:
    """Decompile `addresses` using a bounded-window future pool (`2 * W` in flight)."""
    if not addresses:
        return
    workers = max(1, options.max_workers)
    window = max(2 * workers, 2)
    state = _WorkerPoolState(program, options)
    pool = ThreadPoolExecutor(max_workers=workers)
    in_flight: set[Future[PseudocodeRow]] = set()
    idx = 0
    try:
        while idx < len(addresses) and len(in_flight) < window:
            in_flight.add(pool.submit(state.decompile_one, addresses[idx]))
            idx += 1
        while in_flight:
            done, in_flight = wait(in_flight, return_when=FIRST_COMPLETED)
            for fut in done:
                yield fut.result()
                if idx < len(addresses):
                    in_flight.add(pool.submit(state.decompile_one, addresses[idx]))
                    idx += 1
    except KeyboardInterrupt:
        state.cancel_all()
        raise
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
        state.dispose_all()


def _flush_pseudocode_batch(
    batch: list[PseudocodeRow],
    writer: ExtractStagingWriter,
) -> None:
    if not batch:
        return
    batch.sort(key=lambda r: int(r.function_address))
    writer.insert_pseudocode_batch(batch)
    batch.clear()


def _write_pseudocode_stream(
    rows: Iterable[PseudocodeRow],
    writer: ExtractStagingWriter,
    total: int,
    prefix: str,
    on_progress: ProgressCallback,
) -> tuple[int, int, int, int]:
    counts: Counter[DecompileStatus] = Counter()
    batch: list[PseudocodeRow] = []
    started = time.monotonic()
    last_emit = 0.0
    tag = f"{prefix}: " if prefix else ""
    for done, row in enumerate(rows, start=1):
        counts[row.status] += 1
        batch.append(row)
        if len(batch) >= _BATCH_SIZE:
            _flush_pseudocode_batch(batch, writer)
        now = time.monotonic()
        if done == total or (now - last_emit) >= 0.25:
            last_emit = now
            rate = done / max(now - started, 0.001)
            label = (
                f"{tag}decompiling "
                f"(ok={counts[DecompileStatus.OK]} "
                f"err={counts[DecompileStatus.ERROR]} "
                f"to={counts[DecompileStatus.TIMEOUT]} "
                f"{rate:.1f}/s)"
            )
            on_progress(
                ProgressEvent(
                    kind=ProgressKind.STEP,
                    task_key="extract_detail",
                    label=label,
                    completed=done,
                    total=total,
                )
            )
    _flush_pseudocode_batch(batch, writer)
    return (
        counts[DecompileStatus.OK],
        counts[DecompileStatus.TIMEOUT],
        counts[DecompileStatus.ERROR],
        counts[DecompileStatus.SKIPPED],
    )


def run_pseudocode(
    program: Any,
    writer: ExtractStagingWriter,
    ctx: WorkspaceContext,
    *,
    prefix: str = "",
    on_progress: ProgressCallback = noop_progress,
    max_payload_mb: int = _MIN_DECOMPILE_PAYLOAD_MB,
    decompile_timeout: int = 30,
    min_retry_timeout: int = _DEFAULT_RETRY_TIMEOUT_SECONDS,
) -> PassStats:
    """Extract decompiled pseudocode for all staged `functions` rows into `writer`."""
    stats = runtime.StatsCollector(ExtractPassName.PSEUDOCODE)
    func_addrs = writer.load_function_addresses(order_by_size_desc=True)
    workers = runtime.recommended_worker_count(
        ctx.host_os,
        os.cpu_count(),
        runtime.detect_available_ram_bytes(ctx.host_os),
    )
    options = DecompileOptions(
        timeout_seconds=decompile_timeout,
        retry_timeout_seconds=max(decompile_timeout * 3, min_retry_timeout),
        recycle_every=2000,
        max_workers=workers,
        max_payload_mb=max_payload_mb,
    )
    ok_cnt, timeout_cnt, err_cnt, skip_cnt = _write_pseudocode_stream(
        iter_pseudocode(program, func_addrs, options),
        writer,
        len(func_addrs),
        prefix,
        on_progress,
    )
    stats.inc("functions_total", len(func_addrs))
    stats.inc("ok", ok_cnt)
    stats.inc("timeout", timeout_cnt)
    stats.inc("error", err_cnt)
    stats.inc("skipped", skip_cnt)
    return stats.freeze()
