"""Bounded-window parallel Ghidra decompiler worker pool with periodic recycling."""

from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Iterator, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

from twdll._ghidra import lifecycle
from twdll.domain import Address, DecompileStatus, PseudocodeRow

_MIN_DECOMPILE_PAYLOAD_MB = 512


@dataclass(frozen=True, slots=True)
class DecompileOptions:
    timeout_seconds: int = 30
    retry_timeout_seconds: int = 90
    recycle_every: int = 2000
    max_workers: int = 1


class _CachedDecompileBridge:
    """Reflection bridge calling `decompileAt` without per-function `flushCache()`."""

    def __init__(self, decomp: Any) -> None:
        cls = decomp.getClass()
        address_cls = lifecycle.jclass("ghidra.program.model.address.Address")
        self._address_xml = lifecycle.jclass("ghidra.program.model.pcode.AddressXML")
        self._results_cls = lifecycle.jclass("ghidra.app.decompiler.DecompileResults")
        self._dispose_state = lifecycle.jclass(
            "ghidra.app.decompiler.DecompileProcess$DisposeState"
        )
        self._setup_enc = cls.getDeclaredMethod("setupEncodeDecode", [address_cls])
        self._setup_enc.setAccessible(True)
        self._verify_proc = cls.getDeclaredMethod("verifyProcess", [])
        self._verify_proc.setAccessible(True)
        cb_fld = cls.getDeclaredField("decompCallback")
        cb_fld.setAccessible(True)
        self._callback = cb_fld.get(decomp)
        self._proc_fld = cls.getDeclaredField("decompProcess")
        self._proc_fld.setAccessible(True)
        self._decomp = decomp
        self._dtmanage = decomp.getDataTypeManager()
        self._lang = decomp.getLanguage()
        self._cspec = decomp.getCompilerSpec()

    def decompile(self, gh_func: Any, timeout_seconds: int) -> Any:
        entry = gh_func.getEntryPoint()
        self._callback.setFunction(gh_func, entry, None)
        enc_set = self._setup_enc.invoke(self._decomp, [entry])
        self._verify_proc.invoke(self._decomp, [])
        proc = self._proc_fld.get(self._decomp)
        enc_set.mainQuery.clear()
        self._address_xml.encode(enc_set.mainQuery, entry)
        proc.sendCommandTimeout("decompileAt", timeout_seconds, enc_set)
        return self._results_cls(
            gh_func,
            self._lang,
            self._cspec,
            self._dtmanage,
            self._callback.getErrorMessage(),
            enc_set.mainResponse,
            self._dispose_state.NOT_DISPOSED,
        )


def _try_build_cached_bridge(decomp: Any) -> _CachedDecompileBridge | None:
    if not hasattr(decomp, "getClass"):
        return None
    try:
        return _CachedDecompileBridge(decomp)
    except Exception:
        return None


def _configure_decompiler_payload(decomp: Any, program: Any) -> None:
    opts = lifecycle.jclass("ghidra.app.decompiler.DecompileOptions")()
    opts.grabFromProgram(program)
    opts.setMaxPayloadMBytes(max(int(opts.getMaxPayloadMBytes()), _MIN_DECOMPILE_PAYLOAD_MB))
    decomp.setOptions(opts)


class _DecompileWorker:
    """Single-thread `DecompInterface` + `TaskMonitorAdapter` lifecycle wrapper."""

    def __init__(self, program: Any) -> None:
        self.decomp = lifecycle.jclass("ghidra.app.decompiler.DecompInterface")()
        self.monitor = lifecycle.jclass("ghidra.util.task.TaskMonitorAdapter")(True)
        _configure_decompiler_payload(self.decomp, program)
        self.decomp.openProgram(program)
        self._cached = _try_build_cached_bridge(self.decomp)
        self.count = 0

    def decompile_function(self, gh_func: Any, timeout_seconds: int) -> Any:
        if self._cached is not None:
            return self._cached.decompile(gh_func, timeout_seconds)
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
        row = PseudocodeRow(
            addr, DecompileStatus.TIMEOUT, None, "decompile timed out", 0, elapsed_ms
        )
        return row, True
    if not bool(res.decompileCompleted()):
        msg = str(res.getErrorMessage() or "decompile failed").strip()
        row = PseudocodeRow(addr, DecompileStatus.ERROR, None, msg, 0, elapsed_ms)
        return row, True
    decomp_fn = res.getDecompiledFunction()
    c_code = str(decomp_fn.getC()) if decomp_fn is not None else ""
    line_count = c_code.count("\n") + (1 if c_code else 0)
    row = PseudocodeRow(addr, DecompileStatus.OK, c_code, None, line_count, elapsed_ms)
    return row, False


class _WorkerPoolState:
    """Thread-local worker manager with global cancellation and disposal registry."""

    def __init__(self, program: Any, options: DecompileOptions) -> None:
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
            worker = _DecompileWorker(self._program)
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

            if row.status == DecompileStatus.TIMEOUT:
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
