"""PE32 pass: store the register and stack parameters of every function, callees before callers."""

from __future__ import annotations

import itertools
import os
import queue
import struct
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

from iced_x86 import Decoder, FlowControl, Instruction, Mnemonic, Register

from twdll._ghidra import runtime
from twdll._ghidra.analyze_passes.pe32_call_sites import (
    FIRST_ARGUMENT_OFFSET,
    SLOT_BYTES,
    X87_RESULT_BYTES,
    IndirectCall,
    KnownCode,
    ProvenFunction,
    prove_function,
)
from twdll._ghidra.analyze_passes.pe32_float_registers import (
    FloatSignature,
    RegisterValue,
    find_float_signatures,
)
from twdll._ghidra.analyze_passes.pe32_reloc_recovery import (
    load_block_bytes,
    load_exec_block_bytes,
    slice_block_bytes,
)
from twdll.domain import AnalyzePassName, HostOS, PassStats

_MAX_PAYLOAD_MB = 512
# Name of the fixup in Ghidra's `x86win.cspec` for `__alloca_probe` and `__chkstk`.
_STACK_PROBE_FIXUP = "alloca_probe"
# Room for stack arguments in the conventions of `x86win.cspec`. A call of a function that declares
# more shows no arguments at all.
_MAX_ARGUMENT_BYTES = 500
# Of the functions that call a `void` function, very few seem to read a result: there `push eax`
# only makes room for a `float` argument.
_MIN_SHARE_OF_READERS = 0.01
# Ghidra models ST0 as 10 bytes, but a 10-byte return is a hidden pointer argument.
_RESULT_TYPES = {
    1: "undefined1",
    2: "undefined2",
    4: "undefined4",
    8: "undefined8",
    X87_RESULT_BYTES: "double",
}


@dataclass(frozen=True, slots=True)
class DecompiledParameter:
    """One parameter as the decompiler sees it: in a register, or at a stack offset."""

    register: str | None
    stack_offset: int | None
    byte_size: int
    data_type: Any


@dataclass(frozen=True, slots=True)
class DecompiledSignature:
    """What the decompiler makes of a function on its own."""

    parameters: tuple[DecompiledParameter, ...]
    result_type: Any
    # 0 for `void`.
    result_bytes: int


@dataclass(frozen=True, slots=True)
class StoredSignature:
    """Convention and formal parameter types; `None` stands for an unknown 4-byte value."""

    convention: str
    parameter_types: tuple[Any | None, ...]
    has_varargs: bool = False


def _stack_parameter_types(
    parameters: Sequence[DecompiledParameter], callee_pop_bytes: int
) -> tuple[Any | None, ...]:
    """Describe exactly the `callee_pop_bytes` of stack arguments that `RET N` removes.

    The decompiler leaves out arguments the function never reads, but callers still push them.
    """
    by_offset = {p.stack_offset: p for p in parameters if p.stack_offset is not None}
    types: list[Any | None] = []
    offset = FIRST_ARGUMENT_OFFSET
    end = FIRST_ARGUMENT_OFFSET + callee_pop_bytes
    while offset < end:
        parameter = by_offset.get(offset)
        slots = 1 if parameter is None else -(-parameter.byte_size // SLOT_BYTES)
        if parameter is None or offset + slots * SLOT_BYTES > end:
            types.append(None)
            offset += SLOT_BYTES
        else:
            types.append(parameter.data_type)
            offset += slots * SLOT_BYTES
    return tuple(types)


def packed_stack_offsets(sizes: Iterable[int]) -> list[int]:
    """Return the offsets of stack parameters in 32-bit Windows code: each right behind the last."""
    slots = (-(-size // SLOT_BYTES) * SLOT_BYTES for size in sizes)
    return list(itertools.accumulate(slots, initial=FIRST_ARGUMENT_OFFSET))[:-1]


def choose_signature(
    parameters: Sequence[DecompiledParameter],
    callee_pop_bytes: int | None,
    pushed_bytes: frozenset[int] = frozenset(),
    proven: ProvenFunction | None = None,
) -> StoredSignature | None:
    """Return what to store, or `None` to let Ghidra infer the arguments at each call site.

    `pushed_bytes` holds the argument sizes that call sites prove by cleaning up after a
    `__cdecl` callee. `proven` adds what the decompiler leaves out as unused, such as a `this`
    that is only stored, or the end of a structure passed by value.
    """
    if proven is not None:
        # The decompiler does not know the size of an argument that is only pointed at. It calls it
        # `undefined1`, or `char` after the `va_list` of a library function. Callers would then
        # show just the lowest byte of what they pass.
        parameters = [
            p for p in parameters if p.stack_offset not in proven.only_pointed_at or p.byte_size > 1
        ]
    registers = {p.register: p for p in parameters if p.register is not None}
    if not registers.keys() <= {"ECX", "EDX"}:
        return None
    read_bytes = max(
        (
            p.stack_offset + p.byte_size - FIRST_ARGUMENT_OFFSET
            for p in parameters
            if p.stack_offset is not None
        ),
        default=0,
    )
    if proven is not None:
        if proven.argument_bytes <= _MAX_ARGUMENT_BYTES:
            read_bytes = max(read_bytes, proven.argument_bytes)
        # No convention passes ECX and lets the caller remove stack arguments.
        if proven.reads_ecx and (callee_pop_bytes != 0 or not read_bytes):
            registers.setdefault("ECX", DecompiledParameter("ECX", None, SLOT_BYTES, None))
    if callee_pop_bytes == 0 and not registers:
        if proven is not None and proven.only_pointed_at and len(pushed_bytes - {0}) > 1:
            # Variadic, like `printf`: the code points at the first argument after the named ones.
            named_bytes = max(proven.only_pointed_at) - FIRST_ARGUMENT_OFFSET
            named_types = _stack_parameter_types(parameters, named_bytes)
            return StoredSignature("__cdecl", named_types, has_varargs=True)
        size = _cdecl_argument_bytes(read_bytes, pushed_bytes, proven)
        if size is None:
            return None
        return StoredSignature("__cdecl", _stack_parameter_types(parameters, size))
    if callee_pop_bytes == 0 and read_bytes:
        return None
    if callee_pop_bytes is None:
        # The exits disagree or are unknown: the decompiled stack parameters are the only evidence.
        if not registers:
            return None
        callee_pop_bytes = read_bytes

    stack_types = _stack_parameter_types(parameters, callee_pop_bytes)
    ecx = registers.get("ECX")
    edx = registers.get("EDX")
    if edx is not None:
        ecx_type = ecx.data_type if ecx is not None else None
        return StoredSignature("__fastcall", (ecx_type, edx.data_type, *stack_types))
    if ecx is not None:
        # `this` is implicit in Ghidra's `__thiscall`, so only the stack parameters are formal.
        if stack_types:
            return StoredSignature("__thiscall", stack_types)
        return StoredSignature("__fastcall", (ecx.data_type,))
    return StoredSignature("__stdcall", stack_types)


def _cdecl_argument_bytes(
    read_bytes: int, pushed_bytes: frozenset[int], proven: ProvenFunction | None
) -> int | None:
    """Return the size every caller agrees with, or `None` when it is unknown or varies."""
    # Pushing less than the function reads means that the rest was pushed earlier.
    sizes = {size for size in pushed_bytes if size >= read_bytes}
    if not sizes:
        return read_bytes if read_bytes and not pushed_bytes - {0} else None
    # More than the smallest size includes arguments for a later call.
    smallest = min(sizes)
    if len(sizes) > 1 and (proven is None or not read_bytes or smallest - read_bytes >= SLOT_BYTES):
        # An empty function that stands for several different ones, or a variadic one.
        return None
    return smallest


@dataclass(frozen=True, slots=True)
class FunctionExits:
    """How a function leaves: bytes popped by each kind of RET, and functions it jumps to."""

    pops: frozenset[int]
    tail_targets: frozenset[int]


def _caller_cleanup(insn: Instruction) -> int:
    """Return the bytes `insn` removes from the stack when it directly follows a call."""
    if insn.mnemonic == Mnemonic.POP and insn.op0_register == Register.ECX:
        return SLOT_BYTES
    if (
        insn.mnemonic == Mnemonic.ADD
        and insn.op0_register == Register.ESP
        and insn.op1_register == Register.NONE
    ):
        return int(insn.immediate(1))
    return 0


def proven_argument_sizes(ranges: Sequence[tuple[int, bytes]]) -> list[tuple[int, int]]:
    """Return `(callee, argument bytes)` for calls whose cleanup equals what was just pushed.

    Compilers merge the cleanup of several calls, so a cleanup alone can be too large. It is
    exact when it matches the pushes since the previous call or jump.
    """
    proven: list[tuple[int, int]] = []
    for start, code in ranges:
        pushed = 0
        call: tuple[int, int] | None = None
        for insn in Decoder(32, code, ip=start):
            if call is not None:
                callee, size = call
                if _caller_cleanup(insn) == size:
                    proven.append((callee, size))
                call = None
            if insn.mnemonic == Mnemonic.PUSH:
                pushed += SLOT_BYTES
            elif insn.flow_control != FlowControl.NEXT:
                if insn.flow_control == FlowControl.CALL:
                    call = (int(insn.near_branch_target), pushed)
                pushed = 0
    return proven


def decode_exits(ranges: Sequence[tuple[int, bytes]], entries: frozenset[int]) -> FunctionExits:
    """Decode the exits of a function body given as `(address, machine code)` ranges."""
    pops: set[int] = set()
    targets: set[int] = set()
    for start, code in ranges:
        for insn in Decoder(32, code, ip=start):
            if insn.mnemonic == Mnemonic.RET:
                pops.add(int(insn.immediate16) if insn.op_count == 1 else 0)
            elif insn.flow_control in (
                FlowControl.UNCONDITIONAL_BRANCH,
                FlowControl.CONDITIONAL_BRANCH,
            ):
                target = int(insn.near_branch_target)
                inside = any(lo <= target < lo + len(data) for lo, data in ranges)
                if target in entries and not inside:
                    targets.add(target)
    return FunctionExits(frozenset(pops), frozenset(targets))


def resolve_callee_pops(
    exits: Mapping[int, FunctionExits], shown_by_callers: Mapping[int, int]
) -> dict[int, int]:
    """Return the bytes each function pops, where all of its exits agree.

    A tail jump leaves the caller's arguments in place, so the jumped-to function pops them. When
    that is a virtual method, only the callers show the size.
    """
    resolved = {address: next(iter(e.pops)) for address, e in exits.items() if len(e.pops) == 1}
    resolved |= {
        a: size for a, size in shown_by_callers.items() if a in exits and not exits[a].pops
    }
    pending = {
        a: e.tail_targets
        for a, e in exits.items()
        if a not in resolved and not e.pops and e.tail_targets
    }
    progress = True
    while progress:
        progress = False
        for address, targets in list(pending.items()):
            pops = {resolved.get(target) for target in targets}
            if None in pops:
                continue
            del pending[address]
            if len(pops) == 1:
                resolved[address] = next(p for p in pops if p is not None)
                progress = True
    return resolved


def result_sizes(proven: Mapping[int, ProvenFunction]) -> dict[int, int]:
    """Return the size of the result of every function whose callers read one.

    When such a function ends with the result of another function, that one has a result as well.
    """
    callers = Counter(callee for facts in proven.values() for callee in facts.results)
    readers: defaultdict[int, dict[int, int]] = defaultdict(dict)
    for caller, facts in proven.items():
        for callee, use in facts.results.items():
            if use.bytes_read:
                readers[callee][caller] = use.bytes_read
    sizes: dict[int, int] = {}
    pending = list(readers)
    while pending:
        address = pending.pop()
        size = max(readers[address].values())
        is_mistake = len(readers[address]) < callers[address] * _MIN_SHARE_OF_READERS
        if is_mistake or sizes.get(address) == size:
            continue
        sizes[address] = size
        for callee, use in proven[address].results.items() if address in proven else ():
            if use.st0_is_returned if size == X87_RESULT_BYTES else use.eax_is_returned:
                readers[callee][address] = max(size, readers[callee].get(address, 0))
                pending.append(callee)
    return sizes


def choose_result_size(decompiled_bytes: int, read_bytes: int, returned_bytes: int) -> int | None:
    """Return the size of a result whose type has to be stored, or `None` to leave it open.

    The decompiler says `void` when the result comes straight from another function, and shows a
    `bool` as 4 bytes, of which three are garbage: `return CONCAT31((int3)(x >> 8), 1)`. The
    result has at least the bytes that callers read and those that the function itself sets:
    `_fpclass` returns 200h, but its callers test a single byte.
    """
    if not read_bytes and (returned_bytes != 1 or decompiled_bytes == 0):
        # Without a caller only AL proves a result: `void` functions leave numbers in EAX and AX.
        return None
    size = max(read_bytes, returned_bytes)
    # A small result is stored even when the decompiler shows it already. It would turn into
    # 4 bytes again once a parameter that shares its stack slot has a type.
    is_small = size < SLOT_BYTES and size <= decompiled_bytes <= SLOT_BYTES
    return size if decompiled_bytes == 0 or is_small else None


@dataclass(frozen=True, slots=True)
class CodeEvidence:
    """What machine code proves about arguments and results, per function address."""

    callee_pops: Mapping[int, int]
    pushed_bytes: Mapping[int, frozenset[int]]
    proven: Mapping[int, ProvenFunction]
    float_signatures: Mapping[int, FloatSignature]
    result_sizes: Mapping[int, int]


def _reached_code(
    program: Any, functions: Mapping[int, Any], blocks: Sequence[tuple[int, int, bytes]]
) -> dict[int, list[tuple[int, bytes]]]:
    """Return the `(address, machine code)` ranges that each function reaches.

    Code shared by two functions belongs to the body of only one of them; the other then lacks
    its exits.
    """
    create_function_cls = runtime.jclass("ghidra.app.cmd.function.CreateFunctionCmd")
    monitor = runtime.jclass("ghidra.util.task.TaskMonitor").DUMMY
    reached: dict[int, list[tuple[int, bytes]]] = {}
    for address, function in functions.items():
        body = create_function_cls.getFunctionBody(
            program, function.getEntryPoint(), False, monitor
        )
        ranges = reached[address] = []
        for body_range in body.getAddressRanges():
            lo = int(body_range.getMinAddress().getOffset())
            code = slice_block_bytes(blocks, lo, int(body_range.getMaxAddress().getOffset()) + 1)
            if code:
                ranges.append((lo, code))
    return reached


def _collect_evidence(program: Any, stats: runtime.StatsCollector) -> CodeEvidence:
    """Collect what machine code proves, and give Ghidra the stack purge it leaves unknown."""
    blocks = load_exec_block_bytes(program)
    functions = {int(f.getEntryPoint().getOffset()): f for f in _memory_functions(program)}
    entries = frozenset(functions)
    code = _reached_code(program, functions, blocks)
    exits = {address: decode_exits(ranges, entries) for address, ranges in code.items()}
    pushed_bytes: defaultdict[int, set[int]] = defaultdict(set)
    for ranges in code.values():
        for callee, size in proven_argument_sizes(ranges):
            pushed_bytes[callee].add(size)

    known = _known_code(program, functions, resolve_callee_pops(exits, {}))
    proven = _prove_functions(program, code, known, stats)
    shown: defaultdict[int, set[int]] = defaultdict(set)
    for facts in proven.values():
        for callee, size in facts.callee_pops:
            shown[callee].add(size)
    pops = resolve_callee_pops(
        exits, {callee: next(iter(sizes)) for callee, sizes in shown.items() if len(sizes) == 1}
    )
    for address, size in pops.items():
        function = functions[address]
        if not bool(function.isThunk()) and int(function.getStackPurgeSize()) != size:
            function.setStackPurgeSize(size)
            stats.inc("stack_purge_corrected")
    return CodeEvidence(
        callee_pops=pops,
        pushed_bytes={a: frozenset(sizes) for a, sizes in pushed_bytes.items()},
        proven=proven,
        float_signatures={
            address: signature
            for address, signature in find_float_signatures(code).items()
            # With stack arguments too it is a part of another function, not one of the helpers.
            if address in proven and not proven[address].argument_bytes
        },
        result_sizes=result_sizes(proven),
    )


def _memory_functions(program: Any) -> list[Any]:
    return [
        function
        for function in program.getFunctionManager().getFunctions(True)
        if bool(function.getEntryPoint().isMemoryAddress())
    ]


def _constant_function_pointers(program: Any, entries: frozenset[int]) -> dict[int, int]:
    """Return the read-only memory slots that hold a function's address."""
    pointers: dict[int, int] = {}
    for start, _, data in load_block_bytes(
        program, lambda block: not bool(block.isWrite()) and not bool(block.isExecute())
    ):
        words = struct.iter_unpack("<I", data[: len(data) & -4])
        pointers.update(
            (start + index * SLOT_BYTES, value)
            for index, (value,) in enumerate(words)
            if value in entries
        )
    return pointers


def _imported_functions(program: Any) -> dict[int, Any]:
    """Return the imported function of every memory slot that Windows fills with its address."""
    return {
        int(reference.getFromAddress().getOffset()): reference.getExternalLocation().getFunction()
        for reference in program.getReferenceManager().getExternalReferences()
    }


def _declared_pop(function: Any | None) -> int | None:
    """Return the stack bytes an imported function pops by the type Ghidra has for it."""
    default = runtime.jclass("ghidra.program.model.symbol.SourceType").DEFAULT
    if function is None or function.getSignatureSource() == default:
        return None
    if bool(function.hasVarArgs()) or str(function.getCallingConventionName()) == "__cdecl":
        return 0
    if str(function.getCallingConventionName()) != "__stdcall":
        return None
    return sum(
        -(-int(parameter.getLength()) // SLOT_BYTES) * SLOT_BYTES
        for parameter in function.getParameters()
    )


class _CallSiteStore:
    """Writes what an indirect call passes as Ghidra's "Override Signature" at that call."""

    def __init__(self, program: Any) -> None:
        self._decompiler = _open_decompiler(program)
        self._call_opcode = runtime.jclass("ghidra.program.model.pcode.PcodeOp").CALL
        self._monitor = runtime.jclass("ghidra.util.task.TaskMonitor").DUMMY
        self._space = program.getAddressFactory().getDefaultAddressSpace()
        self._definition_cls = runtime.jclass(
            "ghidra.program.model.data.FunctionDefinitionDataType"
        )
        self._argument_cls = runtime.jclass("ghidra.program.model.data.ParameterDefinitionImpl")
        self._database = runtime.jclass("ghidra.program.model.pcode.HighFunctionDBUtil")
        self._undefined4 = runtime.jclass("ghidra.program.model.data.Undefined4DataType").dataType
        self._double = runtime.jclass("ghidra.program.model.data.DoubleDataType").dataType
        self._imports = _imported_functions(program)
        self._references = program.getReferenceManager()
        self._direct_call = runtime.jclass(
            "ghidra.program.model.symbol.RefType"
        ).CALL_OVERRIDE_UNCONDITIONAL
        self._source = runtime.jclass("ghidra.program.model.symbol.SourceType").ANALYSIS
        self._mnemonic = runtime.jclass("ghidra.program.model.listing.CodeUnit").MNEMONIC

    def close(self) -> None:
        self._decompiler.dispose()

    def resolved_by_ghidra(self, function: Any, addresses: Iterable[int]) -> dict[int, Any]:
        """Return the indirect calls that Ghidra turns into calls of a function, with its entry."""
        high_function = _high_function(self._decompiler, function, self._monitor)
        if high_function is None:
            return {}
        return {
            address: op.getInput(0).getAddress()
            for address in addresses
            for op in high_function.getPcodeOps(self._space.getAddress(address))
            if int(op.getOpcode()) == int(self._call_opcode)
        }

    def make_direct(self, address: int, target: Any) -> None:
        """Store the target of an indirect call; Ghidra itself finds it after tracking the stack."""
        reference = self._references.addMemoryReference(
            self._space.getAddress(address), target, self._direct_call, self._source, self._mnemonic
        )
        self._references.setPrimary(reference, True)

    def write(self, function: Any, address: int, call: IndirectCall) -> None:
        if call.import_slot is not None:
            definition = self._definition_cls(self._imports[call.import_slot], True)
            self._database.writeOverride(function, self._space.getAddress(address), definition)
            return
        arguments = int(call.takes_this) + call.stack_bytes // SLOT_BYTES
        definition = self._definition_cls("indirect_call")
        convention = "__cdecl" if call.caller_cleans_up else "__stdcall"
        definition.setCallingConvention("__thiscall" if call.takes_this else convention)
        definition.setArguments(
            runtime.jarray(
                "ghidra.program.model.data.ParameterDefinition",
                [self._argument_cls(None, self._undefined4, None) for _ in range(arguments)],
            )
        )
        definition.setReturnType(self._double if call.returns_float else self._undefined4)
        self._database.writeOverride(function, self._space.getAddress(address), definition)


def _known_code(
    program: Any, functions: Mapping[int, Any], callee_pops: Mapping[int, int]
) -> KnownCode:
    entries = frozenset(functions)
    declared_pops = dict(callee_pops)
    for address, function in functions.items():
        imported = function.getThunkedFunction(True)
        if imported is not None and bool(imported.isExternal()):
            pops = _declared_pop(imported)
            if pops is not None:
                declared_pops[address] = pops
    return KnownCode(
        entries=entries,
        callee_pops=declared_pops,
        noreturn=frozenset(a for a, f in functions.items() if bool(f.hasNoReturn())),
        stack_probes=frozenset(
            a for a, f in functions.items() if str(f.getCallFixup()) == _STACK_PROBE_FIXUP
        ),
        import_pops={
            slot: _declared_pop(function) for slot, function in _imported_functions(program).items()
        },
        function_pointers=_constant_function_pointers(program, entries),
    )


def _prove_functions(
    program: Any,
    code: Mapping[int, Sequence[tuple[int, bytes]]],
    known: KnownCode,
    stats: runtime.StatsCollector,
) -> dict[int, ProvenFunction]:
    """Follow the stack through every function; leave out those where it does not add up."""
    listing = program.getListing()
    space = program.getAddressFactory().getDefaultAddressSpace()
    proven: dict[int, ProvenFunction] = {}
    for entry, ranges in code.items():
        insns = {
            int(insn.ip32): insn for start, data in ranges for insn in Decoder(32, data, ip=start)
        }
        jump_targets: dict[int, tuple[int, ...]] = {}
        for address, insn in insns.items():
            if insn.flow_control == FlowControl.INDIRECT_BRANCH:
                jump = listing.getInstructionAt(space.getAddress(address))
                targets = () if jump is None else jump.getFlows()
                # A jump to an imported function has a target outside of memory: it is an exit.
                jump_targets[address] = tuple(
                    int(t.getOffset()) for t in targets if bool(t.isMemoryAddress())
                )
        facts = prove_function(entry, insns, jump_targets, known)
        if facts is None:
            stats.inc("functions_unproven")
        else:
            proven[entry] = facts
    return proven


def _indirect_calls(
    program: Any, evidence: CodeEvidence
) -> Iterator[tuple[Any, dict[int, IndirectCall]]]:
    """Yield each function with its indirect calls by address."""
    for function in _memory_functions(program):
        entry = int(function.getEntryPoint().getOffset())
        facts = evidence.proven.get(entry)
        if facts is not None:
            own_bytes = evidence.callee_pops.get(entry, 0)
            calls = dict(facts.indirect_calls) | {
                address: IndirectCall(takes_this, own_bytes)
                for address, takes_this in facts.tail_calls.items()
            }
            # Without `this` and arguments Ghidra's own guess is right already.
            yield (
                function,
                {a: call for a, call in calls.items() if call.takes_this or call.stack_bytes},
            )


def _describe_indirect_calls(
    store: _CallSiteStore,
    calls_by_function: Iterable[tuple[Any, Mapping[int, IndirectCall]]],
    stats: runtime.StatsCollector,
) -> list[tuple[Any, dict[int, IndirectCall]]]:
    """Describe indirect calls to Ghidra, which otherwise assumes no `this` and no popped bytes.

    Return the calls left alone because Ghidra finds the target: a description would hide it.
    """
    left_alone: list[tuple[Any, dict[int, IndirectCall]]] = []
    for function, calls in calls_by_function:
        open_calls = [address for address, call in calls.items() if call.has_known_table]
        for address in calls.keys() - open_calls:
            store.write(function, address, calls[address])
        resolved = store.resolved_by_ghidra(function, open_calls) if open_calls else {}
        for address in set(open_calls) - resolved.keys():
            store.write(function, address, calls[address])
        stats.inc("indirect_calls_described", len(calls) - len(resolved))
        if resolved:
            left_alone.append((function, {address: calls[address] for address in resolved}))
    return left_alone


def _settle_known_targets(
    store: _CallSiteStore,
    left_alone: Iterable[tuple[Any, Mapping[int, IndirectCall]]],
    stats: runtime.StatsCollector,
) -> None:
    """Make the calls direct whose target Ghidra still finds now that all signatures are stored.

    The other targets were wrong: a function that got the object may have changed its method table.
    """
    for function, calls in left_alone:
        targets = store.resolved_by_ghidra(function, calls)
        for address, call in calls.items():
            if address in targets:
                store.make_direct(address, targets[address])
                stats.inc("indirect_calls_made_direct")
            else:
                store.write(function, address, call)
                stats.inc("indirect_calls_described")


def _open_decompiler(program: Any) -> Any:
    options = runtime.jclass("ghidra.app.decompiler.DecompileOptions")()
    options.grabFromProgram(program)
    options.setMaxPayloadMBytes(_MAX_PAYLOAD_MB)
    decompiler = runtime.jclass("ghidra.app.decompiler.DecompInterface")()
    decompiler.toggleCCode(False)
    decompiler.setOptions(options)
    decompiler.openProgram(program)
    return decompiler


def _high_function(decompiler: Any, function: Any, monitor: Any) -> Any:
    """Return Ghidra's `HighFunction` of `function`, or `None` if it cannot be decompiled.

    An error gets a second attempt: two threads that read the same string at the same moment make
    Ghidra throw an exception for a function that is fine.
    """
    limit = runtime.ANALYSIS_DECOMPILE_TIMEOUT_SECONDS
    result = decompiler.decompileFunction(function, limit, monitor)
    if result.getHighFunction() is None and not bool(result.isTimedOut()):
        result = decompiler.decompileFunction(function, limit, monitor)
    return result.getHighFunction()


class _SignatureStore:
    """Decompiles functions on pooled native decompilers and stores the chosen signatures."""

    def __init__(self, program: Any, evidence: CodeEvidence, workers: int) -> None:
        self._program = program
        self._evidence = evidence
        self._functions = program.getFunctionManager()
        self._undefined4 = runtime.jclass("ghidra.program.model.data.Undefined4DataType").dataType
        self._types = {
            "undefined1": runtime.jclass("ghidra.program.model.data.Undefined1DataType").dataType,
            "undefined2": runtime.jclass("ghidra.program.model.data.Undefined2DataType").dataType,
            "undefined4": self._undefined4,
            "undefined8": runtime.jclass("ghidra.program.model.data.Undefined8DataType").dataType,
            "float": runtime.jclass("ghidra.program.model.data.FloatDataType").dataType,
            "double": runtime.jclass("ghidra.program.model.data.DoubleDataType").dataType,
        }
        self._parameter_cls = runtime.jclass("ghidra.program.model.listing.ParameterImpl")
        self._storage_cls = runtime.jclass("ghidra.program.model.listing.VariableStorage")
        self._return_cls = runtime.jclass("ghidra.program.model.listing.ReturnParameterImpl")
        self._update_type = runtime.jclass(
            "ghidra.program.model.listing.Function$FunctionUpdateType"
        )
        self._source_type = runtime.jclass("ghidra.program.model.symbol.SourceType")
        self._array_list_cls = runtime.jclass("java.util.ArrayList")
        self._monitor = runtime.jclass("ghidra.util.task.TaskMonitor").DUMMY
        self._void = runtime.jclass("ghidra.program.model.data.VoidDataType").dataType
        self._decompilers: queue.SimpleQueue[Any] = queue.SimpleQueue()
        for _ in range(workers):
            self._decompilers.put(_open_decompiler(program))

    def close(self) -> None:
        while not self._decompilers.empty():
            self._decompilers.get().dispose()

    def _decompile(self, function: Any) -> DecompiledSignature | None:
        decompiler = self._decompilers.get()
        try:
            high_function = _high_function(decompiler, function, self._monitor)
        finally:
            self._decompilers.put(decompiler)
        if high_function is None:
            return None
        symbols = high_function.getLocalSymbolMap()
        parameters: list[DecompiledParameter] = []
        for index in range(int(symbols.getNumParams())):
            symbol = symbols.getParamSymbol(index)
            storage = symbol.getStorage()
            register = storage.getRegister()
            parameters.append(
                DecompiledParameter(
                    register=None if register is None else str(register.getName()),
                    stack_offset=(
                        int(storage.getStackOffset()) if bool(storage.isStackStorage()) else None
                    ),
                    byte_size=int(symbol.getSize()),
                    data_type=symbol.getDataType(),
                )
            )
        result_type = high_function.getFunctionPrototype().getReturnType()
        result_bytes = 0 if self._void.isEquivalent(result_type) else int(result_type.getLength())
        return DecompiledSignature(tuple(parameters), result_type, result_bytes)

    def pack_stack_parameters(self, function: Any) -> None:
        """Undo the padding that Ghidra puts in front of an 8-byte stack parameter.

        It aligns them like members of a structure, so that parameter and all after it are read
        from the wrong place.
        """
        parameters = [
            parameter
            for parameter in function.getParameters()
            if bool(parameter.getVariableStorage().isStackStorage())
        ]
        offsets = packed_stack_offsets(int(parameter.getLength()) for parameter in parameters)
        moved = {
            int(parameter.getOrdinal()): offset
            for parameter, offset in zip(parameters, offsets, strict=True)
            if int(parameter.getVariableStorage().getStackOffset()) != offset
        }
        if not moved:
            return
        function.setCustomVariableStorage(True)
        for ordinal, offset in moved.items():
            parameter = function.getParameter(ordinal)
            storage = self._storage_cls(self._program, offset, parameter.getLength())
            parameter.setDataType(
                parameter.getDataType(), storage, True, self._source_type.ANALYSIS
            )

    def _store_float_signature(self, function: Any, signature: FloatSignature) -> None:
        def storage(value: RegisterValue) -> tuple[Any, Any, Any]:
            register = self._program.getRegister(value.register)
            return self._types[value.data_type], register, self._program

        arguments = self._array_list_cls()
        for argument in signature.arguments:
            arguments.add(self._parameter_cls(None, *storage(argument)))
        result = None if signature.result is None else self._return_cls(*storage(signature.result))
        function.updateFunction(
            "__cdecl",
            result,
            arguments,
            self._update_type.CUSTOM_STORAGE,
            True,
            self._source_type.ANALYSIS,
        )

    def store(self, entry: Any) -> str:
        """Store the signature of the function at `entry` and return the outcome's name."""
        function = self._functions.getFunctionAt(entry)
        if function is None or bool(function.isThunk()):
            return "thunk"
        if function.getSignatureSource() != self._source_type.DEFAULT:
            self.pack_stack_parameters(function)
            return "already_typed"
        if bool(function.isExternal()):
            # Its code is in another DLL.
            return "imported"
        address = int(entry.getOffset())
        float_signature = self._evidence.float_signatures.get(address)
        if float_signature is not None:
            self._store_float_signature(function, float_signature)
            return "float_registers"
        decompiled = self._decompile(function)
        if decompiled is None:
            raise RuntimeError("Ghidra cannot decompile it")
        proven = self._evidence.proven.get(address)
        signature = choose_signature(
            decompiled.parameters,
            self._evidence.callee_pops.get(address),
            self._evidence.pushed_bytes.get(address, frozenset()),
            proven,
        )
        if signature is None:
            return "left_to_call_sites"
        formal = self._array_list_cls()
        for data_type in signature.parameter_types:
            formal.add(self._parameter_cls(None, data_type or self._undefined4, self._program))
        result_bytes = choose_result_size(
            decompiled.result_bytes,
            self._evidence.result_sizes.get(address, 0),
            # Without a proof it may set the whole register, so its result is not cut.
            SLOT_BYTES if proven is None else proven.returned_bytes,
        )
        result = None
        if result_bytes is not None:
            # The decompiler's `bool` says more than `undefined1`.
            is_shown = result_bytes == decompiled.result_bytes
            result_type = (
                decompiled.result_type if is_shown else self._types[_RESULT_TYPES[result_bytes]]
            )
            result = self._return_cls(result_type, self._program)
        function.updateFunction(
            signature.convention,
            result,
            formal,
            self._update_type.DYNAMIC_STORAGE_FORMAL_PARAMS,
            True,
            self._source_type.ANALYSIS,
        )
        self.pack_stack_parameters(function)
        if signature.has_varargs:
            function.setVarArgs(True)
            return "variadic"
        return signature.convention.strip("_")


def run_pe32_signatures(program: Any) -> PassStats:
    """Store decompiler signatures bottom-up, so callers are decompiled with typed callees.

    When Ghidra does not know that a callee takes ECX, it deletes the caller's code computing
    `this` as dead: the object and its offsets vanish from the pseudocode. Runs after
    `pe32_reloc_recovery`, because Ghidra's own "Decompiler Parameter ID" analyzer never sees the
    functions recovered there; it also ignores the argument sizes that machine code states.
    Indirect calls are described first: a wrong stack depth in a function shifts its parameters.
    """
    stats = runtime.StatsCollector(AnalyzePassName.PE32_SIGNATURES)
    entries = runtime.jclass("ghidra.program.model.address.AddressSet")()
    for function in _memory_functions(program):
        entries.add(function.getEntryPoint())
    monitor = runtime.jclass("ghidra.util.task.TaskMonitor").DUMMY
    graph = runtime.jclass("ghidra.program.model.util.AcyclicCallGraphBuilder")(
        program, entries, True
    ).getDependencyGraph(monitor)

    workers = runtime.recommended_worker_count(
        HostOS.current(), os.cpu_count(), runtime.detect_available_ram_bytes(HostOS.current())
    )
    store: _SignatureStore | None = None
    call_sites: _CallSiteStore | None = None
    tx_id = program.startTransaction("PE32 signatures")
    committed = False
    try:
        evidence = _collect_evidence(program, stats)
        call_sites = _CallSiteStore(program)
        left_alone = _describe_indirect_calls(call_sites, _indirect_calls(program, evidence), stats)
        store = _SignatureStore(program, evidence, workers)
        for function in program.getFunctionManager().getExternalFunctions():
            store.pack_stack_parameters(function)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            running: dict[Future[str], Any] = {}
            while not bool(graph.isEmpty()):
                for entry in graph.getUnvisitedIndependentValues():
                    running[pool.submit(store.store, entry)] = entry
                done, _ = wait(running, return_when=FIRST_COMPLETED)
                for future in done:
                    entry = running.pop(future)
                    try:
                        stats.inc(future.result())
                    except Exception as exc:
                        stats.record_error("store_signature", str(entry), exc)
                    graph.remove(entry)
        _settle_known_targets(call_sites, left_alone, stats)
        committed = True
    finally:
        program.endTransaction(tx_id, committed)
        if store is not None:
            store.close()
        if call_sites is not None:
            call_sites.close()
    return stats.freeze()
