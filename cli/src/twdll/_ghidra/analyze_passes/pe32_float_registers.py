"""Find functions that take or return floating-point numbers in XMM registers.

The math helpers of the C runtime do that (`powf`, `sinf`, `float` to `unsigned int`), but no 32-bit
convention of Ghidra does. The pseudocode of a caller then shows the call without its arguments and
goes on computing with the number from before the call.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass

from iced_x86 import (
    Decoder,
    FlowControl,
    Instruction,
    InstructionInfoFactory,
    Mnemonic,
    OpAccess,
    OpKind,
    Register,
    RegisterExt,
)

_XMM_REGISTERS = frozenset(range(Register.XMM0, Register.XMM7 + 1))
_READS = (OpAccess.READ, OpAccess.READ_WRITE, OpAccess.COND_READ, OpAccess.READ_COND_WRITE)
_WRITES = (OpAccess.WRITE, OpAccess.READ_WRITE)


def _mnemonics(*names: str, suffix: str | None = None) -> frozenset[int]:
    return frozenset(
        code
        for name, code in vars(Mnemonic).items()
        if name in names or (suffix is not None and name.endswith(suffix))
    )


# Instructions that use a single `float` or `double` of an XMM register. MSVC also converts single
# numbers with packed instructions: `cvtps2pd xmm0,xmm0` turns a `float` into a `double`.
_FROM_FLOAT = _mnemonics("CVTPS2PD", "CVTSS2SD", "CVTSS2SI", "CVTTSS2SI")
_FROM_DOUBLE = _mnemonics("CVTPD2PS", "CVTSD2SS", "CVTSD2SI", "CVTTSD2SI")
_USES_FLOAT = (_mnemonics("MOVD", suffix="SS") - _FROM_DOUBLE) | _FROM_FLOAT
_USES_DOUBLE = (_mnemonics("MOVLPD", suffix="SD") - _FROM_FLOAT) | _FROM_DOUBLE
# These replace the number in the destination register and only keep what lies above it.
_REPLACES_DESTINATION = (
    _FROM_FLOAT
    | _FROM_DOUBLE
    | _mnemonics("CVTSI2SS", "CVTSI2SD", "MOVSS", "MOVSD", "MOVLPD", "SQRTSS", "SQRTSD")
)
_CLEARS_REGISTER = _mnemonics("XOR", "XORPS", "XORPD", "PXOR")


@dataclass(frozen=True, slots=True)
class RegisterValue:
    """A value in a register, both by Ghidra's names: `XMM0_Da` is the lowest 4 bytes of XMM0."""

    register: str
    data_type: str


@dataclass(frozen=True, slots=True)
class FloatSignature:
    """`result` is `None` when it is not in XMM, such as the `unsigned int` in EAX."""

    arguments: tuple[RegisterValue, ...]
    result: RegisterValue | None


# `sinf` and `cosf` of one angle; the callers copy the whole register and take it apart.
_TWO_FLOATS = RegisterValue("XMM0_Qa", "undefined8")
_INTEGER_ARGUMENTS = {
    Register.ECX: RegisterValue("ECX", "undefined4"),
    Register.EDX: RegisterValue("EDX", "undefined4"),
}


def _number_type(insn: Instruction) -> str | None:
    """Return the type of the number `insn` uses in XMM, `None` when the instruction is no clue."""
    if insn.mnemonic in _USES_FLOAT:
        return "float"
    return "double" if insn.mnemonic in _USES_DOUBLE else None


def _in_xmm(register: int, number_type: str) -> RegisterValue:
    part = "Da" if number_type == "float" else "Qa"
    return RegisterValue(f"XMM{register - Register.XMM0}_{part}", number_type)


def _accesses(info: InstructionInfoFactory, insn: Instruction) -> tuple[set[int], set[int]]:
    """Return the registers whose value `insn` uses, and the registers it writes."""
    reads: set[int] = set()
    writes: set[int] = set()
    for used in info.info(insn).used_registers():
        register = used.register
        if register not in _XMM_REGISTERS:
            register = RegisterExt.full_register32(register)
        if used.access in _READS:
            reads.add(register)
        if used.access in _WRITES:
            writes.add(register)
    is_same = insn.op1_kind == OpKind.REGISTER and insn.op0_register == insn.op1_register
    if is_same and insn.mnemonic in _CLEARS_REGISTER:
        reads.clear()
    elif not is_same and insn.mnemonic in _REPLACES_DESTINATION:
        reads.discard(insn.op0_register)
    return reads, writes


def _uses_xmm(insn: Instruction) -> bool:
    return any(insn.op_register(i) in _XMM_REGISTERS for i in range(insn.op_count))


def _first_block(entry: int, ranges: Sequence[tuple[int, bytes]]) -> Iterator[Instruction]:
    """Yield the instructions of a function up to its first jump, call or return."""
    for start, code in ranges:
        if start <= entry < start + len(code):
            for insn in Decoder(32, code[entry - start :], ip=entry):
                if insn.flow_control != FlowControl.NEXT:
                    return
                yield insn


def _inputs(
    info: InstructionInfoFactory, block: Iterator[Instruction]
) -> tuple[frozenset[int], str | None]:
    """Return the registers read before they are written, and the type of the number in XMM0."""
    inputs: set[int] = set()
    written: set[int] = set()
    number_type: str | None = None
    for insn in block:
        reads, writes = _accesses(info, insn)
        if insn.mnemonic != Mnemonic.PUSH:
            new = reads - written
            if Register.XMM0 in new:
                number_type = number_type or _number_type(insn)
            inputs |= new
        written |= writes
    return frozenset(inputs), number_type


def _results_used(
    info: InstructionInfoFactory, ranges: Sequence[tuple[int, bytes]]
) -> Iterator[tuple[int, str | None]]:
    """Yield `(callee, number type)` for direct calls after which the caller reads XMM0."""
    for start, code in ranges:
        callee: int | None = None
        for insn in Decoder(32, code, ip=start):
            if insn.flow_control != FlowControl.NEXT:
                is_call = insn.flow_control == FlowControl.CALL
                callee = int(insn.near_branch_target) if is_call else None
            elif callee is not None and _uses_xmm(insn):
                reads, writes = _accesses(info, insn)
                if Register.XMM0 in reads:
                    yield callee, _number_type(insn)
                if Register.XMM0 in reads | writes:
                    callee = None


def _writes_xmm0(info: InstructionInfoFactory, ranges: Sequence[tuple[int, bytes]]) -> bool:
    return any(
        _uses_xmm(insn) and Register.XMM0 in _accesses(info, insn)[1]
        for start, code in ranges
        for insn in Decoder(32, code, ip=start)
    )


def find_float_signatures(
    functions: Mapping[int, Sequence[tuple[int, bytes]]],
) -> dict[int, FloatSignature]:
    """Return the signatures by entry, given every function as `(address, machine code)` ranges."""
    info = InstructionInfoFactory()
    results_used: defaultdict[int, list[str | None]] = defaultdict(list)
    for ranges in functions.values():
        for callee, number_type in _results_used(info, ranges):
            results_used[callee].append(number_type)

    signatures: dict[int, FloatSignature] = {}
    for entry, ranges in functions.items():
        inputs, argument_type = _inputs(info, _first_block(entry, ranges))
        result: RegisterValue | None = None
        # A callee that leaves XMM0 alone lets its caller keep a number there across the call.
        if entry in results_used and _writes_xmm0(info, ranges):
            known = [t for t in results_used[entry] if t is not None]
            result_type = max(set(known), key=known.count) if known else None
            result = _in_xmm(Register.XMM0, result_type) if result_type else _TWO_FLOATS
            argument_type = argument_type or result_type
        numbers = sorted(inputs & _XMM_REGISTERS)
        if numbers and argument_type and numbers[-1] <= Register.XMM1:
            arguments = tuple(_in_xmm(register, argument_type) for register in numbers)
        elif result is not None and not numbers:
            arguments = tuple(v for register, v in _INTEGER_ARGUMENTS.items() if register in inputs)
        else:
            continue
        if arguments:
            signatures[entry] = FloatSignature(arguments, result)
    return signatures
