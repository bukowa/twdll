"""Follow ESP and ECX through 32-bit machine code to see what a function receives and passes on.

Nothing in the code states how many bytes the callee of a virtual call pops. The caller shows it
anyway: it pushes the arguments, and its own stack has to be balanced again when it returns.
"""

from __future__ import annotations

import itertools
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace

from iced_x86 import (
    FlowControl,
    Instruction,
    InstructionInfoFactory,
    MemorySizeExt,
    Mnemonic,
    OpAccess,
    OpKind,
    Register,
    RegisterExt,
    UsedRegister,
)

SLOT_BYTES = 4
# Offset of the first stack argument from the entry ESP, which points at the return address.
FIRST_ARGUMENT_OFFSET = 4
# Size of ST0, the x87 register that returns a `float` or `double`.
X87_RESULT_BYTES = 10
_FRAME_REGISTERS = (Register.ESP, Register.EBP)
_CALLEE_SAVED = (Register.EBX, Register.ESI, Register.EDI, Register.EBP)
_CALL_CLOBBERED = (Register.EAX, Register.ECX, Register.EDX)
_IMMEDIATES = (OpKind.IMMEDIATE8, OpKind.IMMEDIATE8TO32, OpKind.IMMEDIATE32)
_READS = (OpAccess.READ, OpAccess.READ_WRITE, OpAccess.COND_READ, OpAccess.READ_COND_WRITE)
_WRITES = (OpAccess.WRITE, OpAccess.READ_WRITE, OpAccess.COND_WRITE, OpAccess.READ_COND_WRITE)
# These also read a register whose value does not matter: `or ecx,-1`, `and ecx,0` and `sbb ecx,ecx`
# set a constant or the carry flag, and `push ecx` reserves a stack slot.
_SETS_WITHOUT_READING = (Mnemonic.OR, Mnemonic.AND, Mnemonic.SBB)
_READS_WITHOUT_MEANING = (Mnemonic.PUSH, *_SETS_WITHOUT_READING)
# `push ecx` as the first instructions of a function reserves a local variable.
_PROLOGUE_PUSH_BYTES = 4
_PROLOGUE_BYTES = 24
# `fldcw` and `fnstcw` move the control word, not the numbers.
_X87 = frozenset(
    code
    for name, code in vars(Mnemonic).items()
    if name.startswith("F") and not name.endswith("CW")
)
_X87_LOADS = frozenset(
    code for name, code in vars(Mnemonic).items() if name.startswith(("FLD", "FILD"))
)
_CLEANUP_WINDOW = 6
_MAX_CORRECTIONS = 40

# Where a value comes from, plus a constant. Two equal values are the same number at run time.
# An origin is a register (its value at function entry), a unique id, or one of the two below:
# a fixed address in a memory operand, and a number the code loads or stores.
Value = tuple[int, int]
_ABSOLUTE = Register.NONE
_IMMEDIATE = -1
_FIRST_UNIQUE_ORIGIN = 1_000


@dataclass(frozen=True, slots=True)
class IndirectCall:
    """What an indirect call passes, who removes it from the stack, and what the caller reads."""

    takes_this: bool
    stack_bytes: int
    caller_cleans_up: bool = False
    returns_float: bool = False
    # The code stored a known method table in the object. A constructor called since may have
    # replaced it, so the target is not proven here; Ghidra sometimes proves it.
    has_known_table: bool = False
    # Memory slot of an imported function that the code loaded into a register and calls from there.
    import_slot: int | None = None


@dataclass(frozen=True, slots=True)
class ResultUse:
    """What a function does with the results of one function that it calls directly."""

    # 1, 2 or 4 bytes of EAX, 8 for EDX:EAX, 10 for ST0, and 0 when the result is not read.
    bytes_read: int = 0
    # The register is still untouched where the calling function returns.
    eax_is_returned: bool = False
    st0_is_returned: bool = False


@dataclass(frozen=True, slots=True)
class ProvenFunction:
    """What the machine code of a function proves about its calls and its own arguments."""

    indirect_calls: Mapping[int, IndirectCall]
    # Jumps to a method at the end of the function, and whether they pass `this`. The method finds
    # the stack arguments of this function in place and pops them.
    tail_calls: Mapping[int, bool]
    # Direct callees whose own code does not state what they pop, and the bytes this caller shows.
    callee_pops: frozenset[tuple[int, int]]
    reads_ecx: bool
    # Bytes of stack arguments up to the last one the code touches.
    argument_bytes: int
    # Stack offsets of arguments the code does not use itself, only takes the address of: the first
    # variadic argument, a structure passed by value, a parameter handed on by reference.
    only_pointed_at: frozenset[int]
    # Every direct callee.
    results: Mapping[int, ResultUse]
    # Bytes of EAX that the function itself sets last before it returns: 1 for a `bool`, which
    # leaves garbage in the rest, and 0 when EAX still holds the result of another function.
    returned_bytes: int


@dataclass(frozen=True, slots=True)
class KnownCode:
    """Facts about the rest of the program that a walk through one function needs."""

    entries: frozenset[int]
    callee_pops: Mapping[int, int]
    noreturn: frozenset[int]
    # `__alloca_probe`: reserves EAX bytes of stack for its caller.
    stack_probes: frozenset[int]
    # Memory slot of an imported function -> bytes it pops by its declared type, `None` if unknown.
    import_pops: Mapping[int, int | None]
    # Read-only memory slots that hold the address of a function: a call through one is direct.
    function_pointers: Mapping[int, int]


class _UnbalancedStackError(Exception):
    """The stack does not add up, so nothing is proven about this function."""


class _PopsFewerError(Exception):
    """A later instruction needs bytes that `call` was assumed to pop."""

    def __init__(self, call: int, stack_bytes: int) -> None:
        super().__init__(call, stack_bytes)
        self.call = call
        self.stack_bytes = stack_bytes


@dataclass(slots=True)
class _Path:
    """Machine state on one path through the function."""

    address: int
    registers: dict[int, Value]
    stack: dict[int, Value] = field(default_factory=dict)
    pushed_bytes: int = 0
    last_push: Value | None = None
    ecx_is_unused: bool = False
    ecx_was_placeholder: bool = False
    guessed_call: int | None = None
    # The call that ST0 still belongs to: the x87 stack is empty whenever a call is made.
    x87_result_of: int | None = None
    # ESP with no call arguments on the stack; a frame pointer would hide an error above it.
    settled_depth: int = 0

    @property
    def depth(self) -> int:
        return self.registers[Register.ESP][1]

    def move_stack(self, change: int) -> None:
        self.registers[Register.ESP] = (Register.ESP, self.depth + change)

    def fork(self, address: int) -> _Path:
        return _Path(
            address,
            dict(self.registers),
            dict(self.stack),
            self.pushed_bytes,
            self.last_push,
            self.ecx_is_unused,
            self.ecx_was_placeholder,
            self.guessed_call,
            self.x87_result_of,
            self.settled_depth,
        )


def _signed(value: int) -> int:
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >> 31 else value


class _FunctionWalk:
    """One walk over every path of a function, with the pop sizes corrected so far."""

    def __init__(
        self,
        entry: int,
        code: Mapping[int, Instruction],
        jump_targets: Mapping[int, tuple[int, ...]],
        known: KnownCode,
        corrected_pops: Mapping[int, int],
        *,
        trust_late_cleanup: bool,
        pop_is_cleanup: bool,
    ) -> None:
        self._entry = entry
        self._code = code
        self._jump_targets = jump_targets
        self._known = known
        self._corrected_pops = corrected_pops
        self._trust_late_cleanup = trust_late_cleanup
        self._pop_is_cleanup = pop_is_cleanup
        self._origins = itertools.count(_FIRST_UNIQUE_ORIGIN)
        self._loaded_from: dict[int, Value] = {}
        self._pops: dict[int, int] = {}
        self._info = InstructionInfoFactory()
        self._calls: dict[int, IndirectCall] = {}
        self._tail_calls: dict[int, bool] = {}
        self._callee_pops: dict[int, tuple[int, int]] = {}
        self._reads_ecx = False
        self._argument_bytes = 0
        self._used_arguments: set[int] = set()
        self._pointed_at: set[int] = set()
        self._results: dict[int, ResultUse] = {}

    def run(self) -> ProvenFunction:
        """Return the facts; raise when the stack is not balanced on every path."""
        registers: dict[int, Value] = {
            r: (r, 0) for r in (*_CALL_CLOBBERED, *_CALLEE_SAVED, Register.ESP)
        }
        seen: dict[int, tuple[int, int | None]] = {}
        # Calls on two paths that meet: whoever reads the result reads it for both.
        meeting_calls: list[tuple[int | None, int | None]] = []
        returns = False
        paths = [_Path(self._entry, registers)]
        while paths:
            path = paths.pop()
            while (insn := self._code.get(path.address)) is not None:
                if path.address in seen:
                    depth, earlier_call = seen[path.address]
                    if depth != path.depth:
                        raise _UnbalancedStackError
                    meeting_calls.append((earlier_call, path.x87_result_of))
                    break
                seen[path.address] = (path.depth, path.x87_result_of)
                path.address = int(insn.next_ip32)
                flow = insn.flow_control
                used = self._info.info(insn).used_registers()
                self._note_inputs(path, insn, used)
                if flow == FlowControl.NEXT:
                    self._execute(path, insn, used)
                    continue
                if flow in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
                    if self._call(path, insn):
                        continue
                    break
                inside = []
                for target in self._branch_targets(insn):
                    if target in self._known.entries and target != self._entry:
                        self._check_exit(path)
                        self._note_result(target, ResultUse(0, True, True))
                        returns = True
                    else:
                        inside.append(target)
                if flow == FlowControl.RETURN or (
                    flow == FlowControl.INDIRECT_BRANCH and not inside
                ):
                    self._check_exit(path)
                    returns = True
                    if flow == FlowControl.INDIRECT_BRANCH and not self._has_fixed_target(
                        path, insn
                    ):
                        self._tail_calls[int(insn.ip32)] = self._takes_this(path, insn)
                paths.extend(path.fork(target) for target in inside)
                if flow != FlowControl.CONDITIONAL_BRANCH:
                    break
        if not returns:
            raise _UnbalancedStackError
        self._share_float_results(meeting_calls)
        return ProvenFunction(
            indirect_calls=self._calls,
            tail_calls=self._tail_calls,
            callee_pops=frozenset(self._callee_pops.values()),
            reads_ecx=self._reads_ecx,
            argument_bytes=self._argument_bytes,
            only_pointed_at=frozenset(self._pointed_at - self._used_arguments),
            results=self._results,
            returned_bytes=self._returned_bytes(),
        )

    def _share_float_results(self, meeting_calls: Sequence[tuple[int | None, int | None]]) -> None:
        """Mark both calls of a pair when one of them returns a float, across chains of pairs."""
        pairs = [(a, b) for a, b in meeting_calls if a in self._calls and b in self._calls]
        progress = True
        while progress:
            progress = False
            for pair in pairs:
                calls = [self._calls[address] for address in pair]
                if calls[0].returns_float != calls[1].returns_float:
                    for address, call in zip(pair, calls, strict=True):
                        self._calls[address] = replace(call, returns_float=True)
                    progress = True

    def _note_inputs(self, path: _Path, insn: Instruction, used: Sequence[UsedRegister]) -> None:
        """Record what the instruction uses of the ECX and stack arguments this function got."""
        if (
            path.registers[Register.ECX] == (Register.ECX, 0)
            and insn.mnemonic not in _READS_WITHOUT_MEANING
            and any(
                u.access in _READS and RegisterExt.full_register32(u.register) == Register.ECX
                for u in used
            )
        ):
            self._reads_ecx = True
        address = self._address(path, insn)
        if address is None or address[0] != Register.ESP or address[1] < FIRST_ARGUMENT_OFFSET:
            return
        base = insn.memory_base
        start = path.registers[base][1]
        # `push ebx; mov ebx,esp` keeps the frame in EBX when the stack is aligned for SSE.
        is_frame = base in _FRAME_REGISTERS or (base, start) == (Register.EBX, -SLOT_BYTES)
        if not is_frame and start < FIRST_ARGUMENT_OFFSET:
            # A loop over a list can start at a local variable. What lies behind that variable is
            # only used once the pointer has moved on, so it is not an argument.
            return
        # `lea` has an operand without a size; it can point at a single byte.
        size = MemorySizeExt.size(insn.memory_size) or 1
        slots = -(-(address[1] - FIRST_ARGUMENT_OFFSET + size) // SLOT_BYTES)
        self._argument_bytes = max(self._argument_bytes, slots * SLOT_BYTES)
        inside_slot = address[1] % SLOT_BYTES
        if insn.mnemonic != Mnemonic.LEA:
            self._used_arguments.add(address[1] - inside_slot)
        elif not inside_slot:
            self._pointed_at.add(address[1])

    def _branch_targets(self, insn: Instruction) -> tuple[int, ...]:
        if insn.flow_control == FlowControl.INDIRECT_BRANCH:
            return self._jump_targets.get(int(insn.ip32), ())
        if insn.flow_control in (
            FlowControl.CONDITIONAL_BRANCH,
            FlowControl.UNCONDITIONAL_BRANCH,
        ):
            return (int(insn.near_branch_target),)
        return ()

    @staticmethod
    def _check_exit(path: _Path) -> None:
        if path.depth != 0 or any(path.registers[r] != (r, 0) for r in _CALLEE_SAVED):
            raise _UnbalancedStackError

    def _new_value(self) -> Value:
        return (next(self._origins), 0)

    def _address(self, path: _Path, insn: Instruction) -> Value | None:
        """Return the address of the memory operand, or `None` when it is not base + constant."""
        if insn.memory_index != Register.NONE or insn.memory_segment == Register.FS:
            return None
        displacement = _signed(insn.memory_displacement)
        if insn.memory_base == Register.NONE:
            return (_ABSOLUTE, displacement)
        base = path.registers.get(insn.memory_base)
        return None if base is None else (base[0], base[1] + displacement)

    def _load(self, path: _Path, address: Value | None) -> Value:
        if address is not None and address[0] == Register.ESP and address[1] in path.stack:
            return path.stack[address[1]]
        value = self._new_value()
        if address is not None:
            self._loaded_from[value[0]] = address
        return value

    def _operand(self, path: _Path, insn: Instruction, index: int) -> Value:
        """Return the value of a 32-bit source operand."""
        kind = insn.op_kind(index)
        if kind == OpKind.REGISTER:
            return path.registers.get(insn.op_register(index)) or self._new_value()
        if kind == OpKind.MEMORY:
            return self._load(path, self._address(path, insn))
        if kind in _IMMEDIATES:
            return (_IMMEDIATE, _signed(insn.immediate(index)))
        return self._new_value()

    def _call(self, path: _Path, insn: Instruction) -> bool:
        """Apply a call; return whether execution continues after it."""
        target: int | None
        has_known_table = False
        if insn.flow_control == FlowControl.INDIRECT_CALL:
            origin, offset = self._call_target(path, insn) or self._new_value()
            slot = offset & 0xFFFFFFFF if origin == _ABSOLUTE else None
            has_known_table = origin == _IMMEDIATE and (
                offset & 0xFFFFFFFF in self._known.function_pointers
            )
            target = None if slot is None else self._known.function_pointers.get(slot)
        else:
            slot, target = None, int(insn.near_branch_target)
        if target in self._known.noreturn:
            return False
        if target in self._known.stack_probes:
            self._reserve_stack(path)
            return True
        address = int(insn.ip32)
        is_import = slot is not None and slot in self._known.import_pops
        if slot is not None and is_import:
            pops = self._known.import_pops[slot]
        else:
            pops = None if target is None else self._known.callee_pops.get(target)
        if pops is None:
            cleanup = self._cleanup_after(path.address)
            caller_cleans_up = 0 < cleanup <= path.pushed_bytes
            pops = self._corrected_pops.get(address, 0 if caller_cleans_up else path.pushed_bytes)
            self._pops[address] = pops
            path.guessed_call = address
            if target is not None:
                self._callee_pops[address] = (target, pops)
            elif not is_import:
                self._calls[address] = IndirectCall(
                    takes_this=not caller_cleans_up and self._takes_this(path, insn),
                    stack_bytes=cleanup if caller_cleans_up else pops,
                    caller_cleans_up=caller_cleans_up,
                    has_known_table=has_known_table,
                )
        else:
            if is_import and insn.op0_kind == OpKind.REGISTER:
                self._calls[address] = IndirectCall(False, pops, import_slot=slot)
            self._require_pushed(path, pops)
        path.move_stack(pops)
        path.pushed_bytes = max(0, path.pushed_bytes - pops)
        path.last_push = None
        path.ecx_is_unused = False
        for register in _CALL_CLOBBERED:
            path.registers[register] = self._new_value()
        path.x87_result_of = address
        if target is not None:
            self._note_result(target, self._use_of_result(path.address))
        return True

    def _note_result(self, callee: int, use: ResultUse) -> None:
        earlier = self._results.get(callee, ResultUse())
        self._results[callee] = ResultUse(
            max(earlier.bytes_read, use.bytes_read),
            earlier.eax_is_returned or use.eax_is_returned,
            earlier.st0_is_returned or use.st0_is_returned,
        )

    def _use_of_result(self, address: int) -> ResultUse:
        """Return what the code at `address`, right behind a call, does with the result."""
        eax_bytes, eax_is_returned = self._bytes_read(Register.EAX, address)
        edx_bytes, _ = self._bytes_read(Register.EDX, address)
        st0_bytes, st0_is_returned = self._bytes_read(Register.ST0, address)
        if eax_bytes and edx_bytes:
            eax_bytes = 2 * SLOT_BYTES
        return ResultUse(max(eax_bytes, st0_bytes), eax_is_returned, st0_is_returned)

    def _bytes_read(self, register: int, address: int) -> tuple[int, bool]:
        """Return how much of a register is read before it changes, and if it can reach a `RET`."""
        size, reaches_exit = 0, False
        seen: set[int] = set()
        pending = [address]
        while pending:
            address = pending.pop()
            while address not in seen and (insn := self._code.get(address)) is not None:
                seen.add(address)
                address = int(insn.next_ip32)
                flow = insn.flow_control
                read_bytes, written_bytes = self._access(register, insn)
                size = max(size, read_bytes)
                if written_bytes or flow in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
                    break
                reaches_exit = reaches_exit or flow == FlowControl.RETURN
                pending.extend(
                    t for t in self._branch_targets(insn) if t not in self._known.entries
                )
                if flow not in (FlowControl.NEXT, FlowControl.CONDITIONAL_BRANCH):
                    break
        return size, reaches_exit

    def _returned_bytes(self) -> int:
        """Return how much of EAX the function itself sets last before it returns.

        One exit that sets only AL is enough for a `bool`. Another one can still hold a whole
        number, such as a pointer that was just found to be null.
        """
        sizes: list[int] = []
        is_zero = False
        for insn in self._code.values():
            read_bytes, written_bytes = self._access(Register.EAX, insn)
            if written_bytes and self._bytes_read(Register.EAX, int(insn.next_ip32))[1]:
                # `xor eax,eax; cmp ecx,edx; sete al` returns an `int`.
                sizes.append(SLOT_BYTES if is_zero else written_bytes)
            if written_bytes or insn.flow_control != FlowControl.NEXT:
                is_whole = written_bytes == SLOT_BYTES
                is_zero = is_whole and insn.mnemonic == Mnemonic.XOR and not read_bytes
        return min(sizes, default=0)

    def _access(self, register: int, insn: Instruction) -> tuple[int, int]:
        """Return how many bytes of a register an instruction reads, and how many it writes."""
        if register == Register.ST0:
            is_x87 = insn.mnemonic in _X87
            is_read = is_x87 and insn.mnemonic not in _X87_LOADS
            return X87_RESULT_BYTES * is_read, X87_RESULT_BYTES * is_x87
        used = [
            u
            for u in self._info.info(insn).used_registers()
            if RegisterExt.full_register32(u.register) == register
        ]
        reads = [RegisterExt.size(u.register) for u in used if u.access in _READS]
        writes = [RegisterExt.size(u.register) for u in used if u.access in _WRITES]
        if insn.mnemonic in _SETS_WITHOUT_READING:
            reads = []
        return max(reads, default=0), max(writes, default=0)

    @staticmethod
    def _reserve_stack(path: _Path) -> None:
        """Apply `mov eax,N; call __alloca_probe`, which stands for a large `sub esp,N`."""
        origin, size = path.registers[Register.EAX]
        if origin == _IMMEDIATE:
            path.move_stack(-size)
            path.settled_depth = path.depth

    def _require_pushed(self, path: _Path, size: int) -> None:
        """Raise when `size` bytes are only on the stack if the last guessed call popped fewer."""
        missing = size - path.pushed_bytes
        call = path.guessed_call
        if missing <= 0 or call is None or call in self._corrected_pops:
            return
        if self._pops[call] >= missing:
            raise _PopsFewerError(call, self._pops[call] - missing)

    def _cleanup_after(self, address: int) -> int:
        """Return `N` of an `add esp,N` that directly follows, before other stack use.

        `pop ecx` is a shorter `add esp,4`. It can just as well remove a local variable after the
        callee has popped its arguments, so it only counts where nothing else balances the stack.
        """
        popped = 0
        while (
            self._pop_is_cleanup
            and (insn := self._code.get(address)) is not None
            and insn.mnemonic == Mnemonic.POP
            and insn.op0_register == Register.ECX
        ):
            popped += SLOT_BYTES
            address = int(insn.next_ip32)
        if popped:
            return popped
        for _ in range(_CLEANUP_WINDOW):
            insn = self._code.get(address)
            if insn is None or insn.flow_control != FlowControl.NEXT:
                return 0
            if insn.op0_kind == OpKind.REGISTER and insn.op0_register == Register.ESP:
                is_cleanup = insn.mnemonic == Mnemonic.ADD and insn.op1_kind in _IMMEDIATES
                return _signed(insn.immediate(1)) if is_cleanup else 0
            if insn.stack_pointer_increment != 0:
                return 0
            address = int(insn.next_ip32)
        return 0

    def _call_target(self, path: _Path, insn: Instruction) -> Value | None:
        """Return the address the function pointer is read from, if it is known."""
        if insn.op0_kind == OpKind.MEMORY:
            return self._address(path, insn)
        pointer = path.registers.get(insn.op0_register)
        return None if pointer is None else self._loaded_from.get(pointer[0])

    def _has_fixed_target(self, path: _Path, insn: Instruction) -> bool:
        """Return whether the function pointer is an import or a constant, which Ghidra follows."""
        origin, offset = self._call_target(path, insn) or self._new_value()
        slot = offset & 0xFFFFFFFF
        return origin == _ABSOLUTE and (
            slot in self._known.import_pops or slot in self._known.function_pointers
        )

    def _takes_this(self, path: _Path, insn: Instruction) -> bool:
        through = insn.memory_base if insn.op0_kind == OpKind.MEMORY else insn.op0_register
        if through == Register.ECX:
            return False
        table = self._call_target(path, insn)
        if table is not None and table[0] == _ABSOLUTE:
            # A pointer in a global variable leads to a plain function, such as one of OpenGL.
            return False
        if path.ecx_is_unused:
            return True
        # ECX was also read for something else, such as a null check. It is still `this` when the
        # called table belongs to that object. COM passes the object as the first argument instead.
        owner = None if table is None else self._loaded_from.get(table[0])
        return (
            owner is not None and path.registers[Register.ECX] == owner and path.last_push != owner
        )

    def _execute(self, path: _Path, insn: Instruction, used: Sequence[UsedRegister]) -> None:
        """Apply an instruction that neither calls nor branches."""
        ecx_access = [
            u.access for u in used if RegisterExt.full_register32(u.register) == Register.ECX
        ]
        self._note_float_result(path, insn)
        mnemonic = insn.mnemonic
        if mnemonic == Mnemonic.PUSH:
            self._push(path, insn)
        elif mnemonic == Mnemonic.POP:
            self._pop(path, insn)
        elif mnemonic == Mnemonic.LEAVE:
            self._restore_stack(path, path.registers[Register.EBP])
            path.registers[Register.EBP] = self._load(path, path.registers[Register.ESP])
            path.move_stack(SLOT_BYTES)
        elif insn.op0_kind == OpKind.REGISTER and insn.op0_register == Register.ESP:
            self._set_stack(path, insn)
        elif insn.op0_kind == OpKind.REGISTER and insn.op0_register in path.registers:
            self._set_register(path, insn, used)
        else:
            if insn.op0_kind == OpKind.MEMORY and mnemonic not in (Mnemonic.CMP, Mnemonic.TEST):
                self._store(path, insn)
            path.move_stack(insn.stack_pointer_increment)
            self._clobber_written(path, used)
        self._track_ecx(path, insn, ecx_access)

    def _note_float_result(self, path: _Path, insn: Instruction) -> None:
        """Record that the caller reads ST0 as an indirect call left it."""
        if insn.mnemonic in _X87 and path.x87_result_of is not None:
            call = self._calls.get(path.x87_result_of)
            if call is not None and insn.mnemonic not in _X87_LOADS:
                self._calls[path.x87_result_of] = replace(call, returns_float=True)
            path.x87_result_of = None

    def _store(self, path: _Path, insn: Instruction) -> None:
        address = self._address(path, insn)
        if address is None or address[0] != Register.ESP:
            return
        is_copy = insn.mnemonic == Mnemonic.MOV
        value = self._operand(path, insn, 1) if is_copy else self._new_value()
        path.stack[address[1]] = value
        if address[1] == path.depth and path.last_push is not None:
            # `push ecx; movss [esp],xmm0` passes a float; the pushed register was a placeholder.
            path.last_push = value
            path.ecx_is_unused = path.ecx_is_unused or path.ecx_was_placeholder

    def _clobber_written(self, path: _Path, used: Sequence[UsedRegister]) -> None:
        for register in used:
            full = RegisterExt.full_register32(register.register)
            if register.access in _WRITES and full in path.registers and full != Register.ESP:
                path.registers[full] = self._new_value()

    @staticmethod
    def _track_ecx(path: _Path, insn: Instruction, accesses: list) -> None:
        """Compilers do not compute a register for nothing: an unread ECX is for the callee."""
        if not accesses:
            return
        path.ecx_was_placeholder = path.ecx_is_unused and insn.mnemonic == Mnemonic.PUSH
        if insn.has_rep_prefix or insn.has_repne_prefix:
            path.ecx_is_unused = False
        elif any(access in _WRITES for access in accesses):
            path.ecx_is_unused = True
        elif not (
            insn.mnemonic == Mnemonic.MOV
            and insn.op1_kind == OpKind.MEMORY
            and insn.memory_base == Register.ECX
            and insn.memory_displacement == 0
        ):
            path.ecx_is_unused = False

    def _push(self, path: _Path, insn: Instruction) -> None:
        value = self._operand(path, insn, 0)
        path.move_stack(-SLOT_BYTES)
        path.stack[path.depth] = value
        is_save = insn.op0_kind == OpKind.REGISTER and (
            (insn.op0_register in _CALLEE_SAVED and value == (insn.op0_register, 0))
            or (
                insn.op0_register == Register.ECX
                and int(insn.ip32) - self._entry < _PROLOGUE_PUSH_BYTES
            )
        )
        if is_save:
            path.pushed_bytes = 0
            path.settled_depth = path.depth
            path.last_push = None
        else:
            path.pushed_bytes += SLOT_BYTES
            path.last_push = value

    def _pop(self, path: _Path, insn: Instruction) -> None:
        value = self._load(path, path.registers[Register.ESP])
        path.move_stack(SLOT_BYTES)
        path.pushed_bytes = max(0, path.pushed_bytes - SLOT_BYTES)
        path.last_push = None
        if insn.op0_kind == OpKind.REGISTER and insn.op0_register in path.registers:
            path.registers[insn.op0_register] = value
            if value == (insn.op0_register, 0):
                path.settled_depth = path.depth

    def _restore_stack(self, path: _Path, value: Value) -> None:
        if value[0] != Register.ESP or path.depth != path.settled_depth:
            raise _UnbalancedStackError
        path.registers[Register.ESP] = value
        path.pushed_bytes = 0

    def _set_stack(self, path: _Path, insn: Instruction) -> None:
        mnemonic = insn.mnemonic
        if mnemonic in (Mnemonic.ADD, Mnemonic.SUB) and insn.op1_kind in _IMMEDIATES:
            change = _signed(insn.immediate(1))
            if mnemonic == Mnemonic.SUB:
                change = -change
            if self._trust_late_cleanup:
                self._require_pushed(path, change)
            path.move_stack(change)
            in_prologue = int(insn.ip32) - self._entry <= _PROLOGUE_BYTES
            if change < 0 and in_prologue and not path.pushed_bytes:
                path.settled_depth = path.depth
            else:
                path.pushed_bytes = max(0, path.pushed_bytes - change)
            path.last_push = None
        elif mnemonic == Mnemonic.MOV and insn.op1_kind == OpKind.REGISTER:
            self._restore_stack(path, self._operand(path, insn, 1))
        elif mnemonic == Mnemonic.LEA:
            address = self._address(path, insn)
            if address is None or address[0] != Register.ESP:
                raise _UnbalancedStackError
            path.registers[Register.ESP] = address
            path.pushed_bytes = 0
        elif mnemonic not in (Mnemonic.AND, Mnemonic.CMP, Mnemonic.TEST):
            raise _UnbalancedStackError

    def _set_register(self, path: _Path, insn: Instruction, used: Sequence[UsedRegister]) -> None:
        register = insn.op0_register
        mnemonic = insn.mnemonic
        if mnemonic == Mnemonic.MOV:
            path.registers[register] = self._operand(path, insn, 1)
        elif mnemonic == Mnemonic.LEA:
            address = self._address(path, insn) or self._new_value()
            path.registers[register] = address
            origin, slot = address
            while origin == Register.ESP and path.stack.get(slot) == (Register.ECX, 0):
                # `push ecx` only reserved this variable: whoever gets its address fills it in.
                del path.stack[slot]
                slot += SLOT_BYTES
        elif mnemonic in (Mnemonic.ADD, Mnemonic.SUB) and insn.op1_kind in _IMMEDIATES:
            origin, offset = path.registers[register]
            change = _signed(insn.immediate(1))
            path.registers[register] = (
                origin,
                offset + (change if mnemonic == Mnemonic.ADD else -change),
            )
        else:
            self._clobber_written(path, used)


def prove_function(
    entry: int,
    code: Mapping[int, Instruction],
    jump_targets: Mapping[int, tuple[int, ...]],
    known: KnownCode,
) -> ProvenFunction | None:
    """Return what a function receives and what its indirect calls pass, or `None` without a proof.

    Proof means that the stack is balanced and the callee-saved registers are restored at every
    exit. Calls of imported functions are left out, because Ghidra knows their types, unless the
    code calls them through a register: there Ghidra finds the target too late.
    """
    for pop_is_cleanup, trust_late_cleanup in itertools.product((False, True), repeat=2):
        corrected_pops: dict[int, int] = {}
        for _ in range(_MAX_CORRECTIONS):
            walk = _FunctionWalk(
                entry,
                code,
                jump_targets,
                known,
                corrected_pops,
                trust_late_cleanup=trust_late_cleanup,
                pop_is_cleanup=pop_is_cleanup,
            )
            try:
                return walk.run()
            except _PopsFewerError as fewer:
                corrected_pops[fewer.call] = fewer.stack_bytes
            except _UnbalancedStackError:
                break
    return None
