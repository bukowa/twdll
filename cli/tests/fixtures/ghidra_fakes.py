"""Shared fake Ghidra/JPype API stubs for offline DWARF and extraction pass tests."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import pytest

from twdll._ghidra import runtime
from twdll.domain import DwarfTypeRow


class FakeAddr:
    def __init__(self, value: int, *, memory: bool = True) -> None:
        self.value = value
        self.memory = memory

    def getOffset(self) -> int:
        return self.value

    def isMemoryAddress(self) -> bool:
        return self.memory

    def add(self, delta: int) -> FakeAddr:
        return FakeAddr(self.value + delta, memory=self.memory)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, FakeAddr) and self.value == other.value

    def __hash__(self) -> int:
        return hash(self.value)

    def __repr__(self) -> str:
        return f"0x{self.value:x}"


class FakeAddrSpace:
    def getAddress(self, value: int) -> FakeAddr:
        return FakeAddr(value)


class FakeAddrFactory:
    def __init__(self) -> None:
        self._space = FakeAddrSpace()

    def getDefaultAddressSpace(self) -> FakeAddrSpace:
        return self._space


class FakeRegister:
    def __init__(self, name: str, size: int, offset: int) -> None:
        self._name = name
        self._size = size
        self._addr = FakeAddr(0x1000_0000 + offset)

    def getAddress(self) -> FakeAddr:
        return self._addr

    def getMinimumByteSize(self) -> int:
        return self._size

    def getName(self) -> str:
        return self._name


@dataclass
class FakeVarnode:
    addr: FakeAddr
    size: int


class FakeVariableStorage:
    VOID_STORAGE: Any = "VOID_STORAGE"

    def __init__(self, _program: Any, *args: Any) -> None:
        self.args = args


class FakeDataType:
    def __init__(self, name: str, length: int = 8) -> None:
        self.name = name
        self.length = length

    def getName(self) -> str:
        return self.name

    def getLength(self) -> int:
        return self.length

    def __eq__(self, other: object) -> bool:
        return isinstance(other, FakeDataType) and self.name == other.name

    def __hash__(self) -> int:
        return hash(self.name)


class FakeStructDataType(FakeDataType):
    def __init__(self, cat: Any, name: str, length: int) -> None:
        super().__init__(f"{cat}/{name}", max(length, 1))
        self.fields: dict[int, tuple[Any, int, str]] = {}
        self.bitfields: list[tuple[int, int, int, Any, int, str]] = []

    def replaceAtOffset(self, off: int, dt: Any, sz: int, name: str, _comment: Any) -> None:
        self.fields[off] = (dt, sz, name)

    def insertBitFieldAt(self, *args: Any) -> None:
        off, byte_width, bo, base_dt, bit_sz, name, _comment = args
        self.bitfields.append((off, byte_width, bo, base_dt, bit_sz, name))


class FakeUnionDataType(FakeDataType):
    def __init__(self, cat: Any, name: str) -> None:
        super().__init__(f"{cat}/{name}", 0)
        self.arms: list[tuple[Any, int, str]] = []
        self.fail_raw = False

    def add(self, dt: Any, length: int, name: str, _comment: Any) -> None:
        if name == "_raw" and self.fail_raw:
            raise RuntimeError("raw failed")
        self.arms.append((dt, length, name))
        self.length = max(self.length, length)

    def addBitField(self, dt: Any, bits: int, name: str, _comment: Any) -> None:
        self.arms.append((dt, bits, name))
        self.length = max(self.length, (bits + 7) // 8)


class FakeEnumDataType(FakeDataType):
    def __init__(self, cat: Any, name: str, length: int) -> None:
        super().__init__(f"{cat}/{name}", length)
        self.entries: list[tuple[str, int]] = []

    def add(self, name: str, value: int) -> None:
        if name == "BAD_ENUM":
            raise ValueError("duplicate enum value")
        self.entries.append((name, value))


class FakeFuncDefDataType(FakeDataType):
    def __init__(self, cat: Any, name: str) -> None:
        super().__init__(f"{cat}/{name}", 8)
        self.ret_dt: Any = None
        self.args: list[Any] = []

    def setReturnType(self, dt: Any) -> None:
        if getattr(dt, "name", "") == "BAD_RET":
            raise ValueError("bad return")
        self.ret_dt = dt

    def setArguments(self, args: list[Any]) -> None:
        self.args = list(args)


class FakeDataTypeManager:
    def __init__(self) -> None:
        self.added: dict[str, Any] = {}

    def addDataType(self, dt: Any, _handler: Any) -> Any:
        self.added[dt.name] = dt
        return dt

    def getPointer(self, dt: Any, size: int = 8) -> FakeDataType:
        return FakeDataType(f"{dt.name}*", size)


@dataclass
class FakeMemoryBlock:
    start: int
    end: int
    initialized: bool = True
    executable: bool = False

    def isInitialized(self) -> bool:
        return self.initialized

    def isExecute(self) -> bool:
        return self.executable


class FakeMemory:
    def __init__(self, blocks: Sequence[FakeMemoryBlock]) -> None:
        self._blocks = list(blocks)

    def getBlock(self, addr: FakeAddr) -> FakeMemoryBlock | None:
        for blk in self._blocks:
            if blk.start <= addr.value < blk.end:
                return blk
        return None


class _BoolIter:
    def __init__(self, has_next: bool) -> None:
        self._has_next = has_next

    def hasNext(self) -> bool:
        return self._has_next


class _FlowType:
    def isTerminal(self) -> bool:
        return True


class _TerminalInsn:
    def getFlowType(self) -> _FlowType:
        return _FlowType()


class _CodeUnit:
    def __init__(self, listing: FakeListing, addr: FakeAddr) -> None:
        self._listing = listing
        self._addr = addr

    def setComment(self, _ctype: Any, text: str) -> None:
        self._listing.comments[self._addr.value] = text


class FakeListing:
    def __init__(self, insn_addrs: set[int] | None = None) -> None:
        self.cleared: list[tuple[int, int]] = []
        self.created_data: list[tuple[int, Any]] = []
        self.comments: dict[int, str] = {}
        self.insn_addrs = insn_addrs or set()
        self.terminal_addrs: set[int] = set()

    def clearCodeUnits(self, start: FakeAddr, end: FakeAddr, _clear_ctx: bool) -> None:
        self.cleared.append((start.value, end.value))

    def createData(self, addr: FakeAddr, dt: Any) -> None:
        self.created_data.append((addr.value, dt))

    def getInstructions(self, addr_set: Any, _forward: bool) -> _BoolIter:
        has_insn = any(addr_set.start.value <= a <= addr_set.end.value for a in self.insn_addrs)
        return _BoolIter(has_insn)

    def getInstructionContaining(self, addr: FakeAddr) -> _TerminalInsn | None:
        return _TerminalInsn() if addr.value in self.terminal_addrs else None

    def getCodeUnitAt(self, addr: FakeAddr) -> _CodeUnit:
        return _CodeUnit(self, addr)


class _NsSymbol:
    def __init__(self, stype: str) -> None:
        self._stype = stype

    def getSymbolType(self) -> str:
        return self._stype


class FakePrimarySymbol:
    def __init__(self, src: str) -> None:
        self._src = src

    def getSource(self) -> str:
        return self._src


class FakeNamespace:
    def __init__(
        self, name: str, parent: FakeNamespace | None = None, *, is_lib: bool = False
    ) -> None:
        self._name = name
        self._parent = parent
        self._is_lib = is_lib

    def isGlobal(self) -> bool:
        return self._parent is None

    def getName(self, include_ns: bool = False) -> str:
        if not include_ns or self._parent is None or self._parent.isGlobal():
            return self._name
        return f"{self._parent.getName(True)}::{self._name}"

    def getParentNamespace(self) -> FakeNamespace | None:
        return self._parent

    def getSymbol(self) -> _NsSymbol:
        return _NsSymbol("LIBRARY" if self._is_lib else "NAMESPACE")


class FakeSymbolTable:
    def __init__(self) -> None:
        self.primary_symbols: dict[int, Any] = {}
        self.created_labels: list[tuple[int, str, str, str]] = []
        self.namespaces: dict[tuple[str, str], FakeNamespace] = {}

    def getPrimarySymbol(self, addr: FakeAddr) -> Any:
        return self.primary_symbols.get(addr.value)

    def getOrCreateNameSpace(self, parent: FakeNamespace, name: str, _src: Any) -> FakeNamespace:
        key = (parent.getName(), name)
        if key not in self.namespaces:
            self.namespaces[key] = FakeNamespace(name, parent)
        return self.namespaces[key]

    def createLabel(self, addr: FakeAddr, name: str, ns: FakeNamespace, src: Any) -> None:
        self.created_labels.append((addr.value, name, ns.getName(), str(src)))

    def getSymbols(self, _addr: FakeAddr) -> list[Any]:
        return []


class _ExtLoc:
    def __init__(self, orig: str) -> None:
        self._orig = orig

    def getOriginalImportedName(self) -> str:
        return self._orig


class _Body:
    def __init__(self, max_addr: int) -> None:
        self._max_addr = max_addr

    def getMaxAddress(self) -> FakeAddr:
        return FakeAddr(self._max_addr)


@dataclass
class FakeFunction:
    addr: int
    name: str
    ns: FakeNamespace
    external: bool = False
    thunk_target: FakeFunction | None = None
    orig_imported_name: str | None = None
    noreturn: bool = False
    max_addr: int = 0
    updates: list[tuple[Any, list[Any], Any]] = field(default_factory=list)
    locals_added: list[tuple[Any, Any]] = field(default_factory=list)
    params: list[Any] = field(default_factory=list)

    def getEntryPoint(self) -> FakeAddr:
        return FakeAddr(self.addr, memory=not self.external)

    def getName(self, include_ns: bool = False) -> str:
        if not include_ns:
            return self.name
        parts: list[str] = []
        cur: FakeNamespace | None = self.ns
        while cur is not None and not cur.isGlobal():
            parts.append(cur.getName())
            cur = cur.getParentNamespace()
        parts.reverse()
        return "::".join([*parts, self.name]) if parts else self.name

    def getParentNamespace(self) -> FakeNamespace:
        return self.ns

    def getExternalLocation(self) -> _ExtLoc | None:
        if self.orig_imported_name is None:
            return None
        return _ExtLoc(self.orig_imported_name)

    def hasNoReturn(self) -> bool:
        return self.noreturn

    def setNoReturn(self, val: bool) -> None:
        self.noreturn = val

    def isExternal(self) -> bool:
        return self.external

    def isThunk(self) -> bool:
        return self.thunk_target is not None

    def getThunkedFunction(self, _resolve: bool = True) -> FakeFunction | None:
        return self.thunk_target

    def setThunkedFunction(self, target: Any) -> None:
        self.thunk_target = target

    def getBody(self) -> _Body:
        return _Body(self.max_addr)

    def getParameters(self) -> list[Any]:
        return list(self.params)

    def updateFunction(
        self,
        _cc: Any,
        ret_param: Any,
        j_params: list[Any],
        update_type: Any,
        _force: bool,
        _src: Any,
    ) -> None:
        self.updates.append((ret_param, list(j_params), update_type))

    def addLocalVariable(self, lv: Any, src: Any) -> None:
        self.locals_added.append((lv, src))


class FakeFunctionManager:
    def __init__(self, funcs: Sequence[FakeFunction]) -> None:
        self._funcs = list(funcs)

    def getExternalFunctions(self) -> list[FakeFunction]:
        return [f for f in self._funcs if f.external]

    def getFunctions(self, _forward: bool) -> list[FakeFunction]:
        return [f for f in self._funcs if not f.external]

    def getFunctionAt(self, addr: FakeAddr) -> FakeFunction | None:
        return next((f for f in self._funcs if not f.external and f.addr == addr.value), None)


class FakeProgram:
    def __init__(
        self,
        *,
        blocks: Sequence[FakeMemoryBlock] = (),
        funcs: Sequence[FakeFunction] = (),
        insn_addrs: set[int] | None = None,
    ) -> None:
        self.dtm = FakeDataTypeManager()
        self.listing = FakeListing(insn_addrs=insn_addrs)
        self.mem = FakeMemory(blocks)
        self.sym_table = FakeSymbolTable()
        self.fm = FakeFunctionManager(funcs)
        self.addr_factory = FakeAddrFactory()
        self.global_ns = FakeNamespace("global", None)
        self.regs: dict[str, FakeRegister] = {
            name: FakeRegister(name, 8, idx * 8)
            for idx, name in enumerate(
                ("RAX", "RDX", "RDI", "RSI", "RCX", "R8", "R9", "XMM0", "XMM1", "XMM2")
            )
        }

    def startTransaction(self, _name: str) -> int:
        return 1

    def endTransaction(self, _tx: int, _commit: bool) -> None:
        pass

    def clearUndo(self) -> None:
        pass

    def getDataTypeManager(self) -> FakeDataTypeManager:
        return self.dtm

    def getListing(self) -> FakeListing:
        return self.listing

    def getMemory(self) -> FakeMemory:
        return self.mem

    def getSymbolTable(self) -> FakeSymbolTable:
        return self.sym_table

    def getFunctionManager(self) -> FakeFunctionManager:
        return self.fm

    def getAddressFactory(self) -> FakeAddrFactory:
        return self.addr_factory

    def getGlobalNamespace(self) -> FakeNamespace:
        return self.global_ns

    def getRegister(self, name: str) -> FakeRegister | None:
        return self.regs.get(name)


class _ArrayDT(FakeDataType):
    def __init__(self, dt: Any, count: int, elem_len: int) -> None:
        super().__init__(f"{dt.name}[{count}]", count * elem_len)


class _TypedefDT(FakeDataType):
    def __init__(self, cat: Any, name: str, target: Any) -> None:
        super().__init__(f"{cat}/{name}", target.getLength())


class _BitFieldDT:
    @staticmethod
    def isValidBaseDataType(_dt: Any) -> bool:
        return True


class _ParamDef:
    def __init__(self, name: str, dt: Any, _comment: Any) -> None:
        self.name = name
        self.dt = dt


class _ParamImpl:
    def __init__(self, name: str, dt: Any, storage: Any, _program: Any) -> None:
        self.name = name
        self.dt = dt
        self.storage = storage


class _RetParamImpl:
    def __init__(self, dt: Any, storage: Any, _program: Any) -> None:
        self.dt = dt
        self.storage = storage


class _LocalVarImpl:
    def __init__(self, name: str, offset: int, dt: Any, storage: Any, _program: Any) -> None:
        self.name = name
        self.offset = offset
        self.dt = dt
        self.storage = storage


class _AddrSet:
    def __init__(self, start: FakeAddr, end: FakeAddr) -> None:
        self.start = start
        self.end = end


class _FuncCls:
    DEFAULT_CALLING_CONVENTION_STRING = "default"
    FunctionUpdateType = type("_FUT", (), {"CUSTOM_STORAGE": "CUSTOM_STORAGE"})()


class _SourceType:
    DEFAULT = "DEFAULT"
    IMPORTED = "IMPORTED"


class _SymbolType:
    LIBRARY = "LIBRARY"


class _CommentType:
    PRE = "PRE"


class _ConflictHandler:
    KEEP_HANDLER = "KEEP"
    REPLACE_HANDLER = "REPLACE"


class _DataTypeHolder:
    def __init__(self, dt: FakeDataType) -> None:
        self.dataType = dt


class _FakeArrayList(list[Any]):
    def add(self, item: Any) -> bool:
        self.append(item)
        return True


def _fake_category_path(path: str) -> str:
    return path


def _fake_jarray(_cls: str, items: Sequence[Any]) -> list[Any]:
    return list(items)


def install_fake_ghidra_classes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Install fake Ghidra Java classes onto `twdll._ghidra.runtime.jclass` and `jarray`."""
    void_dt = FakeDataType("void", 0)
    ll_dt = FakeDataType("long long", 8)
    int_dt = FakeDataType("int", 4)
    flt_dt = FakeDataType("float", 4)
    dbl_dt = FakeDataType("double", 8)
    undef1_dt = FakeDataType("undefined1", 1)

    mapping: dict[str, Any] = {
        "ghidra.program.model.data.VoidDataType": _DataTypeHolder(void_dt),
        "ghidra.program.model.data.LongLongDataType": _DataTypeHolder(ll_dt),
        "ghidra.program.model.data.IntegerDataType": _DataTypeHolder(int_dt),
        "ghidra.program.model.data.FloatDataType": _DataTypeHolder(flt_dt),
        "ghidra.program.model.data.DoubleDataType": _DataTypeHolder(dbl_dt),
        "ghidra.program.model.data.Undefined1DataType": _DataTypeHolder(undef1_dt),
        "ghidra.program.model.data.UnsignedLongLongDataType": _DataTypeHolder(ll_dt),
        "ghidra.program.model.data.UnsignedIntegerDataType": _DataTypeHolder(int_dt),
        "ghidra.program.model.data.StructureDataType": FakeStructDataType,
        "ghidra.program.model.data.UnionDataType": FakeUnionDataType,
        "ghidra.program.model.data.EnumDataType": FakeEnumDataType,
        "ghidra.program.model.data.FunctionDefinitionDataType": FakeFuncDefDataType,
        "ghidra.program.model.data.ArrayDataType": _ArrayDT,
        "ghidra.program.model.data.TypedefDataType": _TypedefDT,
        "ghidra.program.model.data.BitFieldDataType": _BitFieldDT,
        "ghidra.program.model.data.ParameterDefinitionImpl": _ParamDef,
        "ghidra.program.model.data.DataTypeConflictHandler": _ConflictHandler,
        "ghidra.program.model.data.CategoryPath": _fake_category_path,
        "ghidra.program.model.pcode.Varnode": FakeVarnode,
        "ghidra.program.model.listing.VariableStorage": FakeVariableStorage,
        "ghidra.program.model.listing.ParameterImpl": _ParamImpl,
        "ghidra.program.model.listing.ReturnParameterImpl": _RetParamImpl,
        "ghidra.program.model.listing.LocalVariableImpl": _LocalVarImpl,
        "ghidra.program.model.listing.Function": _FuncCls,
        "ghidra.program.model.listing.CommentType": _CommentType,
        "ghidra.program.model.symbol.SourceType": _SourceType,
        "ghidra.program.model.symbol.SymbolType": _SymbolType,
        "ghidra.program.model.address.AddressSet": _AddrSet,
        "java.util.ArrayList": _FakeArrayList,
    }
    monkeypatch.setattr(runtime, "jclass", mapping.__getitem__)
    monkeypatch.setattr(runtime, "jarray", _fake_jarray)


def make_type_row(
    type_id: int,
    kind: str,
    qname: str,
    **kwargs: Any,
) -> DwarfTypeRow:
    """Create a concise `DwarfTypeRow` fixture."""
    return DwarfTypeRow(
        type_id=type_id,
        kind=kind,
        qualified_name=qname,
        byte_size=kwargs.get("byte_size"),
        target_type_id=kwargs.get("target_type_id"),
        array_count=None,
        containing_type_id=None,
        vtable_symbol=None,
        vtable_address=kwargs.get("vtable_address"),
        is_declaration=False,
        is_non_trivial_for_calls=kwargs.get("is_non_trivial", False),
        is_stl_stub=False,
        is_referenced=True,
        abi_class=kwargs.get("abi_class"),
    )
