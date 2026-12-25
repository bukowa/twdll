"""Run a small DLL through the real `analyze` and `extract` and read the finished database."""

from __future__ import annotations

import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from twdll._ghidra import require_ghidra_toolchain
from twdll.domain import BinaryName, WorkspaceContext

_IMAGE_BASE = 0x10000000
_CODE = 0x1000
_DATA = 0x2000
_RELOCATIONS = 0x3000
_IMPORTS = _DATA + 0x200
_POINTERS = _DATA + 0x300
_IMAGE_SIZE = 0x4000

# Each function starts 40h bytes after the previous one. `{name}` is a call of that function and
# `[n]` the address of byte `n` of the data section.
_FUNCTIONS = {
    # mov eax,[ecx+4]; add eax,[esp+4]; ret 4
    "method": "8b4104 03442404 c20400",
    # push 5; mov ecx,object; call method; mov [0],eax; ret
    "call_method": "6a05 b9 [64] {method} a3 [0] c3",
    # push esi; mov esi,ecx; push 1; mov eax,[esi]; mov ecx,esi; call [eax+8]; pop esi; ret
    "call_virtual": "56 8bf1 6a01 8b06 8bce ff5008 5e c3",
    # mov ecx,[esp+4]; mov eax,[ecx]; call [eax+4]; fstp qword [56]; ret
    "call_virtual_double": "8b4c2404 8b01 ff5004 dd1d [56] c3",
    # mov ecx,[esp+4]; mov eax,[ecx]; call [eax+36]; mov eax,[esp+8]; push 1; call eax; pop ecx; ret
    # `this` is only seen when `pop ecx` is understood as the cleanup of the second call.
    "call_both": "8b4c2404 8b01 ff5024 8b442408 6a01 ffd0 59 c3",
    # mov eax,[esp+4]; mov [4],eax; fld qword [esp+8]; fadd st0,st0; ret
    "scale": "8b442404 a3 [4] dd442408 dcc0 c3",
    # sub esp,8; fld qword [16]; fstp qword [esp]; push 7; call scale; add esp,12; fstp [24]; ret
    "call_scale": "83ec08 dd05 [16] dd1c24 6a07 {scale} 83c40c dd1d [24] c3",
    # Functions that only hand on a result look as if they return nothing.
    "get_int": "a1 [32] c3",
    "forward_int": "{get_int} c3",
    "use_int": "{forward_int} a3 [36] c3",
    "get_double": "dd05 [40] c3",
    "forward_double": "{get_double} c3",
    "use_double": "{forward_double} dd1d [48] c3",
    # jmp [560]: the linker adds such a function for each one that is called in another DLL.
    "imported": "ff25 [560]",
    "call_imported": "{imported} c3",
}
_ADDRESSES = {name: _CODE + 0x40 * index for index, name in enumerate(_FUNCTIONS)}


def _assemble(name: str) -> bytes:
    code = b""
    for part in _FUNCTIONS[name].split():
        if part.startswith("{"):
            next_address = _ADDRESSES[name] + len(code) + 5
            code += b"\xe8" + struct.pack("<i", _ADDRESSES[part[1:-1]] - next_address)
        elif part.startswith("["):
            code += struct.pack("<I", _IMAGE_BASE + _DATA + int(part[1:-1]))
        else:
            code += bytes.fromhex(part)
    return code


def _import_directory() -> bytes:
    """Describe a function of another DLL that Ghidra knows nothing about."""
    names, addresses, library, function = (_IMPORTS + offset for offset in (40, 48, 56, 72))
    return (
        struct.pack("<5I20x", names, 0, 0, library, addresses)
        + 2 * struct.pack("<II", function, 0)
        + b"other.dll".ljust(16, b"\0")
        + b"\0\0unknown_function\0"
    )


def _build_dll() -> bytes:
    """Return a DLL without exports: like in the games, only relocated pointers show its code."""
    image = bytearray(_IMAGE_SIZE)

    def put(offset: int, data: bytes) -> None:
        image[offset : offset + len(data)] = data

    entries = []
    for index, (name, address) in enumerate(_ADDRESSES.items()):
        put(address, _assemble(name))
        put(_POINTERS + 4 * index, struct.pack("<I", _IMAGE_BASE + address))
        entries.append(0x3000 | (_POINTERS + 4 * index - _DATA))
    entries += [0] * (len(entries) % 2)
    size = 8 + 2 * len(entries)
    put(_RELOCATIONS, struct.pack(f"<II{len(entries)}H", _DATA, size, *entries))
    put(_IMPORTS, _import_directory())

    sections = (
        (b".text", _CODE, 0x60000020),
        (b".data", _DATA, 0xC0000040),
        (b".reloc", _RELOCATIONS, 0x42000040),
    )
    put(0, b"MZ")
    put(0x3C, struct.pack("<I", 0x80))
    put(0x80, b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, 224, 0x2102))
    optional_header = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        *(0x10B, 14, 0, 0x1000, 0x2000, 0, 0, _CODE, _DATA),
        *(_IMAGE_BASE, 0x1000, 0x1000, 6, 0, 0, 0, 6, 0),
        *(0, _IMAGE_SIZE, 0x1000, 0, 2, 0),
        *(0x100000, 0x1000, 0x100000, 0x1000, 0, 16),
    )
    put(0x98, optional_header)
    put(0x98 + len(optional_header) + 1 * 8, struct.pack("<II", _IMPORTS, 40))
    put(0x98 + len(optional_header) + 5 * 8, struct.pack("<II", _RELOCATIONS, size))
    for index, (name, address, flags) in enumerate(sections):
        header = struct.pack(
            "<8sIIIIIIHHI", name, 0x1000, address, 0x1000, address, 0, 0, 0, 0, flags
        )
        put(0x98 + 224 + 40 * index, header)
    return bytes(image)


_RUN = """
import sys
from dataclasses import replace
from pathlib import Path
from twdll.analyze import analyze
from twdll.domain import BinaryName, ToolchainConfig, WorkspaceContext
from twdll.extract import extract
workspace, ghidra_dir, java_home = map(Path, sys.argv[1:])
ctx = WorkspaceContext.from_root(workspace)
tools = ToolchainConfig(ghidra_dir=ghidra_dir, java_home=java_home)
ctx = replace(ctx, config=replace(ctx.config, toolchain=tools))
for step in (analyze, extract):
    step(ctx, (BinaryName.ATTILA_WINDOWS_32,))
"""


@pytest.fixture(scope="module")
def pseudocode(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    """Return the pseudocode of every function by its name in `_FUNCTIONS`."""
    repository = Path(__file__).resolve().parents[2]
    try:
        tools = require_ghidra_toolchain(WorkspaceContext.from_root(repository))
    except FileNotFoundError:
        pytest.skip("needs the Ghidra that `twdll init` installs")
    ctx = WorkspaceContext.from_root(tmp_path_factory.mktemp("pe32"))
    staged = ctx.paths.staged_binary_path(BinaryName.ATTILA_WINDOWS_32)
    staged.parent.mkdir(parents=True)
    staged.write_bytes(_build_dll())
    # A process of its own: other tests put a fake `pyghidra` in place, and a JVM never unloads.
    run = subprocess.run(
        [sys.executable, "-c", _RUN, str(ctx.root), *map(str, tools)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    with sqlite3.connect(ctx.paths.extract_dir / "attila_windows_32.sqlite") as database:
        rows = dict(database.execute("SELECT function_address, c_code FROM pseudocode"))
    return {name: rows[_IMAGE_BASE + address] for name, address in _ADDRESSES.items()}


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("method", "int __thiscall FUN_10001000(void *this,int param_1)"),
        ("call_method", "= FUN_10001000(&DAT_10002040,5);"),
        ("call_virtual", "(**(code **)(*param_1 + 8))(param_1,1);"),
        ("call_virtual_double", "= (**(code **)(*param_1 + 4))(param_1);"),
        ("call_both", "(**(code **)(*param_1 + 0x24))(param_1);"),
        ("scale", "FUN_10001140(undefined4 param_1,double param_2)"),
        ("call_scale", "FUN_10001140(7,_DAT_10002010);"),
        ("forward_int", "undefined4 __cdecl FUN_10001200(void)"),
        ("use_int", "= FUN_10001200();"),
        ("forward_double", "double __cdecl FUN_100012c0(void)"),
        ("use_double", "= FUN_100012c0();"),
        ("call_imported", "unknown_function();"),
    ],
)
def test_pseudocode_shows_what_the_machine_code_does(
    pseudocode: dict[str, str], name: str, expected: str
) -> None:
    assert expected in pseudocode[name]
