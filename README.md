# Total War Script Extender (twdll)

![Build](https://github.com/bukowa/twdll/actions/workflows/build.yml/badge.svg)
![CodeQL](https://github.com/bukowa/twdll/actions/workflows/codeql-analysis.yml/badge.svg)
[![Attestations](https://img.shields.io/badge/Sigstore-Attested-success?logo=github)](https://github.com/bukowa/twdll/attestations)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Discord](https://img.shields.io/badge/Discord-Join%20Chat-5865F2?logo=discord&logoColor=white)](https://discord.gg/6vm2M94vhX)

Run custom C++ code inside Total War: Attila's Lua engine. Rome 2 support is frozen.

## Getting started

1. Download `libtwdll-<version>.zip` from the [latest release](https://github.com/bukowa/twdll/releases/latest),
   or the [nightly build](https://github.com/bukowa/twdll/releases/tag/nightly) from master.
2. Extract `twdll_attila.dll` into the Attila game directory, next to `Attila.exe`.
3. Load it from your Lua script:

   ```lua
   twdll = package.loadlib("twdll_attila.dll", "luaopen_twdll")()
   twdll.core.Log("Hello from C++!")
   ```

Load twdll from the campaign script (`campaigns/<campaign>/scripting.lua`). Most functions need
the campaign world to exist and can return `nil` or crash if called earlier. The
[test campaign script](tests/attila/pack/campaigns/main_attila/scripting.lua) is a full example.

### Documentation

- [API reference](https://bukowa.github.io/twdll/): every function twdll adds to Lua
- [Changelog](CHANGELOG.md): what changed in each release
- [Discord](https://discord.gg/6vm2M94vhX): questions and help

### Verifying downloads

Binaries are built on public GitHub Actions runners, signed with GitHub Artifact Attestations
(Sigstore), and published with SHA-256 checksums. To check that a download was built from this repo:

```sh
gh attestation verify libtwdll-<version>.zip --repo bukowa/twdll
```

- Attestation log: [github.com/bukowa/twdll/attestations](https://github.com/bukowa/twdll/attestations)
- VirusTotal reports are linked on each [release page](https://github.com/bukowa/twdll/releases).

## Development

### Building on Windows

Requires Visual Studio 2022 (Desktop development with C++, x86 toolset) and CMake 3.29+.

```sh
cmake --preset attila
cmake --build --preset attila
```

### Cross-compiling on Linux

Builds the 32-bit Windows DLL with Clang (`clang-cl`, `lld-link`), Ninja, CMake 3.29+ and
[xwin](https://github.com/Jake-Shadle/xwin) for the MSVC CRT and Windows SDK.

```sh
# One-time: download MSVC CRT + Windows SDK (set XWIN_ROOT if not ~/xwin)
xwin --accept-license --arch x86 splat --output ~/xwin

cmake -S . -B build -G Ninja \
  --toolchain cmake/clang-cross-x86.cmake \
  -DCMAKE_BUILD_TYPE=Release \
  -DTW_GAME=attila
cmake --build build --target twdll
```

### Project structure

```
src/
├── main.cpp              # DLL entry point
├── common/               # Shared utilities
├── attila/               # Attila specific code (active)
└── rome2/                # Rome 2 specific code (frozen)
cli/                      # Reverse-engineering CLI (./twdll)
tools/                    # DWARF exporter, verification checks, and SSH offload
docs/                     # Generated LDoc API docs and RE notes
```

### Reverse-engineering CLI

`./twdll` (`twdll.cmd` on Windows) extracts DWARF debug info, Ghidra analysis and decompiled code
from the game binaries into local read-only SQLite databases under `.twdll/`.

```sh
./twdll init          # Download portable toolchain and locate Steam binaries
./twdll analyze       # Run headless Ghidra analysis
./twdll extract       # Build local SQLite databases
./twdll sql --presets # Query symbols, structs, xrefs, and decompiled code
./twdll mcp           # Start read-only MCP server for AI agents
```

Run `init`, `analyze` and `extract` in a regular terminal first; they download tools and scan
Steam libraries. See `./twdll --help` for all commands and `./tools/remote --help` for optional
SSH offload.

## Contributing

This project is heavily vibe-coded with AI assistance. Offsets, memory layouts and hooks are
checked and tested against the real game binaries, but bugs and side effects will happen.

- Bug reports, reviews and PRs are welcome. Found a wrong offset or a cleaner way to do
  something? Open an issue or a PR.
- Fork it if you want. twdll is GPL-3.0, so you can fork, modify and maintain your own version.

twdll injects C++ into Attila's Lua engine: it finds game functions and structs by byte-signature
scanning and fixed offsets, then hooks them at runtime. Most contribution work is reverse
engineering the game to map out what to hook.

The Steam Linux build of Attila is 64-bit and ships with DWARF debug symbols, while the Windows
DLL target is 32-bit and stripped. Query `attila_linux_64` with `./twdll sql` (or `./twdll mcp`)
to inspect class layouts, vtables and decompiled logic, then map them onto `attila_windows_32`.

To add a Lua API:

1. Follow the workflow and C++/Lua rules in [`AGENTS.md`](AGENTS.md).
2. Register the module in `src/main.cpp`.
3. Add an LDoc comment (`@function`, `@tparam`, `@treturn`) for every exposed function.
4. List the source in `TWDLL_DOC_SOURCES` in `docs/CMakeLists.txt`.
5. Add test cases in `tests/shared/testing.lua` and update `CHANGELOG.md`.
6. Regenerate docs and commit them (see [`AGENTS.md`](AGENTS.md) → Documentation).

Questions and ideas go in [Issues](https://github.com/bukowa/twdll/issues) or on
[Discord](https://discord.gg/6vm2M94vhX).

To release:

1. Update `CHANGELOG.md`.
2. Commit and push to master.
3. Tag the release: `git tag v1.0.0 && git push origin v1.0.0`.
4. GitHub Actions builds and publishes it.

## License & credits

Licensed under [GPL-3.0](LICENSE).

- The code: the C++/Lua code, tests and header files are GPL-3.0.
- The offsets and ideas: raw facts about the game binary (offsets, addresses, how the engine
  works) aren't ours to copyright or license. You don't need permission or attribution to use
  them in your own projects under any license.

twdll builds on research and tools from the Total War modding and reverse-engineering communities.

Thanks to Jake Armitage, Valerius, Irishbandito, Divide et Impera (DeI), Medieval Kingdoms 1212 AD
(MK1212), The Dawnless Days (TDD), Para Bellum, the M2TWEOP maintainers, Frodo (RPFM),
Taw (etwng), daniu (PFM), Da Modding Den, TW Modders Agora, Creative Assembly, Hex-Rays,
NSA Ghidra, Tsuda Kageyu (MinHook), and the entire Total War modding community.

See [`CREDITS.md`](CREDITS.md) for the full list and the
[contributors graph](https://github.com/bukowa/twdll/graphs/contributors).
