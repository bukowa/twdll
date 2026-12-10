# Total War Script Extender (twdll)

![Build](https://github.com/bukowa/twdll/actions/workflows/build.yml/badge.svg)
![CodeQL](https://github.com/bukowa/twdll/actions/workflows/codeql-analysis.yml/badge.svg)
[![Attestations](https://img.shields.io/badge/Sigstore-Attested-success?logo=github)](https://github.com/bukowa/twdll/attestations)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Discord](https://img.shields.io/badge/Discord-Join%20Chat-5865F2?logo=discord&logoColor=white)](https://discord.gg/6vm2M94vhX)

Run custom C++ code inside Total War: Attila's Lua engine. (Rome 2 support is frozen.)

## Installation

1. Download `libtwdll-<version>.zip` from the [latest release](https://github.com/bukowa/twdll/releases/latest) (or the [nightly build](https://github.com/bukowa/twdll/releases/tag/nightly) from master)
2. Extract `twdll_attila.dll` into your Total War: Attila game root directory (where `Attila.exe` is located)

## Usage

Load the DLL in your Lua script:

```lua
twdll = package.loadlib("twdll_attila.dll", "luaopen_twdll")()

-- Use the API
twdll.core.Log("Hello from C++!")
```

> [!IMPORTANT]
> Load twdll from the campaign script (`campaigns/<campaign>/scripting.lua`). Most functions need
> the campaign world to exist and can return `nil` or crash if called earlier. See the
> [test campaign script](tests/attila/pack/campaigns/main_attila/scripting.lua) for a full example.

## Documentation
- [Online API Documentation](https://bukowa.github.io/twdll/)

## Security & Verification

Binaries are built on public GitHub Actions runners, signed with GitHub Artifact Attestations (Sigstore), and published with SHA-256 checksums.

Check that a download was built from this repo:
```bash
gh attestation verify libtwdll-<version>.zip --repo bukowa/twdll
```

- **Public Attestation Log:** [github.com/bukowa/twdll/attestations](https://github.com/bukowa/twdll/attestations)
- **Multi-AV Reports:** Automated VirusTotal scans are linked on each [Release page](https://github.com/bukowa/twdll/releases).

## Disclaimer: AI-Assisted & Vibe-Coded

> [!NOTE]
> This project is heavily vibe-coded with AI assistance.
>
> Offsets, memory layouts and hooks are checked and tested against the real game binaries, but
> bugs and side effects will happen.
>
> - **Bug reports, reviews and PRs are welcome.** Found a wrong offset or a cleaner way to do something? Open an issue or a PR.
> - **Fork it if you want.** twdll is GPL-3.0, so you can fork, modify and maintain your own version.

## Development

### Building on Windows

#### Requirements
- **Visual Studio 2022** (Desktop development with C++, 32-bit / x86 toolset)
- **CMake** 3.29+

#### Build
```sh
# Configure & build for Attila (active)
cmake --preset attila
cmake --build --preset attila
```

---

### Cross-compiling on Linux

You can build the 32-bit Windows DLL on Linux using Clang and MSVC headers/libraries packaged via `xwin`.

#### Requirements
- **Clang** (`clang-cl`, `lld-link`)
- **Ninja**
- **CMake** 3.29+
- **[xwin](https://github.com/Jake-Shadle/xwin)** (to fetch MSVC CRT + Windows SDK)

#### Build
```sh
# 1. Download MSVC CRT + Windows SDK (one-time setup, defaults to ~/xwin)
xwin --accept-license --arch x86 splat --output ~/xwin

# 2. Configure & build for Attila
cmake -S . -B build -G Ninja \
  --toolchain cmake/clang-cross-x86.cmake \
  -DCMAKE_BUILD_TYPE=Release \
  -DTW_GAME=attila

cmake --build build --target twdll
```
> Set `XWIN_ROOT` environment variable if you splatted `xwin` somewhere other than `~/xwin`.

### Project Structure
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

### Reverse-Engineering CLI (`./twdll`)

`./twdll` (`twdll.cmd` on Windows) extracts DWARF debug info, Ghidra analysis, and decompiled code from the game binaries into local read-only SQLite databases under `.twdll/`.

```sh
./twdll init          # Download portable toolchain and locate Steam binaries
./twdll analyze       # Run headless Ghidra analysis
./twdll extract       # Build local SQLite databases
./twdll sql --presets # Query symbols, structs, xrefs, and decompiled code
./twdll mcp           # Start read-only MCP server for AI agents
```

> Run `init`, `analyze`, and `extract` in a regular terminal first (they download tools and scan Steam libraries). Run `./twdll --help` for all commands, or `./tools/remote --help` for optional SSH offload.

## Contributing

twdll works by injecting C++ into Attila's Lua engine: it finds game functions and
structs by byte-signature scanning and fixed offsets, then hooks them at runtime. Most
contribution work is reverse-engineering the game to map out what to hook.

### The Linux build is your best reverse-engineering aid

> The **Steam Linux build of Attila is 64-bit and ships with DWARF debug symbols**
> built in, while the Windows target DLL is 32-bit and stripped. After running
> `./twdll init`, `analyze`, and `extract`, query `attila_linux_64` via `./twdll sql`
> (or `./twdll mcp`) to inspect class layouts, vtables, and decompiled logic, then
> cross-reference against `attila_windows_32`.

### Adding a Lua API

1. Follow the workflow and C++/Lua rules in [`AGENTS.md`](AGENTS.md).
2. Register the module in `src/main.cpp`.
3. Add an LDoc comment (`@function`, `@tparam`, `@treturn`) for every exposed function.
4. List the source in `TWDLL_DOC_SOURCES` in `docs/CMakeLists.txt`.
5. Add test cases in `tests/shared/testing.lua` and update `CHANGELOG.md`.
6. Regenerate docs and commit them (see [`AGENTS.md`](AGENTS.md) → Documentation).

Questions and ideas go in [Issues](https://github.com/bukowa/twdll/issues) or on [Discord](https://discord.gg/6vm2M94vhX).

## Release

1. Update `CHANGELOG.md`
2. Commit and push to master
3. Create git tag: `git tag v1.0.0 && git push origin v1.0.0`
4. GitHub Actions builds and releases automatically

## License

Licensed under the **GPL-3.0** ([`LICENSE`](LICENSE)).

* **The code:** The C++/Lua code, tests, and header files are GPL-3.0.
* **The offsets & ideas:** Raw facts about the game binary (offsets, addresses, and how the engine works) aren't ours to copyright or license. You don't need permission or attribution to read the repo and use those numbers or ideas in your own projects under any license.

## Credits & Acknowledgements

twdll builds on research and tools from the Total War modding and reverse-engineering communities.

Thanks to **Jake Armitage**, **Valerius**, **Irishbandito**, **Divide et Impera (DeI)**, **Medieval Kingdoms 1212 AD (MK1212)**, **The Dawnless Days (TDD)**, **Para Bellum**, **M2TWEOP Maintainers**, **Frodo (RPFM)**, **Taw (etwng)**, **daniu (PFM)**, **Da Modding Den**, **TW Modders Agora**, **Creative Assembly**, **Hex-Rays**, **NSA Ghidra**, **Tsuda Kageyu (MinHook)**, and the entire Total War modding community.

See [**`CREDITS.md`**](CREDITS.md) for the full list of acknowledgements and the [**GitHub Contributors Graph**](https://github.com/bukowa/twdll/graphs/contributors).
