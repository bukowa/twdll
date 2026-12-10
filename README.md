# Total War Script Extender (twdll)

![Build](https://github.com/bukowa/twdll/actions/workflows/build.yml/badge.svg)
![CodeQL](https://github.com/bukowa/twdll/actions/workflows/codeql-analysis.yml/badge.svg)
[![Attestations](https://img.shields.io/badge/Sigstore-Attested-success?logo=github)](https://github.com/bukowa/twdll/attestations)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Discord](https://img.shields.io/badge/Discord-Join%20Chat-5865F2?logo=discord&logoColor=white)](https://discord.gg/6vm2M94vhX)

Run custom C++ code inside Total War: Attila's Lua engine. (Rome 2 support is frozen.)

## Installation

1. Download the latest development build: [**`libtwdll-nightly.zip`**](https://github.com/bukowa/twdll/releases/download/nightly/libtwdll-nightly.zip) (or check all releases on the [Dev Build page](https://github.com/bukowa/twdll/releases/tag/nightly))
2. Extract `twdll_attila.dll` into your Total War: Attila game root directory (where `Attila.exe` is located)
3. The DLL is active and ready to be loaded by your mod script

## Usage

Load the DLL in your Lua script:

```lua
twdll = package.loadlib("twdll_attila.dll", "luaopen_twdll")()

-- Use the API
twdll.core.Log("Hello from C++!")
```

> **Where to load twdll**
>
> Load the DLL from the campaign script — `campaigns/<campaign>/scripting.lua` — exactly as the
> test suite does (`tests/attila/pack/campaigns/main_attila/scripting.lua`). On first load twdll
> hooks game singletons (world, campaign UI, campaign model), and those objects are only
> constructed once a campaign world is created. Calling singleton-dependent functions any earlier
> (e.g. from the main menu or a global script) can return `nil` or crash.
>
> Not every function requires this: plain utilities (`twdll.core.Log`, `twdll.core.GameBuild`) and
> functions that read fixed module offsets work regardless of where they are called. This is how
> the current hook architecture works, not a permanent contract — it may change in the future.

## Documentation
- [Online API Documentation](https://bukowa.github.io/twdll/)

> **Rome 2 support is frozen.** No code, build, or docs changes are actively made for Rome 2 —
> the `src/rome2/`, `tests/rome2/`, and `docs/rome2/` trees are preserved as-is. Active development,
> releases, and documentation target Attila only.

## Disclaimer: AI-Assisted & Vibe-Coded

> [!NOTE]
> This project is heavily **vibe-coded** with extensive AI assistance. We believe in complete transparency about how this software is built.
>
> While every effort is made to inspect, review, and test reverse-engineered offsets, memory layouts, and C++ hooks against real game binaries, unintended bugs, edge cases, and side effects can and will occur.
>
> - **Bug reports, code reviews, and PRs are warmly welcome!** If you spot an issue, an incorrect offset, or a cleaner way to implement something, your contributions are greatly appreciated.
> - **Freedom to Fork:** `twdll` is licensed under the **GNU General Public License v3.0 (GPL-3.0)**. You have the full right and freedom to fork, modify, maintain, or rebuild this project for your own needs.

## License

Licensed under the **GPL-3.0** ([`LICENSE`](LICENSE)).

* **The code:** The C++/Lua code, tests, and header files are GPL-3.0.
* **The offsets & ideas:** Raw facts about the game binary (offsets, addresses, and how the engine works) aren't ours to copyright or license. You don't need permission or attribution to read the repo and use those numbers or ideas in your own projects under any license.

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
twdll / twdll.cmd         # Zero-dependency RE CLI wrappers (bootstraps portable uv + Python)
src/
├── main.cpp              # DLL entry point
├── common/               # Shared utilities
├── attila/               # Attila C++/Lua extender (active)
└── rome2/                # Rome 2 C++/Lua extender (frozen)
cli/                      # Cross-platform Python RE CLI (init, analyze, extract, sql, open)
tools/
├── twdll-dwarf/          # Rust ELF64 DWARF exporter
├── check / check.py      # Deterministic lint, test, binary physics & SQLite gates
└── remote / remote.py    # Optional SSH compute offload & DB sync (Linux <-> Windows)
docs/
├── attila/               # Generated LDoc API docs (Attila)
├── re/                   # Verified per-binary RE facts and SHA256 baselines
└── plans/                # Post-extract roadmap (derive, plugin SDK)
```

---

## Reverse-Engineering CLI & AI Agent Knowledge Base (`./twdll`)

Developing C++ hooks and Lua bindings for stripped 32-bit Windows Warscape binaries used to require manual IDA/Ghidra sessions and brittle offset guessing. This repository now ships a **self-contained, cross-platform reverse-engineering CLI (`cli/` + `tools/twdll-dwarf/`)** that turns the game binaries into **verified, read-only SQLite Knowledge Bases** built for both humans and AI coding agents.

### Why It Exists (How It Empowers Agents)

- **Zero-guesswork engine ground truth:** `twdll` extracts the full DWARF v4 debug info (classes, inheritance, struct field offsets, enums, vtables, inline call sites) from the unstripped 64-bit Linux build (`attila_linux_64`) alongside full Ghidra 12.2 disassembly, xrefs, strings, IAT imports, `.reloc` code pointers, `RET imm16` stack-cleanup facts, and decompiled C pseudocode from the stripped 32-bit Windows DLLs (`attila_windows_32`, `rome2_windows_32`, `tob_windows_32`).
- **Strictly read-only SQL interface (`twdll sql`):** Agents run built-in `@<preset>` queries (`--presets`), inspect schemas (`--schema`, `--ddl`), search strings/xrefs/pseudocode (`grep_lines()`, `slice_lines()`), format virtual addresses (`va()`), inspect PE32 stack cleanup (`pe_ret_kind()`), fan out one query across binaries (`--each`), or join Linux DWARF symbols directly against Windows binaries — all in milliseconds with SQLite authorizer lockdown and query timeouts.
- **Zero-token deterministic verification (`./tools/check`):** Binary headers, `.reloc` parity, Ghidra structural integrity, DWARF round-trip accuracy, and SQLite foreign keys are checked programmatically in seconds instead of relying on manual review.
- **100% portable, isolated toolchain (`.twdll/`):** Everything lives inside gitignored `.twdll/` — no system Python, Java, Ghidra, Rust, or `PATH` pollution required.

### Cold-Start Setup (Linux & Windows)

> [!IMPORTANT]
> **Run `init`, `analyze`, and `extract` yourself in a regular terminal before working with an AI coding agent.**
> `./twdll init` runs an interactive setup wizard, scans local Steam libraries outside the repository, and downloads the portable toolchain over the network — all of which will hang or fail inside a sandboxed agent shell. Once `init`, `analyze`, and `extract` (or `./tools/remote pull-db all`) finish, the workspace is ready and agents can run `./twdll status --json`, `./twdll sql`, and `./tools/check` offline inside the repo.

Use `./twdll` on Linux/macOS or `twdll.cmd` on Windows. On first run (even with no `.twdll/` directory), the wrapper automatically downloads portable `uv`, installs managed Python 3.13, creates `.twdll/uv/venv/`, and runs the CLI.

```bash
# 1. Provision portable toolchain (Ghidra 12.2, Temurin JDK 25, Rust 1.95, twdll-dwarf)
#    and auto-discover/stage Steam binaries into .twdll/init/
./twdll init                  # Windows: .\twdll.cmd init

# 2. Check staged binaries, toolchain health, and exact Steam download_depot commands
#    for any missing binaries (pass --json for machine-readable agent output)
./twdll status --json

# 3. Run headless Ghidra analysis into .twdll/analyze/
./twdll analyze               # or target specific binaries, e.g.: ./twdll analyze attila_linux_64

# 4. Extract DWARF + decompiled C pseudocode + PE32 metadata into .twdll/extract/*.sqlite
./twdll extract               # add --save-ghidra-project only if you plan to browse in Ghidra GUI

# 5. Verify binaries, Ghidra projects, and extracted SQLite databases
./tools/check binaries
./tools/check analyze
./tools/check extract
```

#### Staging Missing Steam Binaries

`twdll init` automatically scans local Steam libraries and Steam depot caches (`steamapps/content/app_<id>/depot_<id>/`). In an interactive terminal it guides you through downloading missing depots; in headless/agent mode, check `./twdll status --json` or fetch the exact verified builds via the Steam console (`steam://open/console`):

| Binary | Arch | Steam Console Command |
| :--- | :--- | :--- |
| `attila_linux_64` *(reference, DWARF)* | ELF64 | `download_depot 325610 325624 3804137149572368482` |
| `attila_windows_32` | PE32 | `download_depot 325610 325612 4239124750842070752` |
| `rome2_windows_32` | PE32 | `download_depot 214950 214952 7498603388646092391` |
| `tob_windows_32` | PE32 | `download_depot 712100 712101 5977806763661092520` |

Alternatively, set explicit file paths under `[binaries]` in `twdll.toml` (gitignored) and re-run `./twdll init`.

#### Optional Remote SSH Offload (`./tools/remote`)

Heavy `analyze` and `extract` runs (several hours across all 4 binaries) can be offloaded to a faster Windows or Linux SSH host. Copy [`tools/remote.toml.example`](tools/remote.toml.example) to `.twdll/remote.toml` or `~/.config/twdll/remote.toml`, then run:

```bash
./tools/remote run init                     # Bootstraps remote .twdll/uv automatically & provisions host
./tools/remote run analyze                  # Syncs working tree & runs Ghidra analysis remotely
./tools/remote run extract                  # Extracts SQLite Knowledge Bases remotely
./tools/remote check extract                # Verifies remote SQLite DBs without downloading them
./tools/remote pull-db all                  # Downloads finished .sqlite DBs for fast local `twdll sql`
```

See [`.agents/skills/twdll-remote/SKILL.md`](.agents/skills/twdll-remote/SKILL.md) (or `./tools/remote --help`) for all remote commands (`wake`, `sync`, `push`, `shell`).

#### Querying Knowledge Bases (`./twdll sql`)

```bash
# Compact schema summary across all extracted DBs (~2 KB)
./twdll sql --schema

# Inspect a single table's columns or full DDL
./twdll sql --schema dwarf_members
./twdll sql --ddl pe_reloc_code_ptrs

# Query one binary (opened as 'main', no table prefix needed)
./twdll sql -b attila_linux_64 "SELECT va(address), name FROM functions WHERE name LIKE '%MESSAGE_REPORTER%' LIMIT 10"

# Run built-in @preset queries (drop-in cli/src/twdll/queries/*.sql)
./twdll sql --presets
./twdll sql @layout UIDLL::UIComponent

# Fan out one query across all (or selected -b) binaries
./twdll sql --each "SELECT count(*) AS functions FROM functions"

# Cross-binary join (qualify tables as <binary>.<table> when 2+ DBs are attached)
./twdll sql "SELECT count(*) FROM attila_windows_32.strings a JOIN tob_windows_32.strings t ON a.value = t.value"
```

AI coding agents connect automatically to the read-only MCP server (`./twdll mcp`, configured under [`.agents/plugins/twdll/mcp_config.json`](.agents/plugins/twdll/mcp_config.json) and mirrored to [`.mcp.json`](.mcp.json)), which exposes live DB schema, ad-hoc `sql`, and every preset in `cli/src/twdll/queries/*.sql` as typed tools. Repository verification (`./tools/check`) checks Python formatting, Ruff lint, `basedpyright`, `import-linter`, agent mirrors & `.sql` presets, and Python/Rust unit tests.

## Contributing

twdll works by injecting C++ into Attila's Lua engine: it finds game functions and
structs by byte-signature scanning and fixed offsets, then hooks them at runtime. Most
contribution work is reverse-engineering the game to map out what to hook.

### Using the RE Knowledge Bases

> The **Steam Linux build of Attila is 64-bit and ships with DWARF debug symbols**
> built in, while the Windows target DLL is 32-bit and stripped. Instead of digging
> through raw disassembly manually:
>
> 1. Run `./twdll init`, `./twdll analyze`, and `./twdll extract` (or pull pre-built DBs from your compute host via `./tools/remote pull-db all`).
> 2. Query `attila_linux_64` via the `twdll` MCP server (`./twdll mcp`) or `./twdll sql` (`./twdll sql --presets` / `--schema`) to inspect exact C++ class layouts, inheritance offsets, vtables, and decompiled logic.
> 3. Cross-reference strings, imports, `.reloc` pointers, and `RET imm16` signatures against `attila_windows_32` to verify 32-bit offsets and byte signatures.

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

## Credits & Acknowledgements

This project would not have been possible without the immense work, research, and support of many individuals, modding teams, and tool creators across the Total War and reverse-engineering communities.

Special thanks to **Jake Armitage**, **Valerius**, **Irishbandito**, **Divide et Impera (DeI)**, **Medieval Kingdoms 1212 AD (MK1212)**, **The Dawnless Days (TDD)**, **Para Bellum**, **M2TWEOP Maintainers**, **Frodo (RPFM)**, **Taw (etwng)**, **daniu (PFM)**, **Da Modding Den**, **TW Modders Agora**, **Creative Assembly**, **Hex-Rays**, **NSA Ghidra**, **Tsuda Kageyu (MinHook)**, and the entire Total War modding community.

See [**`CREDITS.md`**](CREDITS.md) for the full list of acknowledgements and the [**GitHub Contributors Graph**](https://github.com/bukowa/twdll/graphs/contributors).

## Security & Verification

All `twdll` binaries are built on public GitHub Actions runners and cryptographically signed using **GitHub Artifact Attestations (Sigstore)** with published SHA-256 checksums.

### Verify Provenance & Integrity
You can verify that your downloaded binary matches the exact open-source commit built by GitHub:
```bash
gh attestation verify libtwdll-nightly.zip --repo bukowa/twdll
```

- **Public Attestation Log:** [github.com/bukowa/twdll/attestations](https://github.com/bukowa/twdll/attestations)
- **Multi-AV Reports:** Automated VirusTotal scans are linked on each [Release page](https://github.com/bukowa/twdll/releases).
