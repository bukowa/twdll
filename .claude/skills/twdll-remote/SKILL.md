---
name: twdll-remote
description: Offload heavy Ghidra auto-analysis, DWARF/SQLite extraction, remote DB checks, working-tree sync, or SQLite DB pulls to a configured SSH compute host using ./tools/remote (run, check, wake, sync, push, shell, pull-db).
disable-model-invocation: true
---

# Remote Compute Host (`./tools/remote`)

When heavy Ghidra auto-analysis, DWARF/SQLite extraction, or DB checks are offloaded to a remote SSH compute host, use `./tools/remote` (configured privately via CLI flags, `TWDLL_REMOTE_*` env vars, `.twdll/remote.toml`, or `~/.config/twdll/remote.toml` — see `tools/remote.toml.example`):

- **Run `twdll.cli` remotely (optional WoL + working-tree sync + keep-awake):**
  `./tools/remote run <args...>` (e.g. `./tools/remote run analyze attila_linux_64`, `./tools/remote run extract attila_linux_64`; pass `--no-sync` to skip syncing)
- **Run `tools/check.py` remotely:**
  `./tools/remote check <args...>` (e.g. `./tools/remote check extract attila_linux_64`, `./tools/remote check analyze --report attila_linux_64`)
- **Utilities:** `./tools/remote wake`, `./tools/remote sync`, `./tools/remote push [--branch <branch>] [--force]`, `./tools/remote shell "<script>"`, `./tools/remote pull-db [--only all|analyze|extract] [binary...]`

## Rules

- Run fast local checks (`./tools/check py`, `./tools/check rust`, `./tools/check agents`) locally; offload `binaries`, `analyze`, and `extract` via `./tools/remote` when configured.
- Never download an entire uncompressed `.sqlite` DB (>100 MB) just to verify or inspect it — run `./tools/remote check extract <target>` or `./tools/remote shell ...` remotely. When an offline local copy is needed, run `./tools/remote pull-db [binary...]` (e.g. `./tools/remote pull-db all` or `./tools/remote pull-db attila_linux_64`).
- `./tools/remote sync` transfers tracked and unignored working-tree files (`git ls-files -co --exclude-standard`) without touching `.twdll/` and without requiring WIP commits.
- Keep private hostnames, SSH aliases, local paths, and Wake-on-LAN scripts strictly in gitignored config (`.twdll/remote.toml` or `~/.config/twdll/remote.toml`) and never commit them to the repository.
