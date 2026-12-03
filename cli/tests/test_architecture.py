"""Architectural guardrails for twdll step modules."""

from __future__ import annotations

from pathlib import Path

_CLI_DIR = Path(__file__).resolve().parent.parent
_SRC_DIR = _CLI_DIR / "src" / "twdll"
_TESTS_DIR = _CLI_DIR / "tests"
_EXECUTION_STEP_MODULES = ("analyze.py", "extract.py")


def test_no_type_ignore_comments_in_src_or_tests() -> None:
    """Source and test modules must not bypass typechecking with ignore comments."""
    for module_path in sorted([*_SRC_DIR.rglob("*.py"), *_TESTS_DIR.rglob("*.py")]):
        if module_path.name == "test_architecture.py":
            continue
        source = module_path.read_text(encoding="utf-8")
        assert "# type: ignore" not in source, f"{module_path.name} contains '# type: ignore'"
        assert "# pyright: ignore" not in source, f"{module_path.name} contains '# pyright: ignore'"


def test_execution_steps_use_resolve_toolchain() -> None:
    """Execution steps must call `resolve_toolchain(ctx)`, never `ctx.config.toolchain`."""
    ghidra_files = sorted((_SRC_DIR / "_ghidra").rglob("*.py"))
    assert ghidra_files, "Expected non-empty twdll._ghidra package"
    for module_path in [*(_SRC_DIR / name for name in _EXECUTION_STEP_MODULES), *ghidra_files]:
        if not module_path.is_file():
            continue
        source = module_path.read_text(encoding="utf-8")
        assert ".config.toolchain" not in source, (
            f"{module_path.name} must use resolve_toolchain(ctx) instead of .config.toolchain"
        )


def test_step_and_ghidra_facades_define_explicit_all() -> None:
    """Public step modules and `_ghidra` packages must declare explicit `__all__` facades."""
    import twdll._ghidra as ghidra_pkg
    import twdll._ghidra.analyze_passes as analyze_passes_pkg
    import twdll._ghidra.enrich_passes as enrich_passes_pkg
    import twdll._ghidra.extract_passes as extract_passes_pkg
    import twdll.analyze as analyze_mod
    import twdll.extract as extract_mod
    import twdll.init as init_mod

    assert analyze_mod.__all__ == ["analyze"]
    assert extract_mod.__all__ == ["extract"]
    assert "build_cargo_env" in init_mod.__all__
    assert {"init", "status", "clean"}.issubset(init_mod.__all__)
    assert {"ANALYZER_PROFILES", "ANALYZE_PASSES", "ENRICH_PASSES", "EXTRACT_PASSES"}.issubset(
        ghidra_pkg.__all__
    )
    assert "ANALYZE_PASSES" in analyze_passes_pkg.__all__
    assert "ENRICH_PASSES" in enrich_passes_pkg.__all__
    assert "EXTRACT_PASSES" in extract_passes_pkg.__all__


def test_ghidra_registries_cover_all_binaries() -> None:
    """Per-binary profile and pass registries must cover every `BinaryName`."""
    from twdll._ghidra import ANALYZE_PASSES, ANALYZER_PROFILES, ENRICH_PASSES, EXTRACT_PASSES
    from twdll.domain import BinaryName

    expected = set(BinaryName)
    assert set(ANALYZER_PROFILES) == expected
    assert set(ANALYZE_PASSES) == expected
    assert set(ENRICH_PASSES) == expected
    assert set(EXTRACT_PASSES) == expected
