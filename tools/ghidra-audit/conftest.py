"""Pytest configuration for `tools/ghidra-audit` local marker gates."""

from __future__ import annotations

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "local_dwarf: local Layer 2 DWARF SQLite invariant gate",
    )
    config.addinivalue_line(
        "markers",
        "local_golden: local Layer 3 Ghidra Golden Set regression gate",
    )
    config.addinivalue_line(
        "markers",
        "local_extract: zero-JVM extracted SQLite Golden Set and census gate",
    )
