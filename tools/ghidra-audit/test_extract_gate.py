"""Zero-JVM `local_extract` pytest gate verifying `.twdll/extract/ghidra_attila_linux_64.sqlite`."""

from __future__ import annotations

import pytest
import verify_extract


@pytest.mark.local_extract
def test_local_extract_golden_and_census() -> None:
    db_path = verify_extract.DEFAULT_EXTRACT_DB
    if not db_path.is_file():
        pytest.fail(
            f"Extracted SQLite DB not found: {db_path}. "
            "Run './twdll extract attila_linux_64' first."
        )

    golden_res = verify_extract.verify_golden(db_path)
    assert golden_res["passed"], f"Golden gate failures: {golden_res['failures']}"

    census_res = verify_extract.run_census(db_path, top_n=10)
    assert census_res["status_counts"].get("ok", 0) > 0
