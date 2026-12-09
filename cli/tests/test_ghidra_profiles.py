"""Unit tests for Ghidra analyzer profile application."""

from __future__ import annotations

from typing import Any

from twdll._ghidra import profiles, runtime


class _FakeOptions:
    def __init__(self, initial: dict[str, bool] | None = None) -> None:
        self._values: dict[str, bool] = dict(initial or {})

    def getOptionNames(self) -> list[str]:
        return list(self._values)

    def contains(self, name: str) -> bool:
        return name in self._values

    def setBoolean(self, name: str, value: bool) -> None:
        self._values[name] = value


class _FakeProgram:
    def __init__(self) -> None:
        self.options = _FakeOptions()
        self.tx_ended: list[tuple[int, bool]] = []

    def startTransaction(self, _description: str) -> int:
        return 1

    def endTransaction(self, tx_id: int, committed: bool) -> None:
        self.tx_ended.append((tx_id, committed))

    def getOptions(self, _category: str) -> _FakeOptions:
        return self.options


def test_apply_analyzer_profile_initializes_when_loader_prepopulates_options(
    monkeypatch: Any,
) -> None:
    program = _FakeProgram()
    program.options = _FakeOptions({"Decompiler Parameter ID.Prototype Evaluation": True})
    init_calls: list[_FakeProgram] = []

    class _FakeManager:
        def __init__(self, prog: _FakeProgram) -> None:
            self._prog = prog

        def initializeOptions(self) -> None:
            init_calls.append(self._prog)
            self._prog.options = _FakeOptions(
                {
                    "Decompiler Parameter ID.Prototype Evaluation": True,
                    "DWARF": True,
                    "Stack": True,
                }
            )

    class _FakeManagerCls:
        @staticmethod
        def getAnalysisManager(prog: _FakeProgram) -> _FakeManager:
            return _FakeManager(prog)

    monkeypatch.setattr(runtime, "jclass", lambda _name: _FakeManagerCls)

    profile = profiles.AnalyzerProfile(
        description="Test profile",
        analyzer_options=(("DWARF", False), ("Stack", False)),
    )
    profiles.apply_analyzer_profile(program, profile)

    assert init_calls == [program]
    assert program.options._values == {
        "Decompiler Parameter ID.Prototype Evaluation": True,
        "DWARF": False,
        "Stack": False,
    }
    assert program.tx_ended == [(1, True)]
