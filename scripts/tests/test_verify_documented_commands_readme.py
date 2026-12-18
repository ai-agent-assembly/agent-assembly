#!/usr/bin/env python3
"""The README's installed-release quickstart (`aasm start` / `status` / `stop`) must be a
fenced block that verify-documented-commands.py EXECUTES, not inline prose that nothing
extracts (AAASM-6515). The executor's own assertions are exercised by `--run` in CI against
real binaries; this pins the coverage contract and that a stop which does not stop fails.

Run: python3 -I scripts/tests/test_verify_documented_commands_readme.py
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest import TestCase, main, mock

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("vdc", ROOT / "scripts/qa/verify-documented-commands.py")
V = importlib.util.module_from_spec(_spec)
sys.modules["vdc"] = V
_spec.loader.exec_module(V)

QUICKSTART = ("README.md", "Running with Docker Compose", "aasm start\naasm status\naasm stop")


class ReadmeQuickstartCoverageTests(TestCase):
    def test_the_quickstart_block_is_extracted_and_executed(self) -> None:
        keys = {u.key for u in V.collect_units()}
        self.assertIn(QUICKSTART, keys, "README quickstart lines are no longer an extracted fenced block")
        self.assertIn(QUICKSTART, {k for k, _, _ in V.EXECUTORS}, "the README quickstart is not executed")

    def test_coverage_check_has_no_problems(self) -> None:
        self.assertEqual(V.check_coverage(V.collect_units(), V.ALLOWLIST, V.EXECUTORS), [])


class ReadmeQuickstartExecutorTests(TestCase):
    """Drives the executor with `aasm` stubbed so only its assertions are under test."""

    def _run_with(self, replies: dict[str, tuple[int, str]]) -> None:
        def fake(args: list[str], env: dict[str, str]) -> tuple[int, str]:
            return replies[args[0]]

        with mock.patch.object(V, "_ensure_binary_built"), mock.patch.object(V, "_free_port", return_value=1), \
                mock.patch.object(V, "_answers_health", return_value=False), mock.patch.object(V, "_new_home", return_value="/nonexistent"), \
                mock.patch.object(V, "_stop_started_gateway"), mock.patch.object(V, "_start_cli", side_effect=fake):
            V._exec_readme_start_status_stop()

    OK = "Health:    ✓ ok"

    def test_a_working_start_status_stop_passes(self) -> None:
        calls = {"n": 0}

        def status_reply(*_a: object) -> tuple[int, str]:
            calls["n"] += 1
            return (0, self.OK) if calls["n"] == 1 else (1, "Health:    ✗ unreachable")

        def fake(args: list[str], env: dict[str, str]) -> tuple[int, str]:
            return status_reply() if args[0] == "status" else (0, "ok")

        with mock.patch.object(V, "_ensure_binary_built"), mock.patch.object(V, "_free_port", return_value=1), \
                mock.patch.object(V, "_answers_health", return_value=False), mock.patch.object(V, "_new_home", return_value="/nonexistent"), \
                mock.patch.object(V, "_stop_started_gateway"), mock.patch.object(V, "_start_cli", side_effect=fake):
            V._exec_readme_start_status_stop()

    def test_a_stop_that_leaves_the_server_healthy_fails(self) -> None:
        with self.assertRaises(AssertionError):
            self._run_with({"start": (0, "ok"), "status": (0, self.OK), "stop": (0, "")})

    def test_a_status_that_is_not_healthy_after_start_fails(self) -> None:
        with self.assertRaises(AssertionError):
            self._run_with({"start": (0, "ok"), "status": (1, "Health:    ✗ unreachable"), "stop": (0, "")})

    def test_a_failing_start_fails(self) -> None:
        with self.assertRaises(AssertionError):
            self._run_with({"start": (1, "boom"), "status": (0, self.OK), "stop": (0, "")})


if __name__ == "__main__":
    main(verbosity=2)
