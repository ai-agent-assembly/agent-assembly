#!/usr/bin/env python3
"""AASM_DOCVERIFY_KEEP_HOMES opts out of removing the throwaway HOME roots
(AAASM-6175); the default still removes them.

No filesystem is touched: the registered roots are made-up path strings and
`shutil.rmtree` is replaced by a recorder, so this test neither creates nor
deletes anything.

Run: python3 -I scripts/tests/test_verify_documented_commands_retention.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import sys
from pathlib import Path
from unittest import TestCase, main, mock

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("vdc_keep", ROOT / "scripts/qa/verify-documented-commands.py")
V = importlib.util.module_from_spec(_spec)
sys.modules["vdc_keep"] = V
_spec.loader.exec_module(V)

FAKE_HOMES = ["/nonexistent/aaasm-docverify-fake-1", "/nonexistent/aaasm-docverify-fake-2"]


class KeepHomesTests(TestCase):
    def _run_cleanup(self, env: dict[str, str]) -> tuple[mock.MagicMock, str, list[str]]:
        """Run _cleanup_homes() over fake registered roots with removal mocked."""
        registry = list(FAKE_HOMES)
        out = io.StringIO()
        with mock.patch.object(V, "_THROWAWAY_HOMES", registry), \
                mock.patch.dict(os.environ, env), \
                mock.patch("shutil.rmtree") as rmtree, \
                contextlib.redirect_stdout(out):
            if "AASM_DOCVERIFY_KEEP_HOMES" not in env:
                os.environ.pop("AASM_DOCVERIFY_KEEP_HOMES", None)
            V._cleanup_homes()
        return rmtree, out.getvalue(), registry

    def test_default_removes_every_registered_home(self) -> None:
        rmtree, out, registry = self._run_cleanup({})
        removed = sorted(c.args[0] for c in rmtree.call_args_list)
        self.assertEqual(removed, sorted(FAKE_HOMES))
        self.assertTrue(all(c.kwargs == {"ignore_errors": True} for c in rmtree.call_args_list))
        self.assertNotIn("RETAINED", out)
        self.assertEqual(registry, [])

    def test_keep_mode_removes_nothing_and_reports_each_root(self) -> None:
        rmtree, out, registry = self._run_cleanup({"AASM_DOCVERIFY_KEEP_HOMES": "1"})
        rmtree.assert_not_called()
        for home in FAKE_HOMES:
            self.assertIn(f"RETAINED throwaway HOME: {home}", out)
        self.assertEqual(registry, [], "retained roots must still be unregistered")

    def test_only_the_exact_value_one_enables_keep_mode(self) -> None:
        for value in ("0", "", "true", "yes"):
            with self.subTest(value=value):
                rmtree, out, _ = self._run_cleanup({"AASM_DOCVERIFY_KEEP_HOMES": value})
                self.assertEqual(rmtree.call_count, len(FAKE_HOMES))
                self.assertNotIn("RETAINED", out)


if __name__ == "__main__":
    main(verbosity=2)
