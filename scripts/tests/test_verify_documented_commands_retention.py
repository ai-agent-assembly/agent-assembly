#!/usr/bin/env python3
"""AASM_DOCVERIFY_KEEP_HOMES opts out of removing the throwaway HOME roots
(AAASM-6175); the default still removes them.

Run: python3 -I scripts/tests/test_verify_documented_commands_retention.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import shutil
import sys
from pathlib import Path
from unittest import TestCase, main, mock

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("vdc_keep", ROOT / "scripts/qa/verify-documented-commands.py")
V = importlib.util.module_from_spec(_spec)
sys.modules["vdc_keep"] = V
_spec.loader.exec_module(V)


class KeepHomesTests(TestCase):
    def _make_home(self) -> str:
        home = V._new_home("retention-test")
        # Whatever the mode under test does, this test removes its own directory afterwards.
        self.addCleanup(shutil.rmtree, home, True)
        return home

    def test_default_removes_the_registered_homes(self) -> None:
        home = self._make_home()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AASM_DOCVERIFY_KEEP_HOMES", None)
            V._cleanup_homes()
        self.assertFalse(Path(home).exists())
        self.assertEqual(V._THROWAWAY_HOMES, [])

    def test_keep_mode_retains_the_homes_and_reports_them(self) -> None:
        home = self._make_home()
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"AASM_DOCVERIFY_KEEP_HOMES": "1"}), contextlib.redirect_stdout(out):
            V._cleanup_homes()
        self.assertTrue(Path(home).is_dir(), "keep mode removed a throwaway HOME")
        self.assertIn(f"RETAINED throwaway HOME: {home}", out.getvalue())
        self.assertEqual(V._THROWAWAY_HOMES, [], "retained roots must still be unregistered")

    def test_only_the_exact_value_one_enables_keep_mode(self) -> None:
        for value in ("0", "", "true", "yes"):
            with self.subTest(value=value):
                home = self._make_home()
                with mock.patch.dict(os.environ, {"AASM_DOCVERIFY_KEEP_HOMES": value}):
                    V._cleanup_homes()
                self.assertFalse(Path(home).exists())


if __name__ == "__main__":
    main(verbosity=2)
