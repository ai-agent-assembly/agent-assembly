#!/usr/bin/env python3
"""Synthetic GitHub check-runs fixtures for scripts/qa/release_ci_receipt.py (AAASM-6538, AA12-T01).

Everything is in memory (the CLI case feeds stdin): no files are created or removed,
no network, no process signalled.

Run: python3 -I scripts/tests/test_release_ci_receipt.py
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("rcr", ROOT / "scripts/qa/release_ci_receipt.py")
M = importlib.util.module_from_spec(_spec)
sys.modules["rcr"] = M
_spec.loader.exec_module(M)

SHA = "a" * 40
OTHER = "b" * 40
CI = "CI Success"
IT = "Integration tests (ubuntu-latest)"
_n = [0]


def run(name, status="completed", conclusion="success", sha=SHA, app="github-actions", started="2026-12-26T10:00:00Z", rid=None):
    _n[0] += 1
    return {"id": rid or _n[0], "name": name, "head_sha": sha, "status": status,
            "conclusion": conclusion if status == "completed" else None,
            "started_at": started, "app": {"slug": app}}


def page(runs, total=None):
    return {"total_count": len(runs) if total is None else total, "check_runs": runs}


def green():
    return [page([run(CI), run(IT)])]


def verdict(pages, required=(CI, IT), sha=SHA):
    return M.decide(sha, list(required), pages)


class Accepts(TestCase):
    def test_green_success_for_both_required_jobs(self):
        d = verdict(green())
        self.assertEqual((d.verdict, d.exit_code), ("accept", 0), d.reasons)

    def test_later_success_supersedes_earlier_failure(self):
        pages = [page([run(CI, conclusion="failure", started="2026-12-26T09:00:00Z"),
                       run(CI, started="2026-12-26T11:00:00Z"), run(IT)])]
        self.assertEqual(verdict(pages).verdict, "accept")

    def test_complete_two_page_listing_with_noise_accepts(self):
        noise = [run(f"job-{i}") for i in range(100)]
        pages = [page(noise, total=102), page([run(CI), run(IT)], total=102)]
        self.assertEqual(verdict(pages).verdict, "accept")


class Rejects(TestCase):
    def assertRejected(self, d, needle):
        self.assertEqual((d.verdict, d.exit_code), ("reject", 1), d.reasons)
        self.assertTrue(any(needle in r for r in d.reasons), d.reasons)

    def test_wrong_sha(self):
        self.assertRejected(verdict([page([run(CI, sha=OTHER), run(IT, sha=OTHER)])]), "wrong commit")

    def test_one_wrong_sha_row_poisons_the_listing(self):
        self.assertRejected(verdict([page([run(CI), run(IT), run("x", sha=OTHER)])]), "wrong commit")

    def test_same_name_from_a_different_app(self):
        d = verdict([page([run(CI, app="some-status-bot"), run(IT)])])
        self.assertRejected(d, "only reported by app")

    def test_latest_failure_after_earlier_success(self):
        pages = [page([run(CI), run(IT, started="2026-12-26T09:00:00Z"),
                       run(IT, conclusion="failure", started="2026-12-26T11:00:00Z")])]
        self.assertRejected(verdict(pages), "failure")

    def test_latest_skipped_is_not_a_success(self):
        self.assertRejected(verdict([page([run(CI, conclusion="skipped"), run(IT)])]), "skipped")

    def test_neutral_cancelled_stale_are_not_success(self):
        for c in ("neutral", "cancelled", "stale", "timed_out", "action_required"):
            with self.subTest(c):
                self.assertRejected(verdict([page([run(CI, conclusion=c), run(IT)])]), c)

    def test_unknown_conclusion(self):
        self.assertRejected(verdict([page([run(CI, conclusion="weird"), run(IT)])]), "unknown conclusion")

    def test_missing_required_job(self):
        self.assertRejected(verdict([page([run(CI)])]), "missing")

    def test_truncated_pagination(self):
        # total_count says 150 but only the first 100-row page was supplied.
        pages = [page([run(f"job-{i}") for i in range(99)] + [run(CI)], total=150)]
        self.assertRejected(verdict(pages, required=(CI,)), "truncated")

    def test_failure_found_only_on_a_later_page(self):
        p1 = page([run(f"job-{i}") for i in range(98)] + [run(CI), run(IT, started="2026-12-26T09:00:00Z")], total=101)
        p2 = page([run(IT, conclusion="failure", started="2026-12-26T11:00:00Z")], total=101)
        self.assertEqual(verdict([p1]).verdict, "reject")  # page 1 alone: truncated
        self.assertRejected(verdict([p1, p2]), "failure")  # both pages: later-page failure wins

    def test_page_bound_exceeded_is_truncation_not_pass(self):
        pages = [page([run(CI), run(IT)])] * 3
        d = M.decide(SHA, [CI, IT], pages, max_pages=2)
        self.assertRejected(d, "truncated")

    def test_malformed_inputs(self):
        self.assertRejected(M.decide(SHA, [CI], None), "no check-runs pages")
        self.assertRejected(M.decide(SHA, [CI], [{"check_runs": []}]), "total_count")
        self.assertRejected(M.decide(SHA, [CI], [{"total_count": 1}]), "not a check-runs object")
        self.assertRejected(M.decide(SHA, [], green()), "vacuous")
        self.assertRejected(M.decide("", [CI], green()), "no commit SHA")


class Pending(TestCase):
    def test_latest_rerun_in_flight_is_pending_not_masked_by_old_success(self):
        pages = [page([run(CI), run(IT, started="2026-12-26T09:00:00Z"),
                       run(IT, status="in_progress", started="2026-12-26T11:00:00Z")])]
        d = verdict(pages)
        self.assertEqual((d.verdict, d.exit_code), ("pending", 2), d.reasons)

    def test_failure_beats_pending_sibling(self):
        d = verdict([page([run(CI, conclusion="failure"), run(IT, status="queued")])])
        self.assertEqual(d.verdict, "reject")


class Cli(TestCase):
    def _go(self, pages, *extra):
        return subprocess.run([sys.executable, "-I", str(ROOT / "scripts/qa/release_ci_receipt.py"), "--sha", SHA,
                               "--require", CI, "--require", IT, *extra],
                              input=json.dumps(pages), capture_output=True, text=True, timeout=30)

    def test_exit_codes_through_the_entrypoint(self):
        self.assertEqual(self._go(green()).returncode, 0)
        self.assertEqual(self._go([page([run(CI, conclusion="failure"), run(IT)])]).returncode, 1)
        self.assertEqual(self._go([page([run(CI), run(IT, status="queued")])]).returncode, 2)

    def test_non_json_stdin_rejects(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/qa/release_ci_receipt.py"), "--sha", SHA, "--require", CI],
                           input="not json", capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    main(verbosity=2)
