#!/usr/bin/env python3
"""Synthetic GitHub results for scripts/qa/release_ci_receipt.py (AAASM-6538, AA12-T01).

A fixture "world" holds check-run pages plus the authenticated run/job join records.
Everything is in memory (the CLI case feeds stdin): no files created or removed,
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

SHA, OTHER = "a" * 40, "b" * 40
BRANCH, EVENTS = "main", frozenset({"push"})
REPO = "ai-agent-assembly/agent-assembly"
CI, IT = "CI Success", "Integration tests (macos-latest)"
CI_PATH, IT_PATH, OTHER_PATH = ".github/workflows/ci.yml", ".github/workflows/integration-tests.yml", ".github/workflows/other.yml"
REQ = [M.RequiredJob(CI, CI_PATH), M.RequiredJob(IT, IT_PATH)]
_ids = [1000]


def nid():
    _ids[0] += 1
    return _ids[0]


class World:
    def __init__(self):
        self.cr, self.jobs, self.runs = [], [], []

    def job(self, name, path, *, status="completed", conclusion="success", started="2026-12-26T10:00:00Z",
            run_id=100, attempt=1, event="push", repo=REPO, sha=SHA, job_sha=None, run_sha=None,
            app="github-actions", workflow_id=None, with_job=True, with_run=True, job_name=None,
            branch=BRANCH, job_status=None, job_conclusion=None, job_keys=True):
        jid = nid()
        self.cr.append({"id": jid, "name": name, "head_sha": sha, "status": status,
                        "conclusion": conclusion if status == "completed" else None,
                        "started_at": started, "app": {"slug": app}})
        if with_job:
            self.jobs.append({"id": jid, "run_id": run_id, "run_attempt": attempt,
                              "name": job_name or name, "head_sha": job_sha or sha}
                             | ({"status": job_status or status,
                                 "conclusion": job_conclusion if job_conclusion is not None else (conclusion if status == "completed" else None)}
                                if job_keys else {}))
        run = {"id": run_id, "run_attempt": attempt, "path": path, "workflow_id": workflow_id,
               "repository": {"full_name": repo}, "head_sha": run_sha or sha, "event": event, "head_branch": branch}
        if with_run and run not in self.runs:
            self.runs.append(run)
        return jid

    def pages(self, per=100, total=None):
        ch = [self.cr[i:i + per] for i in range(0, len(self.cr), per)] or [[]]
        t = len(self.cr) if total is None else total
        return [{"total_count": t, "check_runs": c} for c in ch]

    def prov(self, authenticated=True, inventory_complete=True):
        return {"authenticated": authenticated, "run_inventory_complete": inventory_complete,
                "runs": self.runs, "jobs": self.jobs}

    def bare_run(self, **kw):
        """A workflow-run record with no check row/job for any required job (queued before rows exist)."""
        r = {"id": 200, "run_attempt": 1, "path": CI_PATH, "workflow_id": None, "repository": {"full_name": REPO},
             "head_sha": SHA, "event": "push", "head_branch": BRANCH, "status": "queued"}
        r.update(kw)
        self.runs.append(r)

    def decide(self, required=REQ, sha=SHA, pages=None, prov=None, **kw):
        return M.decide(sha, required, self.pages() if pages is None else pages,
                        self.prov() if prov is None else prov, kw.pop("repo", REPO),
                        kw.pop("branch", BRANCH), kw.pop("allowed_events", EVENTS), **kw)


def green():
    w = World()
    w.job(CI, CI_PATH, run_id=100)
    w.job(IT, IT_PATH, run_id=101)
    return w


class Accepts(TestCase):
    def test_exact_positive_both_jobs_from_their_workflows(self):
        d = green().decide()
        self.assertEqual((d.verdict, d.exit_code), ("accept", 0), d.reasons)

    def test_pinned_numeric_workflow_id_matches(self):
        w = World()
        w.job(CI, CI_PATH, workflow_id=555)
        d = w.decide(required=[M.RequiredJob(CI, CI_PATH, 555)])
        self.assertEqual(d.verdict, "accept", d.reasons)

    def test_later_attempt_success_supersedes_earlier_failure(self):
        w = World()
        w.job(CI, CI_PATH, conclusion="failure", attempt=1)
        w.job(CI, CI_PATH, attempt=2)
        self.assertEqual(w.decide(required=[REQ[0]]).verdict, "accept")

    def test_approved_event_scope(self):
        d = green().decide(allowed_events=frozenset({"push", "pull_request"}))
        self.assertEqual(d.verdict, "accept", d.reasons)

    def test_complete_two_page_listing_accepts(self):
        w = World()
        for i in range(100):
            w.job(f"noise-{i}", OTHER_PATH, run_id=900 + i)
        w.job(CI, CI_PATH)
        self.assertEqual(len(w.pages()), 2)
        self.assertEqual(w.decide(required=[REQ[0]]).verdict, "accept")


class WrongWorkflow(TestCase):
    def assertRejected(self, d, needle):
        self.assertEqual((d.verdict, d.exit_code), ("reject", 1), d.reasons)
        self.assertTrue(any(needle in r for r in d.reasons), d.reasons)

    def test_same_name_github_actions_row_from_another_workflow(self):
        w = World()
        w.job(CI, OTHER_PATH)  # green, same name, same app, wrong workflow
        self.assertRejected(w.decide(required=[REQ[0]]), "same-named rows came from")

    def test_wrong_pinned_workflow_id(self):
        w = World()
        w.job(CI, CI_PATH, workflow_id=1)
        self.assertRejected(w.decide(required=[M.RequiredJob(CI, CI_PATH, 2)]), "missing from workflow")

    def test_other_workflow_does_not_satisfy_when_real_one_failed(self):
        w = World()
        w.job(CI, CI_PATH, conclusion="failure", run_id=100)
        w.job(CI, OTHER_PATH, run_id=200)
        self.assertRejected(w.decide(required=[REQ[0]]), "failure")

    def test_event_outside_approved_scope(self):
        w = World()
        w.job(CI, CI_PATH, event="workflow_dispatch")
        self.assertRejected(w.decide(required=[REQ[0]], allowed_events=frozenset({"push"})), "outside approved events")

    def test_wrong_repository(self):
        w = World()
        w.job(CI, CI_PATH, repo="someone/fork")
        self.assertRejected(w.decide(required=[REQ[0]]), "repository")


class Provenance(TestCase):
    def assertRejected(self, d, needle):
        self.assertEqual(d.verdict, "reject", d.reasons)
        self.assertTrue(any(needle in r for r in d.reasons), d.reasons)

    def test_not_authenticated(self):
        w = green()
        self.assertRejected(w.decide(prov=w.prov(authenticated=False)), "authenticated")

    def test_no_provenance_at_all(self):
        self.assertRejected(green().decide(prov={}), "authenticated")

    def test_missing_job_record(self):
        w = World()
        w.job(CI, CI_PATH, with_job=False)
        self.assertRejected(w.decide(required=[REQ[0]]), "provenance missing")

    def test_missing_run_record(self):
        w = World()
        w.job(CI, CI_PATH, with_run=False)
        self.assertRejected(w.decide(required=[REQ[0]]), "provenance missing")

    def test_unproven_newer_same_name_row_rejects_even_with_trusted_green(self):
        w = World()
        w.job(CI, CI_PATH, run_id=100)
        w.job(CI, CI_PATH, run_id=300, with_job=False)
        self.assertRejected(w.decide(required=[REQ[0]]), "provenance missing")

    def test_conflicting_duplicate_job_records_are_ambiguous(self):
        w = World()
        w.job(CI, CI_PATH)
        w.jobs.append({**w.jobs[0], "run_id": 999})
        self.assertRejected(w.decide(required=[REQ[0]]), "ambiguous provenance")

    def test_job_head_sha_disagrees(self):
        w = World()
        w.job(CI, CI_PATH, job_sha=OTHER)
        self.assertRejected(w.decide(required=[REQ[0]]), "job head_sha")

    def test_run_head_sha_disagrees(self):
        w = World()
        w.job(CI, CI_PATH, run_sha=OTHER)
        self.assertRejected(w.decide(required=[REQ[0]]), "run head_sha")

    def test_job_name_disagrees(self):
        w = World()
        w.job(CI, CI_PATH, job_name="something else")
        self.assertRejected(w.decide(required=[REQ[0]]), "job name")


class BranchAndJobState(TestCase):
    def assertRejected(self, d, needle):
        self.assertEqual(d.verdict, "reject", d.reasons)
        self.assertTrue(any(needle in r for r in d.reasons), d.reasons)

    def test_same_sha_push_on_a_non_main_ref_is_insufficient(self):
        w = World()
        w.job(CI, CI_PATH, branch="feature/x")  # otherwise identical green push on the candidate SHA
        self.assertRejected(w.decide(required=[REQ[0]]), "is not 'main'")

    def test_feature_branch_run_does_not_rescue_a_failed_main_run(self):
        w = World()
        w.job(CI, CI_PATH, run_id=100, conclusion="failure")
        w.job(CI, CI_PATH, run_id=200, branch="feature/x")
        self.assertRejected(w.decide(required=[REQ[0]]), "failure")

    def test_main_run_is_accepted_beside_a_feature_branch_run(self):
        w = World()
        w.job(CI, CI_PATH, run_id=100)
        w.job(CI, CI_PATH, run_id=200, branch="feature/x", conclusion="failure")
        self.assertEqual(w.decide(required=[REQ[0]]).verdict, "accept")

    def test_run_without_head_branch_is_unproven(self):
        w = World()
        w.job(CI, CI_PATH)
        del w.runs[0]["head_branch"]
        self.assertRejected(w.decide(required=[REQ[0]]), "provenance missing")

    def test_explicit_allowed_event_is_required(self):
        w = green()
        self.assertRejected(w.decide(allowed_events=frozenset()), "explicit allowed event")
        self.assertRejected(w.decide(branch=""), "expected branch")

    def test_green_check_run_with_failed_job_is_unverified(self):
        w = World()
        w.job(CI, CI_PATH, conclusion="success", job_conclusion="failure")
        self.assertRejected(w.decide(required=[REQ[0]]), "job conclusion")

    def test_failed_check_run_with_green_job_is_unverified(self):
        w = World()
        w.job(CI, CI_PATH, conclusion="failure", job_conclusion="success")
        self.assertRejected(w.decide(required=[REQ[0]]), "job conclusion")

    def test_completed_check_run_with_in_progress_job_is_unverified(self):
        w = World()
        w.job(CI, CI_PATH, job_status="in_progress", job_conclusion=None)
        d = w.decide(required=[REQ[0]])
        self.assertRejected(d, "job status")

    def test_job_without_status_or_conclusion_is_unproven(self):
        w = World()
        w.job(CI, CI_PATH, job_keys=False)
        self.assertRejected(w.decide(required=[REQ[0]]), "provenance missing")

    def test_both_records_queued_stays_pending(self):
        w = World()
        w.job(CI, CI_PATH, attempt=1, started="2026-12-26T09:00:00Z")
        w.job(CI, CI_PATH, attempt=2, status="queued", started=None)  # job record also queued/null
        d = w.decide(required=[REQ[0]])
        self.assertEqual((d.verdict, d.exit_code), ("pending", 2), d.reasons)


class DuplicateCheckRuns(TestCase):
    """Same check-run id on more than one page (AAASM-6538 AA12-T01)."""

    def _two_pages(self, first, second, total):
        return [{"total_count": total, "check_runs": [first]}, {"total_count": total, "check_runs": [second]}]

    def _w(self):
        w = World()
        w.job(CI, CI_PATH)
        return w

    def test_identical_duplicate_across_pages_collapses_and_accepts(self):
        w = self._w()
        row = w.cr[0]
        d = w.decide(required=[REQ[0]], pages=self._two_pages(row, dict(row), total=1))
        self.assertEqual(d.verdict, "accept", d.reasons)

    def test_identical_duplicate_counted_twice_in_total_stays_fail_closed(self):
        w = self._w()
        row = w.cr[0]
        d = w.decide(required=[REQ[0]], pages=self._two_pages(row, dict(row), total=2))
        self.assertEqual(d.verdict, "reject", d.reasons)
        self.assertTrue(any("truncated" in r for r in d.reasons), d.reasons)

    def test_conflicting_duplicates_reject_in_both_orders(self):
        w = self._w()
        good = w.cr[0]
        variants = {
            "result": {**good, "conclusion": "failure"},
            "status": {**good, "status": "in_progress", "conclusion": None},
            "identity-name": {**good, "name": "Other job"},
            "identity-sha": {**good, "head_sha": OTHER},
            "identity-app": {**good, "app": {"slug": "someone-else"}},
        }
        for label, bad in variants.items():
            for order, (first, second) in {"good-first": (good, bad), "bad-first": (bad, good)}.items():
                with self.subTest(f"{label}/{order}"):
                    d = w.decide(required=[REQ[0]], pages=self._two_pages(first, second, total=1))
                    self.assertEqual((d.verdict, d.exit_code), ("reject", 1), d.reasons)
                    self.assertTrue(any("conflicting duplicate check run" in r for r in d.reasons), d.reasons)

    def test_conflicting_duplicate_on_the_same_page_rejects(self):
        w = self._w()
        good = w.cr[0]
        pages = [{"total_count": 1, "check_runs": [good, {**good, "conclusion": "failure"}]}]
        d = w.decide(required=[REQ[0]], pages=pages)
        self.assertTrue(any("conflicting duplicate check run" in r for r in d.reasons), d.reasons)


class MalformedReceipts(TestCase):
    """Malformed input must produce a structured reject, never a traceback (AAASM-6538, #2991 review)."""

    def _w(self):
        w = World()
        w.job(CI, CI_PATH)
        return w

    def _reject(self, d, needle):
        self.assertEqual((d.verdict, d.exit_code), ("reject", 1), d.reasons)
        self.assertTrue(any(needle in r for r in d.reasons), d.reasons)

    def test_bad_total_count_values(self):
        for label, bad in {"bool-true": True, "bool-false": False, "negative": -1, "string": "1", "float": 1.0, "none": None}.items():
            with self.subTest(label):
                w = self._w()
                pages = w.pages()
                pages[0]["total_count"] = bad
                self._reject(w.decide(required=[REQ[0]], pages=pages), "total_count")

    def test_total_count_must_equal_unique_rows_exactly(self):
        w = self._w()
        self._reject(w.decide(required=[REQ[0]], pages=w.pages(total=0)), "larger than its total_count")
        self._reject(w.decide(required=[REQ[0]], pages=w.pages(total=2)), "truncated")

    def test_page_count_drift_is_a_mixed_snapshot_not_the_maximum(self):
        w = World()
        for i in range(100):
            w.job(f"noise-{i}", OTHER_PATH, run_id=900 + i)
        w.job(CI, CI_PATH)
        p1, p2 = w.pages()
        # Unique rows are 101. Page 1 claims 101, page 2 claims 150 or 100: neither may pass via max().
        for bad in (150, 100):
            with self.subTest(bad):
                self._reject(w.decide(required=[REQ[0]], pages=[p1, {**p2, "total_count": bad}]), "mixed snapshots")

    def test_malformed_app_shapes(self):
        for label, bad in {"list": ["github-actions"], "string": "github-actions", "int": 7}.items():
            with self.subTest(label):
                w = self._w()
                w.cr[0]["app"] = bad
                self._reject(w.decide(required=[REQ[0]]), "malformed app")

    def test_malformed_repository_shapes(self):
        for label, bad in {"list": ["x/y"], "string": "ai-agent-assembly/agent-assembly", "full_name-int": {"full_name": 5}}.items():
            with self.subTest(label):
                w = self._w()
                w.runs[0]["repository"] = bad
                self._reject(w.decide(required=[REQ[0]]), "malformed repository")

    def test_invalid_run_and_attempt_association_ids(self):
        for field in ("run_id", "run_attempt"):
            for label, bad in {"list": [1], "dict": {"a": 1}, "bool": True, "string": "1", "none": None}.items():
                with self.subTest(f"{field}/{label}"):
                    w = self._w()
                    w.jobs[0][field] = bad
                    self._reject(w.decide(required=[REQ[0]]), "invalid run/attempt association ids")

    def test_cli_reports_malformed_receipt_as_json_not_traceback(self):
        w = self._w()
        w.jobs[0]["run_id"] = [1]
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/qa/release_ci_receipt.py"), "--sha", SHA, "--repo", REPO,
                            "--branch", BRANCH, "--event", "push", "--require", f"{CI}::{CI_PATH}"],
                           input=json.dumps({"pages": w.pages(), "provenance": w.prov()}), capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(json.loads(r.stdout)["verdict"], "reject")


class NewerRunWithoutRow(TestCase):
    """Newest evidence can be a run/attempt that has no check row yet (AAASM-6538, #2991 recheck)."""

    def _w(self):
        w = green()
        return w

    def test_newer_run_without_a_row_is_pending_not_accept(self):
        w = self._w()
        w.bare_run(id=200)
        d = w.decide()
        self.assertEqual((d.verdict, d.exit_code), ("pending", 2), d.reasons)
        self.assertTrue(any("newer run 200" in r for r in d.reasons), d.reasons)

    def test_newer_attempt_without_a_row_is_pending_not_accept(self):
        w = self._w()
        w.bare_run(id=100, run_attempt=2)
        d = w.decide()
        self.assertEqual((d.verdict, d.exit_code), ("pending", 2), d.reasons)
        self.assertTrue(any("attempt 2" in r for r in d.reasons), d.reasons)

    def test_newer_run_that_completed_without_the_job_rejects(self):
        w = self._w()
        w.bare_run(id=200, status="completed")
        d = w.decide()
        self.assertEqual((d.verdict, d.exit_code), ("reject", 1), d.reasons)
        self.assertTrue(any("completed with no row" in r for r in d.reasons), d.reasons)

    def test_pinned_workflow_id_applies_to_the_newer_run(self):
        w = World()
        w.job(CI, CI_PATH, workflow_id=555)
        w.bare_run(id=200, workflow_id=555)
        self.assertEqual(w.decide(required=[M.RequiredJob(CI, CI_PATH, 555)]).verdict, "pending")
        w2 = World()
        w2.job(CI, CI_PATH, workflow_id=555)
        w2.bare_run(id=200, workflow_id=999)  # a different workflow id: unrelated
        self.assertEqual(w2.decide(required=[M.RequiredJob(CI, CI_PATH, 555)]).verdict, "accept")

    def test_unrelated_newer_runs_do_not_affect_an_older_green(self):
        for label, kw in {
            "other-branch": {"head_branch": "feature/x"},
            "other-workflow": {"path": OTHER_PATH},
            "other-sha": {"head_sha": OTHER},
            "other-event": {"event": "workflow_dispatch"},
            "other-repo": {"repository": {"full_name": "someone/fork"}},
        }.items():
            with self.subTest(label):
                w = self._w()
                w.bare_run(id=200, **kw)
                self.assertEqual(w.decide().verdict, "accept")

    def test_older_runs_without_a_row_are_ignored(self):
        w = self._w()
        w.bare_run(id=50)
        self.assertEqual(w.decide().verdict, "accept")

    def test_run_inventory_coverage_must_be_declared(self):
        w = self._w()
        for label, prov in {"false": w.prov(inventory_complete=False),
                            "absent": {k: v for k, v in w.prov().items() if k != "run_inventory_complete"}}.items():
            with self.subTest(label):
                d = w.decide(prov=prov)
                self.assertEqual(d.verdict, "reject", d.reasons)
                self.assertTrue(any("run inventory" in r for r in d.reasons), d.reasons)


class TypedJsonShapes(TestCase):
    """Consumed JSON fields must be typed before set lookups (AAASM-6538, #2991 recheck 8079551169)."""

    BAD = {"list": ["push"], "dict": {"a": 1}, "int": 5, "bool": True}

    def _reject(self, d, needle):
        self.assertEqual((d.verdict, d.exit_code), ("reject", 1), d.reasons)
        self.assertTrue(any(needle in r for r in d.reasons), d.reasons)

    def test_joined_run_event_must_be_a_nonempty_string(self):
        for label, bad in {**self.BAD, "empty": "", "none": None}.items():
            with self.subTest(label):
                w = green()
                w.runs[0]["event"] = bad
                self._reject(w.decide(), "malformed event")

    def test_inventory_only_run_event_must_be_a_nonempty_string(self):
        for label, bad in {**self.BAD, "empty": "", "none": None}.items():
            with self.subTest(label):
                w = green()
                w.bare_run(id=200, event=bad)
                self._reject(w.decide(), "malformed event")

    def test_unrelated_inventory_run_with_a_bad_event_is_still_structured(self):
        w = green()
        w.bare_run(id=200, head_branch="feature/x", event=["push"])
        self._reject(w.decide(), "malformed event")

    def test_inventory_run_status_must_be_a_string(self):
        w = green()
        w.bare_run(id=200, status=["queued"])
        self._reject(w.decide(), "malformed event or status")

    def test_check_run_conclusion_and_status_shapes(self):
        for label, bad in self.BAD.items():
            for field in ("conclusion", "status"):
                with self.subTest(f"check-{field}-{label}"):
                    w = green()
                    w.cr[0][field] = bad
                    self._reject(w.decide(), "malformed status/conclusion")

    def test_job_conclusion_and_status_shapes(self):
        for label, bad in self.BAD.items():
            for field in ("conclusion", "status"):
                with self.subTest(f"job-{field}-{label}"):
                    w = green()
                    w.jobs[0][field] = bad
                    self._reject(w.decide(), "malformed status/conclusion")

    def test_valid_and_wrong_event_controls_stay_discriminating(self):
        self.assertEqual(green().decide().verdict, "accept")
        w = green()
        w.runs[0]["event"] = "workflow_dispatch"
        self._reject(w.decide(), "outside approved events")
        w = green()
        w.bare_run(id=200, event="workflow_dispatch")  # unrelated event: still ignored
        self.assertEqual(w.decide().verdict, "accept")

    def test_cli_typed_event_is_json_not_traceback(self):
        w = green()
        w.runs[0]["event"] = ["push"]
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/qa/release_ci_receipt.py"), "--sha", SHA, "--repo", REPO,
                            "--branch", BRANCH, "--event", "push", "--require", f"{CI}::{CI_PATH}"],
                           input=json.dumps({"pages": w.pages(), "provenance": w.prov()}), capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)


class AttemptAmbiguityAndHostileInput(TestCase):
    def test_two_rows_for_one_job_in_the_same_attempt_reject(self):
        for first, second in (("success", "failure"), ("failure", "success")):
            with self.subTest(f"{first}-then-{second}"):
                w = World()
                w.job(CI, CI_PATH, run_id=100, attempt=1, conclusion=first)
                w.job(CI, CI_PATH, run_id=100, attempt=1, conclusion=second)
                d = w.decide(required=[REQ[0]])
                self.assertEqual((d.verdict, d.exit_code), ("reject", 1), d.reasons)
                self.assertTrue(any("ambiguous" in r for r in d.reasons), d.reasons)

    def test_one_row_per_attempt_still_orders_normally(self):
        w = World()
        w.job(CI, CI_PATH, run_id=100, attempt=1, conclusion="failure")
        w.job(CI, CI_PATH, run_id=100, attempt=2)
        self.assertEqual(w.decide(required=[REQ[0]]).verdict, "accept")

    def test_deeply_nested_stdin_is_a_structured_reject_not_a_traceback(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/qa/release_ci_receipt.py"), "--sha", SHA, "--repo", REPO,
                            "--branch", BRANCH, "--event", "push", "--require", f"{CI}::{CI_PATH}"],
                           input="[" * 200000, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(json.loads(r.stdout)["verdict"], "reject")


class Ordering(TestCase):
    def test_newer_queued_job_with_null_started_at_is_not_masked_by_older_green(self):
        w = World()
        w.job(CI, CI_PATH, attempt=1, started="2026-12-26T09:00:00Z")
        w.job(CI, CI_PATH, attempt=2, status="queued", started=None)
        d = w.decide(required=[REQ[0]])
        self.assertEqual((d.verdict, d.exit_code), ("pending", 2), d.reasons)

    def test_newer_run_failure_beats_older_run_success(self):
        w = World()
        w.job(CI, CI_PATH, run_id=100)
        w.job(CI, CI_PATH, run_id=200, conclusion="failure", started=None)
        self.assertEqual(w.decide(required=[REQ[0]]).verdict, "reject")

    def test_failure_beats_pending_sibling(self):
        w = World()
        w.job(CI, CI_PATH, conclusion="failure")
        w.job(IT, IT_PATH, run_id=101, status="queued", started=None)
        self.assertEqual(w.decide().verdict, "reject")


class Basics(TestCase):
    def assertRejected(self, d, needle):
        self.assertEqual(d.verdict, "reject", d.reasons)
        self.assertTrue(any(needle in r for r in d.reasons), d.reasons)

    def test_wrong_sha(self):
        w = World()
        w.job(CI, CI_PATH, sha=OTHER)
        self.assertRejected(w.decide(required=[REQ[0]]), "wrong commit")

    def test_non_success_conclusions(self):
        for c in ("skipped", "neutral", "cancelled", "stale", "timed_out", "action_required", "failure"):
            with self.subTest(c):
                w = World()
                w.job(CI, CI_PATH, conclusion=c)
                self.assertRejected(w.decide(required=[REQ[0]]), c)

    def test_unknown_conclusion(self):
        w = World()
        w.job(CI, CI_PATH, conclusion="weird")
        self.assertRejected(w.decide(required=[REQ[0]]), "unknown conclusion")

    def test_missing_required_job(self):
        w = World()
        w.job(CI, CI_PATH)
        self.assertRejected(w.decide(), "missing from workflow")

    def test_other_app_same_name(self):
        w = World()
        w.job(CI, CI_PATH, app="status-bot")
        self.assertRejected(w.decide(required=[REQ[0]]), "missing from workflow")

    def test_truncated_pagination(self):
        w = World()
        w.job(CI, CI_PATH)
        self.assertRejected(w.decide(required=[REQ[0]], pages=w.pages(total=150)), "truncated")

    def test_failure_found_only_on_a_later_page(self):
        w = World()
        for i in range(99):
            w.job(f"noise-{i}", OTHER_PATH, run_id=900 + i)
        w.job(CI, CI_PATH, run_id=100)
        w.job(CI, CI_PATH, run_id=200, conclusion="failure")  # lands on page 2
        pages = w.pages()
        self.assertEqual(len(pages), 2)
        self.assertRejected(w.decide(required=[REQ[0]], pages=pages[:1], ), "truncated")
        self.assertRejected(w.decide(required=[REQ[0]], pages=pages), "failure")

    def test_page_bound_exceeded(self):
        w = green()
        self.assertRejected(w.decide(pages=w.pages() * 3, max_pages=2), "truncated")

    def test_malformed_and_vacuous(self):
        w = green()
        self.assertRejected(w.decide(pages=[{"check_runs": []}]), "total_count")
        self.assertRejected(M.decide(SHA, [], w.pages(), w.prov(), REPO, BRANCH, EVENTS), "vacuous")
        self.assertRejected(M.decide("", REQ, w.pages(), w.prov(), REPO, BRANCH, EVENTS), "no commit SHA")


class Cli(TestCase):
    ARGS = ["--sha", SHA, "--repo", REPO, "--branch", BRANCH, "--event", "push",
            "--require", f"{CI}::{CI_PATH}", "--require", f"{IT}::{IT_PATH}"]

    def _go(self, w, *extra):
        return subprocess.run([sys.executable, "-I", str(ROOT / "scripts/qa/release_ci_receipt.py"), *self.ARGS, *extra],
                              input=json.dumps({"pages": w.pages(), "provenance": w.prov()}),
                              capture_output=True, text=True, timeout=30)

    def test_exit_codes_through_the_entrypoint(self):
        self.assertEqual(self._go(green()).returncode, 0)
        w = World(); w.job(CI, OTHER_PATH); w.job(IT, IT_PATH, run_id=101)
        self.assertEqual(self._go(w).returncode, 1)
        w = World(); w.job(CI, CI_PATH); w.job(IT, IT_PATH, run_id=101, status="queued", started=None)
        self.assertEqual(self._go(w).returncode, 2)

    def test_bad_input_rejects(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/qa/release_ci_receipt.py"), *self.ARGS],
                           input="not json", capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    main(verbosity=2)
