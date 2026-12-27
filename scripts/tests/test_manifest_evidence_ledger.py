"""AAASM-6550 offline controls for scripts/qa/manifest_evidence_ledger.py (temp git repos, no network).

Positive: statuses come from git objects at the named revision. Failure controls: an unavailable
evidence_tree or revision fails CLOSED (exit 2, no output) instead of reading as an empty diff, and
dirty/untracked worktree state cannot change a result labelled with a SHA.
"""
import importlib.util
import itertools
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

import yaml

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ledger", HERE.parent / "qa" / "manifest_evidence_ledger.py")
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)


# Fixtures are NEVER deleted by this file (review of 79db6c8dd): one unique retained root per process,
# a unique directory per test, and tearDown moves the fixture aside instead of removing it. Outputs get
# unique names rather than being removed and rewritten. The OS reclaims the temp area; a failing run
# keeps its evidence.
ROOT = pathlib.Path(tempfile.mkdtemp(prefix="manifest-ledger-tests-"))
_OUT = itertools.count()


def new_fixture_root() -> pathlib.Path:
    return pathlib.Path(tempfile.mkdtemp(dir=ROOT, prefix="t-"))


def retain(repo: pathlib.Path) -> None:
    os.rename(repo, repo.with_name(repo.name + "-retained"))


def sh(repo, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def row(rid, evidence):
    return {"id": rid, "capability": rid, "coverage": "evaluated", "evidence_runs_on_main": "standing", "evidence": evidence}


class LedgerControls(unittest.TestCase):
    def setUp(self):
        self.repo = new_fixture_root()
        sh(self.repo, "init", "-q")
        (self.repo / "a.rs").write_text("fn t_one() {}\n")
        (self.repo / "b.rs").write_text("fn t_two() {}\n")
        sh(self.repo, "add", "."); sh(self.repo, "commit", "-qm", "c0")
        self.tree = sh(self.repo, "rev-parse", "HEAD^{tree}")
        (self.repo / "a.rs").write_text("fn t_one() { /* changed */ }\n")
        self.write_manifest(self.tree)
        sh(self.repo, "add", "."); sh(self.repo, "commit", "-qm", "c1")
        self.head = sh(self.repo, "rev-parse", "HEAD")

    def tearDown(self):
        retain(self.repo)

    def write_manifest(self, tree, rows=None):
        rows = rows or [
            row("CH", [{"kind": "test", "path": "a.rs:1-3", "test": "t_one"}]),
            row("OK", [{"kind": "test", "path": "b.rs", "test": "t_two"}]),
            row("GAP", [{"kind": "gap", "reason": "nothing proves this"}]),
            row("MISS", [{"kind": "test", "path": "gone.rs"}]),
            row("NAME", [{"kind": "test", "path": "b.rs", "test": "t_absent"}]),
            row("UNTR", [{"kind": "test", "path": "untracked.rs"}]),
        ]
        (self.repo / "governance").mkdir(exist_ok=True)
        (self.repo / "governance" / "capability-manifest.yaml").write_text(
            yaml.safe_dump({"meta": {"evidence_tree": tree, "evidence_date": "2026-08-06"}, "capabilities": rows}))

    def run_ledger(self, *extra):
        out = self.repo / f"out-{next(_OUT)}.json"
        code = ledger.main(["--repo", str(self.repo), "--json", str(out), *extra])
        return code, (json.loads(out.read_text()) if out.exists() else None)

    def statuses(self, data):
        return {r["id"]: r["status"] for r in data["ledger"]}

    def test_positive_statuses_from_git_objects(self):
        code, data = self.run_ledger("--rev", self.head)
        self.assertEqual(code, 0)
        self.assertEqual(data["source_sha"], self.head)
        self.assertEqual(self.statuses(data), {"CH": "CHANGED_SINCE_TREE", "OK": "STATIC_OK_NOT_RERUN", "GAP": "GAP_ONLY",
                                                "MISS": "REF_MISSING", "NAME": "REF_MISSING", "UNTR": "REF_MISSING"})
        self.assertEqual(data["ledger"][2]["gaps"][0]["text"], "nothing proves this")  # gaps preserved verbatim

    def test_unavailable_evidence_tree_fails_closed(self):
        bad = "0" * 40
        self.write_manifest(bad); sh(self.repo, "commit", "-qam", "bad tree")
        code, data = self.run_ledger()
        self.assertEqual(code, 2)
        self.assertIsNone(data)  # no ledger, not an "everything unchanged" ledger

    def test_unresolvable_revision_fails_closed(self):
        code, data = self.run_ledger("--rev", "does-not-exist")
        self.assertEqual(code, 2)
        self.assertIsNone(data)

    def test_rev_without_manifest_blob_fails_closed(self):
        first = sh(self.repo, "rev-list", "--max-parents=0", "HEAD")
        code, data = self.run_ledger("--rev", first)
        self.assertEqual(code, 2)
        self.assertIsNone(data)

    def test_dirty_worktree_cannot_change_a_sha_labelled_result(self):
        clean = self.run_ledger("--rev", self.head)[1]
        os.rename(self.repo / "b.rs", self.repo / "b.rs.moved")        # tracked file moved out of the worktree (not deleted)
        (self.repo / "a.rs").write_text("garbage\n")                     # tracked file modified, uncommitted
        (self.repo / "untracked.rs").write_text("fn x() {}\n")           # untracked file now exists on disk
        dirty = self.run_ledger("--rev", self.head)[1]
        self.assertEqual(self.statuses(dirty), self.statuses(clean))
        self.assertEqual(dirty["source_sha"], self.head)


class RowOverride(unittest.TestCase):
    """The schema permits a per-row evidence_tree and the validator honours it; so must the ledger."""

    def setUp(self):
        self.repo = new_fixture_root()
        sh(self.repo, "init", "-q")
        (self.repo / "a.rs").write_text("a0\n"); (self.repo / "b.rs").write_text("b0\n")
        sh(self.repo, "add", "."); sh(self.repo, "commit", "-qm", "c0")
        self.meta = sh(self.repo, "rev-parse", "HEAD^{tree}")
        (self.repo / "a.rs").write_text("a1\n"); (self.repo / "b.rs").write_text("b1\n")
        sh(self.repo, "commit", "-qam", "c1")
        self.override = sh(self.repo, "rev-parse", "HEAD")           # commit-ish, as the schema allows
        (self.repo / "a.rs").write_text("a0\n")                      # a reverts to its META content; b stays at c1
        sh(self.repo, "commit", "-qam", "c2")
        self.head = sh(self.repo, "rev-parse", "HEAD")

    def tearDown(self):
        retain(self.repo)

    def manifest(self, rows, tree=None):
        (self.repo / "governance").mkdir(exist_ok=True)
        (self.repo / "governance" / "capability-manifest.yaml").write_text(
            yaml.safe_dump({"meta": {"evidence_tree": tree or self.meta, "evidence_date": "2026-08-06"}, "capabilities": rows}))
        sh(self.repo, "add", "."); sh(self.repo, "commit", "-qm", "manifest")
        return sh(self.repo, "rev-parse", "HEAD")

    def run_ledger(self, rev):
        out = self.repo / f"out-{next(_OUT)}.json"
        code = ledger.main(["--repo", str(self.repo), "--rev", rev, "--json", str(out)])
        return code, (json.loads(out.read_text()) if out.exists() else None)

    def rows(self, data):
        return {r["id"]: r for r in data["ledger"]}

    def test_override_classification_is_against_the_rows_own_tree(self):
        rev = self.manifest([
            row("OA", [{"kind": "test", "path": "a.rs"}]) | {"evidence_tree": self.override, "evidence_date": "2026-10-18"},
            row("OB", [{"kind": "test", "path": "b.rs"}]) | {"evidence_tree": self.override},
        ])
        code, data = self.run_ledger(rev)
        self.assertEqual(code, 0)
        r = self.rows(data)
        # vs the override: a differs (it reverted to meta content), b is identical. Against META it is exactly backwards.
        self.assertEqual(r["OA"]["status"], "CHANGED_SINCE_TREE")
        self.assertEqual(r["OB"]["status"], "STATIC_OK_NOT_RERUN")
        self.assertEqual(r["OA"]["effective_tree_source"], "row")
        self.assertEqual(r["OA"]["effective_tree"], sh(self.repo, "rev-parse", f"{self.override}^{{tree}}"))
        self.assertEqual(r["OA"]["effective_date"], "2026-10-18")
        self.assertEqual(r["OB"]["effective_date"], "2026-08-06")  # no row date: the meta date, stated

    def test_ordinary_fallback_uses_meta_tree(self):
        rev = self.manifest([row("FA", [{"kind": "test", "path": "a.rs"}]), row("FB", [{"kind": "test", "path": "b.rs"}])])
        code, data = self.run_ledger(rev)
        r = self.rows(data)
        self.assertEqual((code, r["FA"]["status"], r["FB"]["status"]), (0, "STATIC_OK_NOT_RERUN", "CHANGED_SINCE_TREE"))
        self.assertEqual({x["effective_tree_source"] for x in r.values()}, {"meta"})
        self.assertEqual(r["FA"]["effective_tree"], self.meta)

    def test_absent_override_object_fails_closed(self):
        rev = self.manifest([row("X", [{"kind": "test", "path": "a.rs"}]) | {"evidence_tree": "0" * 40}])
        code, data = self.run_ledger(rev)
        self.assertEqual(code, 2)
        self.assertIsNone(data)

    def test_non_string_override_fails_closed(self):
        rev = self.manifest([row("X", [{"kind": "test", "path": "a.rs"}]) | {"evidence_tree": None}])
        code, data = self.run_ledger(rev)
        self.assertEqual(code, 2)
        self.assertIsNone(data)

    def test_changed_paths_deduplicated_but_every_citation_and_gap_kept(self):
        rev = self.manifest([row("D", [
            {"kind": "test", "path": "b.rs", "test": None}, {"kind": "test", "path": "b.rs:1-3"}, {"kind": "test", "path": "b.rs:5"},
            {"kind": "gap", "reason": "kept"},
        ])])
        code, data = self.run_ledger(rev)
        d = self.rows(data)["D"]
        self.assertEqual(d["changed_paths"], ["b.rs"])
        self.assertEqual(len(d["refs"]), 3)
        self.assertEqual(d["gaps"][0]["text"], "kept")


if __name__ == "__main__":
    unittest.main()
