"""AAASM-6550 offline controls for scripts/qa/manifest_evidence_ledger.py (temp git repos, no network).

Positive: statuses come from git objects at the named revision. Failure controls: an unavailable
evidence_tree or revision fails CLOSED (exit 2, no output) instead of reading as an empty diff, and
dirty/untracked worktree state cannot change a result labelled with a SHA.
"""
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import unittest

import yaml

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ledger", HERE.parent / "qa" / "manifest_evidence_ledger.py")
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)


def sh(repo, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def row(rid, evidence):
    return {"id": rid, "capability": rid, "coverage": "evaluated", "evidence_runs_on_main": "standing", "evidence": evidence}


class LedgerControls(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self._tmp.name)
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
        self._tmp.cleanup()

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
        out = self.repo / "out.json"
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
        (self.repo / "b.rs").unlink()                                   # tracked file deleted in worktree
        (self.repo / "a.rs").write_text("garbage\n")                     # tracked file modified, uncommitted
        (self.repo / "untracked.rs").write_text("fn x() {}\n")           # untracked file now exists on disk
        dirty = self.run_ledger("--rev", self.head)[1]
        self.assertEqual(self.statuses(dirty), self.statuses(clean))
        self.assertEqual(dirty["source_sha"], self.head)


if __name__ == "__main__":
    unittest.main()
