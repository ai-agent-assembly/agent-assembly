"""run-b-reuse.py: a Run B record is reusable only while every GUI-path blob is unchanged."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "qa" / "run-b-reuse.py"
REGISTRY = """journeys:
- id: J79
  run_b_gui_path:
  - gui/src/**
  - proto/devint.proto
- id: J80
"""


def git(repo, *a):
    subprocess.run(["/usr/bin/git", "-C", str(repo), *a], check=True, capture_output=True)


def run(*a):
    r = subprocess.run(["python3", str(SCRIPT), *map(str, a)], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


class RunBReuse(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.repo = Path(self._t.name) / "r"
        (self.repo / "gui/src").mkdir(parents=True)
        (self.repo / "proto").mkdir()
        (self.repo / "qa").mkdir()
        (self.repo / "gui/src/a.rs").write_text("a")
        (self.repo / "proto/devint.proto").write_text("p")
        (self.repo / "other.rs").write_text("o")
        (self.repo / "qa/golden-journeys.yaml").write_text(REGISTRY)
        git(self.repo, "init", "-q")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "add", "-A")
        self.commit("base")
        self.rec = Path(self._t.name) / "rec.json"
        self.assertEqual(run("record", "--repo", self.repo, "--rev", "HEAD", "--out", self.rec)[0], 0)

    def tearDown(self):
        self._t.cleanup()

    def commit(self, msg):
        git(self.repo, "add", "-A")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", msg)

    def check(self):
        return run("check", "--repo", self.repo, "--rev", "HEAD", "--record", self.rec)

    def test_unrelated_change_keeps_the_record_valid(self):
        (self.repo / "other.rs").write_text("changed")
        self.commit("unrelated")
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertIn("REUSE_VALID", out)

    def test_changed_added_or_deleted_gui_file_invalidates(self):
        (self.repo / "gui/src/a.rs").write_text("edited")
        self.commit("edit")
        self.assertEqual(self.check()[0], 1)
        git(self.repo, "reset", "-q", "--hard", "HEAD~1")
        self.assertEqual(self.check()[0], 0)
        (self.repo / "gui/src/new.rs").write_text("n")
        self.commit("add")
        self.assertIn("added=['gui/src/new.rs']", self.check()[1])
        git(self.repo, "reset", "-q", "--hard", "HEAD~1")
        (self.repo / "proto/devint.proto").unlink()
        self.commit("delete")
        self.assertIn("deleted=['proto/devint.proto']", self.check()[1])

    def test_missing_record_and_changed_pattern_set_are_not_reusable(self):
        self.assertEqual(run("check", "--repo", self.repo, "--record", self.repo / "nope.json")[0], 1)
        (self.repo / "qa/golden-journeys.yaml").write_text(REGISTRY.replace("  - proto/devint.proto\n", "  - other.rs\n"))
        self.commit("pattern change")
        self.assertIn("run_b_gui_path set changed", self.check()[1])

    def test_a_pattern_matching_nothing_is_refused_not_treated_as_empty(self):
        (self.repo / "qa/golden-journeys.yaml").write_text(REGISTRY.replace("proto/devint.proto", "proto/typo.proto"))
        self.commit("typo")
        rc, out = self.check()
        self.assertNotEqual(rc, 0, out)
        rec2 = Path(self._t.name) / "rec2.json"
        rc, out = run("record", "--repo", self.repo, "--rev", "HEAD", "--out", rec2)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("matches no tracked file", out)


if __name__ == "__main__":
    unittest.main()
