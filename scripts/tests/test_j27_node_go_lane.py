"""Self-tests for scripts/qa/j27-node-go-lane.py (AAASM-6469).

No candidate binaries or SDK toolchains are needed: a stub driver stands in for the Node/Go driver so the lane's own
helpers are exercised, including the two properties the lane's verdict rests on: a mutation target that is not found
exactly once is a setup error (a stale mutation must never read as a passing negative control), and the sentinel is
observed by the lane itself rather than taken from the driver's report.

Run: python3 -I scripts/tests/test_j27_node_go_lane.py
"""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

LANE_PATH = Path(__file__).resolve().parents[1] / "qa" / "j27-node-go-lane.py"
spec = importlib.util.spec_from_file_location("j27_node_go_lane", LANE_PATH)
assert spec and spec.loader
lane = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = lane
spec.loader.exec_module(lane)

STUB = """import json, sys
sentinel = sys.argv[sys.argv.index("--sentinel") + 1]
if "--write" in sys.argv:
    open(sentinel, "w").write("x")
print("noise before result")
print("RESULT " + json.dumps({"executed": "--write" in sys.argv, "error": None}))
"""


class MutateFileTests(unittest.TestCase):
    def test_replaces_a_single_occurrence(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "f.js"
            p.write_text("a; if (x) { b }")
            self.assertIsNone(lane.mutate_file(p, "if (x) {", "if (false && x) {"))
            self.assertEqual(p.read_text(), "a; if (false && x) { b }")

    def test_missing_target_is_a_setup_error_not_a_silent_noop(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "f.js"
            p.write_text("nothing here")
            self.assertIn("stale", lane.mutate_file(p, "if (x) {", "y") or "")
            self.assertEqual(p.read_text(), "nothing here")

    def test_ambiguous_target_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "f.js"
            p.write_text("if (x) { } if (x) { }")
            self.assertIn("stale", lane.mutate_file(p, "if (x) {", "y") or "")


class CallTests(unittest.TestCase):
    def _call(self, write: bool) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            stub = tmp / "stub.py"
            stub.write_text(STUB)
            stack = SimpleNamespace(tmp=tmp, agent="a", sdk_env=lambda: {"PATH": "/usr/bin:/bin"})

            def argv_for(_s: object, _args: Path, sentinel: Path, _tool: str) -> list[str]:
                return [sys.executable, str(stub), "--sentinel", str(sentinel), *(["--write"] if write else [])]

            return lane.call(stack, tmp, argv_for, "case", "{}")

    def test_sentinel_is_observed_by_the_lane(self) -> None:
        self.assertTrue(self._call(True)["sentinel_exists"])
        self.assertFalse(self._call(False)["sentinel_exists"])

    def test_result_line_is_parsed_past_noise(self) -> None:
        self.assertIs(self._call(True)["executed"], True)

    def test_driver_without_result_line_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            stack = SimpleNamespace(tmp=tmp, agent="a", sdk_env=lambda: {"PATH": "/usr/bin:/bin"})
            res = lane.call(stack, tmp, lambda *_: [sys.executable, "-c", "print('no result')"], "x", "{}")
            self.assertEqual(res["error"], "driver-no-result")
            self.assertFalse(res["sentinel_exists"])


class MutationTargetsExistTests(unittest.TestCase):
    """The mutation needles must match the real SDK sources, or the negative control would be a setup error."""

    def _check(self, checkout: Path, rel: str, needle: str) -> None:
        f = checkout / rel
        if not f.is_file():
            self.skipTest(f"{f} not present")
        self.assertEqual(f.read_text().count(needle), 1)

    def test_go_needle(self) -> None:
        self._check(Path.home() / "Bryant-Developments/AI-agent-assembly/go-sdk", "assembly/tool_wrapper.go", lane.GO_MUTATION[0])

    def test_node_needle(self) -> None:
        self._check(Path.home() / "Bryant-Developments/AI-agent-assembly/node-sdk", "src/adapters/langchain/wrap-tool-with-assembly.ts",
                    lane.NODE_MUTATION[0])


def checks(allowed="PASS", deny="PASS", audit="PASS", rest="PASS"):
    return [{"id": "allowed-control", "status": allowed}, {"id": "redact-only-secret-deny", "status": deny},
            {"id": "audit-finding-visible", "status": audit}, {"id": "no-raw-secret-at-rest", "status": rest}]


class VerdictContract(unittest.TestCase):
    """The exit-code contract is what release evidence reads, so each row is pinned."""

    def test_plain_runs(self):
        self.assertEqual(lane.verdict_and_exit(checks(), False, False), ("LANE_PASS", 0))
        self.assertEqual(lane.verdict_and_exit(checks(deny="FAIL"), False, False), ("LANE_FAIL", 1))
        # A failed allowed-control fails the lane even though the deny check passes (a vacuous deny).
        self.assertEqual(lane.verdict_and_exit(checks(allowed="FAIL"), False, False), ("LANE_FAIL", 1))

    def test_a_patched_sdk_run_is_never_a_pass(self):
        self.assertEqual(lane.verdict_and_exit(checks(), False, True), ("DIAGNOSTIC_PATCHED_SDK_PASS", 3))
        self.assertEqual(lane.verdict_and_exit(checks(audit="FAIL"), False, True), ("DIAGNOSTIC_PATCHED_SDK_FAIL", 1))

    def test_a_mutation_must_be_caught_by_the_check_that_owns_it(self):
        self.assertEqual(lane.verdict_and_exit(checks(deny="FAIL"), True, False), ("MUTATION_DETECTED", 1))
        self.assertEqual(lane.verdict_and_exit(checks(), True, False), ("MUTATION_UNDETECTED", 4))
        # Failing for another reason (nothing registered at all) is not a detected mutation.
        self.assertEqual(lane.verdict_and_exit(checks(allowed="FAIL", deny="FAIL"), True, False),
                         ("MUTATION_WRONG_REASON", 5))
        self.assertEqual(lane.verdict_and_exit(checks(audit="FAIL"), True, False), ("MUTATION_WRONG_REASON", 5))


class SetupErrorsAreNotLaneFailures(unittest.TestCase):
    def test_main_maps_a_setup_error_to_exit_2(self):
        original = lane.run
        try:
            lane.run = lambda argv: (_ for _ in ()).throw(lane.SetupError("stale mutation needle"))
            self.assertEqual(lane.main([]), 2)
            import subprocess
            lane.run = lambda argv: (_ for _ in ()).throw(subprocess.TimeoutExpired("go build", 1))
            self.assertEqual(lane.main([]), 2)
            lane.run = lambda argv: (_ for _ in ()).throw(FileNotFoundError(2, "no such file", "node"))
            self.assertEqual(lane.main([]), 2)
            import shutil as _sh
            lane.run = lambda argv: (_ for _ in ()).throw(_sh.Error("copy failed"))
            self.assertEqual(lane.main([]), 2)
        finally:
            lane.run = original

    def test_the_diagnostic_flag_is_node_only_and_excludes_mutation(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as d:
            # Real, empty paths: a run without the guard would fail later for another reason, so the
            # exit code alone would not prove the guard fired. The message does.
            exe = Path(d) / "exe"
            exe.write_text("")
            base = ["--gateway", str(exe), "--runtime", str(exe), "--sdk-checkout", d, "--native", d]
            for argv in (["--sdk", "go", "--diagnostic-patch-connect-agent-id", *base],
                         ["--sdk", "node", "--diagnostic-patch-connect-agent-id", "--mutate", *base]):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = lane.main(argv)
                self.assertEqual(rc, 2, argv)
                self.assertIn("node-only and cannot be combined with --mutate", err.getvalue(), argv)


if __name__ == "__main__":
    unittest.main()
