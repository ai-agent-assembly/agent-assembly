#!/usr/bin/env python3
"""R7 of check-release-evidence.py must block any security verdict that is not PASS (AAASM-6538, AA12-T06).

Before this rule R7 only compared the Verdict line in the security sign-off with the verdict
recorded in the evidence, so `Verdict: BLOCK` recorded as BLOCK, a sign-off with no Verdict line
recorded as nothing, and an unreadable sign-off recorded as nothing all agreed and passed.

In-memory: rule_r7_signoff_consistency() takes the texts as arguments, so this test creates and
removes no files, starts no processes and needs no git repository.

Run: python3 -I scripts/tests/test_check_release_evidence_r7_security.py
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/qa"))
_spec = importlib.util.spec_from_file_location("cre_r7", ROOT / "scripts/qa/check-release-evidence.py")
M = importlib.util.module_from_spec(_spec)
sys.modules["cre_r7"] = M
_spec.loader.exec_module(M)

MUST_PASS = "R7: the security sign-off verdict must be PASS"
QA_PASS = "# QA sign-off\nVerdict: PASS\n"


def r7(recorded_security, security_text: str) -> list[str]:
    evidence = {"verdict": "PASS", "signoffs": {"qa": {"verdict": "PASS"}, "security": {"verdict": recorded_security}}}
    return M.rule_r7_signoff_consistency(evidence, QA_PASS, security_text, "qa.md", "security.md", "PASS")


class SecurityVerdictMustBePassTests(TestCase):
    def assertBlocksWithMustBePass(self, blocks: list[str]) -> None:
        self.assertTrue(any(b.startswith(MUST_PASS) for b in blocks), blocks)

    def test_pass_everywhere_is_not_blocked(self) -> None:
        self.assertEqual(r7("PASS", "# Security\nVerdict: PASS\n"), [])

    def test_block_verdict_recorded_as_block_is_blocked(self) -> None:
        # The case the old equality-only rule let through.
        self.assertBlocksWithMustBePass(r7("BLOCK", "# Security\nVerdict: BLOCK\n"))

    def test_sign_off_without_a_verdict_line_is_blocked(self) -> None:
        self.assertBlocksWithMustBePass(r7(None, "# Security\nno verdict here\n"))

    def test_unreadable_or_missing_sign_off_is_blocked(self) -> None:
        # main() passes an empty text when the sign-off file does not exist.
        self.assertBlocksWithMustBePass(r7(None, ""))

    def test_pass_in_file_but_other_verdict_recorded_is_blocked(self) -> None:
        blocks = r7("BLOCK", "# Security\nVerdict: PASS\n")
        self.assertBlocksWithMustBePass(blocks)
        self.assertTrue(any("does not match the actual Verdict line" in b for b in blocks), blocks)

    def test_block_in_file_but_pass_recorded_is_blocked(self) -> None:
        self.assertBlocksWithMustBePass(r7("PASS", "# Security\nVerdict: BLOCK\n"))

    def test_candidate_verified_is_still_refused_for_security(self) -> None:
        blocks = r7("CANDIDATE_VERIFIED", "# Security\nVerdict: CANDIDATE_VERIFIED\n")
        self.assertBlocksWithMustBePass(blocks)
        self.assertTrue(any("QA-only verdict" in b for b in blocks), blocks)

    def test_the_message_names_both_verdicts_and_the_file(self) -> None:
        text = next(b for b in r7("BLOCK", "Verdict: BLOCK\n") if b.startswith(MUST_PASS))
        self.assertIn("security.md", text)
        self.assertIn("'BLOCK'", text)


if __name__ == "__main__":
    main(verbosity=2)
