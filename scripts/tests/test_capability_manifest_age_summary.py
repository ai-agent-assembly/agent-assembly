"""AAASM-6550: the age summary reports the same R11 boundaries the validator enforces."""
import datetime as dt
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("age", HERE.parent / "capability_manifest_age_summary.py")
age = importlib.util.module_from_spec(spec)
spec.loader.exec_module(age)

D = dt.date(2026, 8, 6)
W, E = age.thresholds()


class AgeSummary(unittest.TestCase):
    def at(self, days):
        return age.summarize(D, D + dt.timedelta(days=days), W, E)

    def test_thresholds_are_the_validators(self):
        self.assertEqual((W, E), (90, 180))

    def test_boundaries_match_r11(self):
        self.assertIsNone(self.at(90)[1])
        self.assertIn("::warning", self.at(91)[1])
        self.assertIn("::warning", self.at(180)[1])
        self.assertIn("::error", self.at(181)[1])

    def test_failure_date_is_first_day_past_limit(self):
        md, _ = self.at(141)
        self.assertIn("2027-02-03", md)
        self.assertIn("(40 days from", md)

    def test_real_manifest_parses(self):
        self.assertEqual(age.main([], today=D + dt.timedelta(days=10)), 0)


if __name__ == "__main__":
    unittest.main()
