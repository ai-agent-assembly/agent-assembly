#!/usr/bin/env python3
"""Test-only clock for the capability-manifest fixture harness (SPE-557).

The dated fixtures carry a fixed `evidence_date`; judged against the real date they age past
rule R11's 180-day limit and turn every positive control red (from 2027-02-03 for the
2026-08-06 fixtures), whatever the real manifest says. The harness therefore pins a clock to the
fixtures themselves: `evidence_date + FIXTURE_AGE_DAYS`, derived rather than written down, so a
future refresh of the fixtures moves the clock with them.

This clock is for the FIXTURE and mutated-copy harness only. The release gate and CI validate the
real manifest against the real date; the production validator has no clock flag, and the clock is
injected only through the test driver validate_at.py, which `r11_clock_probes.py` asserts no workflow uses.

Run: python3 governance/testdata/fixture_clock.py   # prints the fixture clock, YYYY-MM-DD
"""
from __future__ import annotations

import datetime as dt
import pathlib
import re

import yaml

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
MINIMAL = HERE / "valid-minimal.yaml"
REAL_MANIFEST = REPO / "governance" / "capability-manifest.yaml"

# Inside the validator's warn threshold (90), so a fixture judged at this clock is neither stale
# nor warned about.
FIXTURE_AGE_DAYS = 14
STALE_ERROR_DAYS = 180  # mirrors validate_capability_manifest.STALE_ERROR_DAYS; r11_clock_probes asserts equality
STALE_WARN_DAYS = 90

_EVIDENCE_DATE_LINE = re.compile(r"^(\s+evidence_date:\s*)(['\"]?)(\d{4}-\d{2}-\d{2})\2\s*$", re.M)


def evidence_date(path: pathlib.Path) -> dt.date:
    value = yaml.safe_load(path.read_text(encoding="utf-8"))["meta"]["evidence_date"]
    return value if isinstance(value, dt.date) else dt.date.fromisoformat(str(value))


def fixture_today() -> dt.date:
    """The pinned clock for the dated fixtures: valid-minimal's evidence_date plus 14 days."""
    return evidence_date(MINIMAL) + dt.timedelta(days=FIXTURE_AGE_DAYS)


def real_manifest_today() -> dt.date:
    """The pinned clock for mutated COPIES of the real manifest: its own evidence_date plus 14 days.

    Used only by real_manifest_probes.py, which mutates other rules; it must not go red because the
    real manifest aged. Whether the real manifest is fresh is the real gate's question, asked with the real date.
    """
    return evidence_date(REAL_MANIFEST) + dt.timedelta(days=FIXTURE_AGE_DAYS)


def stale_date(today: dt.date) -> dt.date:
    """The newest evidence_date that is stale at `today` (one day past the error limit)."""
    return today - dt.timedelta(days=STALE_ERROR_DAYS + 1)


def with_evidence_date(text: str, new: dt.date) -> str:
    """Replace the manifest's evidence_date line by pattern and PROVE the content changed."""
    replaced, count = _EVIDENCE_DATE_LINE.subn(lambda m: f"{m.group(1)}'{new.isoformat()}'", text, count=1)
    if count != 1 or replaced == text:
        raise ValueError("no evidence_date line was changed; the mutation would be a no-op")
    return replaced


if __name__ == "__main__":
    print(fixture_today().isoformat())
