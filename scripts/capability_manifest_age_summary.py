#!/usr/bin/env python3
"""Report how close governance/capability-manifest.yaml is to its R11 failure date (AAASM-6550).

The validator prints the R11 warning only inside the job log, so the 180-day cliff arrives as a
surprise red run. This makes the deadline visible in the job summary and as an annotation. It is
READ-ONLY and judges nothing: R11 itself is still enforced, unchanged, by validate_capability_manifest.py,
and the thresholds are imported from it so they cannot drift. It never edits or re-dates the manifest.

Usage: capability_manifest_age_summary.py [--manifest PATH]   (real date; output is markdown on stdout,
plus a `::warning::` / `::error::` workflow command when past the warn / error threshold)
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import pathlib
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent


def thresholds() -> tuple[int, int]:
    spec = importlib.util.spec_from_file_location("validate_capability_manifest", HERE / "validate_capability_manifest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.STALE_WARN_DAYS, mod.STALE_ERROR_DAYS


def summarize(evidence_date: dt.date, today: dt.date, warn: int, error: int) -> tuple[str, str | None]:
    age = (today - evidence_date).days
    fails_on = evidence_date + dt.timedelta(days=error + 1)
    left = (fails_on - today).days
    state = "FAILS (R11 error)" if age > error else "WARNING (R11)" if age > warn else "ok"
    md = (
        "### Capability manifest evidence age\n\n"
        f"- evidence_date: `{evidence_date}` ({age} days old)\n"
        f"- R11 warns beyond {warn} days, errors beyond {error} days: **{state}**\n"
        f"- R11 error begins **{fails_on}** ({left} days from {today}); re-derive evidence per row before then (AAASM-6550)\n"
    )
    cmd = None
    if age > error:
        cmd = f"::error title=Capability manifest evidence expired::evidence_date {evidence_date} is {age} days old (limit {error})"
    elif age > warn:
        cmd = f"::warning title=Capability manifest evidence ageing::R11 error begins {fails_on} ({left} days left); evidence_date {evidence_date} is {age} days old"
    return md, cmd


def main(argv: list[str] | None = None, today: dt.date | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", type=pathlib.Path, default=REPO / "governance" / "capability-manifest.yaml")
    args = ap.parse_args(argv)
    doc = yaml.safe_load(args.manifest.read_text(encoding="utf-8"))
    raw = doc["meta"]["evidence_date"]
    date = raw if isinstance(raw, dt.date) else dt.date.fromisoformat(str(raw))
    warn, error = thresholds()
    md, cmd = summarize(date, today or dt.date.today(), warn, error)
    print(md)
    if cmd:
        print(cmd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
