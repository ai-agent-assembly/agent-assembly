#!/usr/bin/env python3
"""Rule R11 (evidence freshness) at its boundaries, and the guard that the test clock stays test-only (SPE-557).

R11 warns beyond 90 days and errors beyond 180. The ages below are produced by moving the injected
clock relative to a fixture's OWN evidence_date, so the checks hold on any real date, including
after 2027-02-03 when the dated fixtures would otherwise have aged out under the system clock.

What this proves:
  * the thresholds: 90 days passes silently, 91 warns, 180 warns without failing, 181 fails with [R11];
  * the production CLI has no clock flag (`--today` is rejected) and still judges by the real date:
    invalid-r11-stale-evidence.yaml fails with R11 when run without the test driver;
  * the stale-date helper changes content and refuses a no-op;
  * no workflow references the test driver validate_at.py or passes --today.

Run directly or via run-validator-tests.sh; prints a HARNESS_COUNTS trailer.
"""
from __future__ import annotations

import datetime as dt
import pathlib
import re
import subprocess
import sys
import tempfile

import fixture_clock
import real_manifest_probes

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
VALIDATOR = REPO / "scripts" / "validate_capability_manifest.py"
MINIMAL = HERE / "valid-minimal.yaml"
STALE_FIXTURE = HERE / "invalid-r11-stale-evidence.yaml"
WORKFLOWS = REPO / ".github" / "workflows"


def run(manifest: pathlib.Path, today: dt.date | None) -> tuple[int, str]:
    if today is None:
        cmd = [sys.executable, str(VALIDATOR), "--manifest", str(manifest)]  # the production invocation
    else:
        cmd = [sys.executable, str(HERE / "validate_at.py"), today.isoformat(), "--manifest", str(manifest)]
    proc = subprocess.run(cmd, cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    return proc.returncode, proc.stdout


def main() -> int:
    passed = failed = 0

    def ok(msg: str) -> None:
        nonlocal passed
        print(f"  ok    {msg}")
        passed += 1

    def bad(msg: str) -> None:
        nonlocal failed
        print(f"  FAIL  {msg}")
        failed += 1

    # The helper's constants are copies of the validator's; a drift here would make every boundary below meaningless.
    src = VALIDATOR.read_text(encoding="utf-8")
    err = re.search(r"^STALE_ERROR_DAYS = (\d+)$", src, re.M)
    warn = re.search(r"^STALE_WARN_DAYS = (\d+)$", src, re.M)
    if err and warn and (int(err.group(1)), int(warn.group(1))) == (fixture_clock.STALE_ERROR_DAYS, fixture_clock.STALE_WARN_DAYS):
        ok(f"fixture_clock thresholds equal the validator's ({warn.group(1)}/{err.group(1)})")
    else:
        bad("fixture_clock STALE_*_DAYS differ from the validator's")

    base = fixture_clock.evidence_date(MINIMAL)
    cases = [
        (90, 0, False, "90 days: passes, no R11 finding"),
        (91, 0, True, "91 days: passes with an R11 warning"),
        (180, 0, True, "180 days: passes with an R11 warning (the limit is exceeded only beyond 180)"),
        (181, 1, False, "181 days: fails with an R11 error"),
    ]
    for age, want_code, want_warn, label in cases:
        code, out = run(MINIMAL, base + dt.timedelta(days=age))
        r11_error = any(line.startswith("error:") and "[R11]" in line for line in out.splitlines())
        r11_warning = any(line.startswith("warning:") and "[R11]" in line and "days old" in line for line in out.splitlines())
        good = code == want_code and r11_error == (want_code == 1) and r11_warning == want_warn
        (ok if good else bad)(f"{label} (exit {code}, error={r11_error}, warning={r11_warning})")

    proc = subprocess.run(
        [sys.executable, str(VALIDATOR), "--manifest", str(MINIMAL), "--today", "2026-08-20"],
        cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
    )
    if proc.returncode == 2 and "--today" in proc.stdout and "--today" not in src.replace("`--today`", ""):
        ok("the production CLI rejects --today (argparse exit 2) and its source defines no such flag")
    else:
        bad(f"production CLI accepted or mishandled --today: exit {proc.returncode}")

    code, out = run(STALE_FIXTURE, None)
    if code == 1 and any(line.startswith("error:") and "[R11]" in line for line in out.splitlines()):
        ok("production invocation uses the real clock: invalid-r11-stale-evidence.yaml fails with [R11]")
    else:
        bad(f"stale fixture under the real clock: exit {code}, expected 1 with an R11 error")

    text = MINIMAL.read_text(encoding="utf-8")
    stale = fixture_clock.stale_date(fixture_clock.fixture_today())
    changed = fixture_clock.with_evidence_date(text, stale)
    try:
        same = fixture_clock.with_evidence_date(changed, stale)
    except ValueError:
        same = None
    if changed != text and same is None:
        ok(f"stale example derived from the clock ({stale.isoformat()}) changes the content and a no-op is refused")
    else:
        bad("with_evidence_date did not change the content or accepted a no-op")

    # The stale-evidence control's predicate must go red for the two wrong outcomes and green for genuine R11.
    genuine = "error: meta: [R11] evidence is 181 days old (limit 180)\n"
    verdicts = {
        "exit 2 (invalid input)": real_manifest_probes.r11_only_verdict(2, "validate: invalid input\n"),
        "exit 1 with only an [R3] error": real_manifest_probes.r11_only_verdict(1, "error: meta: [R3] evidence_tree is a branch\n"),
        "exit 1 with [R11] plus an unrelated [R16] error": real_manifest_probes.r11_only_verdict(1, genuine + "error: x: [R16] drift\n"),
    }
    if all(v is not None for v in verdicts.values()):
        ok("stale-control predicate goes red for exit 2, an [R3]-only exit 1, and R11 mixed with another error")
    else:
        bad(f"stale-control predicate accepted a wrong outcome: {[k for k, v in verdicts.items() if v is None]}")
    if real_manifest_probes.r11_only_verdict(1, genuine) is None:
        ok("stale-control predicate passes a genuine exit 1 with only an [R11] error")
    else:
        bad("stale-control predicate rejected a genuine R11-only failure")

    offenders = []
    if WORKFLOWS.is_dir():
        for wf in sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")]):
            for n, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                if "--today" in line or "validate_at" in line:
                    offenders.append(f"{wf.name}:{n}")
    if offenders:
        bad(f"a workflow references --today or the test driver validate_at.py (R11 would be judged by an injected clock): {offenders}")
    else:
        ok("no workflow references --today or validate_at.py (CI and the release gate use the real date)")

    # The real-date check must stay a direct production invocation in BOTH workflows that gate on it:
    # the harness pins its own clocks, so nothing else asks whether the real manifest is fresh.
    direct = re.compile(r"^\s*run:\s*python3?\s+scripts/validate_capability_manifest\.py\s*$", re.M)
    missing = [name for name in ("release.yml", "capability-manifest.yml")
               if not direct.search((WORKFLOWS / name).read_text(encoding="utf-8"))]
    if missing:
        bad(f"no direct production `validate_capability_manifest.py` run step (real date, no flags) in: {missing}")
    else:
        ok("release.yml and capability-manifest.yml both run the production validator directly at the real date")

    # The production validator, no injected clock, on copies of the REAL manifest whose evidence_date is set
    # relative to the REAL today. Copies (not the live manifest) so this harness never inherits the live
    # manifest's own ageing; the release step asks that question separately. Fixtures are retained, not deleted.
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="r11-real-validator-"))
    real_text = fixture_clock.REAL_MANIFEST.read_text(encoding="utf-8")
    today = dt.date.today()
    fresh = scratch / "fresh.yaml"
    fresh.write_text(fixture_clock.with_evidence_date(real_text, today - dt.timedelta(days=14)), encoding="utf-8")
    stale = scratch / "stale.yaml"
    stale.write_text(fixture_clock.with_evidence_date(real_text, today - dt.timedelta(days=fixture_clock.STALE_ERROR_DAYS + 1)), encoding="utf-8")

    code, out = run(fresh, None)
    if code == 0:
        ok("real validator, real date: a real-manifest copy 14 days old passes (positive control)")
    else:
        bad(f"real validator rejected a fresh real-manifest copy: exit {code}: {out[:200]}")

    code, out = run(stale, None)
    why = real_manifest_probes.r11_only_verdict(code, out)
    if why is None:
        ok("real validator, real date: a real-manifest copy 181 days old fails with an R11-only error (negative control)")
    else:
        bad(f"stale real-manifest copy was not an R11-only exit 1: {why}")

    # The release step's own command must turn that failure into a failed step: run exactly the `run:` line
    # of the release.yml step under the shell GitHub uses (bash -e), pointed at the stale copy.
    step = re.search(r"- name: Capability manifest validates at the real date \(R11\)\s*\n\s*run: (python3? scripts/validate_capability_manifest\.py)\s*$",
                     (WORKFLOWS / "release.yml").read_text(encoding="utf-8"), re.M)
    if step is None:
        bad("release.yml has no real-date R11 step to exercise")
    else:
        proc = subprocess.run(["bash", "-e", "-c", f"{step.group(1)} --manifest {stale}"], cwd=REPO,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        if proc.returncode == 1 and "[R11]" in proc.stdout:
            ok("the release step's command fails (exit 1, [R11]) on a stale manifest: a failing validator fails the step")
        else:
            bad(f"release step command did not propagate the R11 failure: exit {proc.returncode}")

    print(f"\n{passed} passed, {failed} failed")
    print(f"HARNESS_COUNTS passed={passed} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
