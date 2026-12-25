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

import copy
import datetime as dt
import pathlib
import re
import subprocess
import sys
import tempfile

import yaml

import fixture_clock
import real_manifest_probes
import workflow_gate_check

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

    # The real-date check must be a genuinely required, effective step in BOTH workflows: parsed job/step
    # structure (workflow_gate_check), not a text search. The harness pins its own clocks, so nothing else
    # asks whether the real manifest is fresh.
    targets = {"release.yml": ("governance-gate", "publish"),
               "capability-manifest.yml": ("capability-manifest", "capability-manifest-success")}
    for name, (job_id, required_by) in targets.items():
        found = workflow_gate_check.problems(WORKFLOWS / name, job_id, required_by)
        if found:
            bad(f"{name} job `{job_id}`: the real-date R11 step is not required/effective: {found}")
        else:
            ok(f"{name}: job `{job_id}` (required by `{required_by}`) runs the production validator directly, unconditionally, before the harness")

    # Retained negative controls: workflow copies where the step is misplaced or inert must be rejected.
    controls = pathlib.Path(tempfile.mkdtemp(prefix="r11-workflow-controls-"))
    base = yaml.safe_load((WORKFLOWS / "release.yml").read_text(encoding="utf-8"))

    def variant(name, mutate):
        doc = copy.deepcopy(base)
        mutate(doc)
        path = controls / f"{name}.yml"
        path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        return path

    def real_step(doc):
        return next(st for st in doc["jobs"]["governance-gate"]["steps"]
                    if isinstance(st.get("run"), str) and st["run"].strip() == "python3 scripts/validate_capability_manifest.py")

    def misplace(doc):
        steps = doc["jobs"]["governance-gate"]["steps"]
        step = real_step(doc)
        steps.remove(step)
        doc["jobs"]["smoke-test"]["steps"].append(step)

    def after_harness(doc):
        steps = doc["jobs"]["governance-gate"]["steps"]
        step = real_step(doc)
        steps.remove(step)
        steps.append(step)

    mutations = {
        "misplaced-in-another-job": misplace,
        "after-the-harness": after_harness,
        "inert-if-false": lambda d: real_step(d).__setitem__("if", "false"),
        "continue-on-error": lambda d: real_step(d).__setitem__("continue-on-error", True),
        "swallowed-by-or-true": lambda d: real_step(d).__setitem__("run", "python3 scripts/validate_capability_manifest.py || true"),
        "echoed-not-run": lambda d: real_step(d).__setitem__("run", "echo python3 scripts/validate_capability_manifest.py"),
        "custom-shell": lambda d: real_step(d).__setitem__("shell", "bash {0}"),
        "job-continue-on-error": lambda d: d["jobs"]["governance-gate"].__setitem__("continue-on-error", True),
        "job-not-required-by-publish": lambda d: d["jobs"]["publish"]["needs"].remove("governance-gate"),
    }
    accepted = [n for n, m in mutations.items()
                if not workflow_gate_check.problems(variant(n, m), "governance-gate", "publish")]
    unchanged = workflow_gate_check.problems(variant("unmutated", lambda d: None), "governance-gate", "publish")
    if accepted or unchanged:
        bad(f"workflow guard accepted inert/misplaced variants {accepted} or rejected the unmutated copy {unchanged}")
    else:
        ok(f"workflow guard rejects all {len(mutations)} misplaced/inert variants and accepts the unmutated copy (retained in {controls.name})")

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

    # The release step's own command, taken from the PARSED step, must turn that failure into a failed step
    # under the shell GitHub uses (bash -e). The retained path is a positional argument, never interpolated
    # into the program, so a temp directory with spaces cannot change what is tested.
    steps = (yaml.safe_load((WORKFLOWS / "release.yml").read_text(encoding="utf-8"))["jobs"]["governance-gate"]["steps"])
    cmds = [st["run"].strip() for st in steps if isinstance(st.get("run"), str)
            and st["run"].strip() in workflow_gate_check.PRODUCTION_COMMANDS]
    spaced = scratch / "dir with spaces"
    spaced.mkdir()
    stale_spaced = spaced / "stale copy.yaml"
    stale_spaced.write_text(stale.read_text(encoding="utf-8"), encoding="utf-8")
    if len(cmds) != 1:
        bad("release.yml has no single real-date R11 step to exercise")
    else:
        proc = subprocess.run(["bash", "-e", "-c", f'{cmds[0]} --manifest "$1"', "bash", str(stale_spaced)], cwd=REPO,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        if proc.returncode == 1 and "[R11]" in proc.stdout:
            ok("the release step's command fails (exit 1, [R11]) on a stale manifest at a path with spaces: a failing validator fails the step")
        else:
            bad(f"release step command did not propagate the R11 failure: exit {proc.returncode}")

    print(f"\n{passed} passed, {failed} failed")
    print(f"HARNESS_COUNTS passed={passed} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
