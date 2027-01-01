#!/usr/bin/env python3
"""Parsed-workflow check that the real-date R11 step is genuinely required and effective (SPE-557 review).

A raw-text search proves a string exists somewhere in a file; it cannot prove the step sits in the job
that gates the release, runs before the harness, can fail the job, or is not neutralised. This reads the
workflow as YAML and checks, for the named job:
  * the job exists, is not continue-on-error, and is required by a downstream job (`needs`);
  * exactly one step runs the production validator with no flags (the whole `run` is that command);
  * that step has no `if`, no `continue-on-error`, no custom `shell` or `working-directory`;
  * it comes BEFORE the harness step, so a stale manifest fails the job before the harness is reached.
Returns a list of problems; empty means effective.
"""
from __future__ import annotations

import pathlib

import yaml

PRODUCTION_COMMANDS = ("python3 scripts/validate_capability_manifest.py", "python scripts/validate_capability_manifest.py")
HARNESS_COMMAND = "bash governance/testdata/run-validator-tests.sh"


def _truthy(value: object) -> bool:
    return value not in (None, False, "false", "False", 0)


def problems(path: pathlib.Path, job_id: str, required_by: str) -> list[str]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    jobs = (doc or {}).get("jobs") or {}
    out: list[str] = []
    job = jobs.get(job_id)
    if not isinstance(job, dict):
        return [f"{path.name}: no job `{job_id}`"]
    if _truthy(job.get("continue-on-error")):
        out.append(f"job `{job_id}` is continue-on-error")
    needs = (jobs.get(required_by) or {}).get("needs")
    needs = [needs] if isinstance(needs, str) else (needs or [])
    if job_id not in needs:
        out.append(f"job `{required_by}` does not require `{job_id}` (needs={needs})")
    steps = job.get("steps") or []
    real = [i for i, s in enumerate(steps) if isinstance(s, dict) and isinstance(s.get("run"), str)
            and s["run"].strip() in PRODUCTION_COMMANDS]
    harness = [i for i, s in enumerate(steps) if isinstance(s, dict) and isinstance(s.get("run"), str)
               and s["run"].strip() == HARNESS_COMMAND]
    if len(real) != 1:
        return out + [f"job `{job_id}` has {len(real)} direct production-validator steps, expected exactly 1"]
    step = steps[real[0]]
    for key in ("if", "shell", "working-directory"):
        if key in step:
            out.append(f"the real-date step sets `{key}`: {step[key]!r}")
    if _truthy(step.get("continue-on-error")):
        out.append("the real-date step is continue-on-error")
    if not harness:
        out.append(f"job `{job_id}` has no harness step to order against")
    elif real[0] > harness[0]:
        out.append("the real-date step runs AFTER the harness")
    return out
