#!/usr/bin/env python3
"""AAASM-6538 / AA12-T01 — offline decision for a release job's CI prerequisite.

Given the already-fetched, paginated `GET /repos/{repo}/commits/{sha}/check-runs`
pages for ONE exact commit, plus the authenticated Actions run/job records that
join each check run to the workflow run that produced it, decide whether every
required job has a genuine, latest, successful result from its EXPECTED
workflow.  No I/O: fetching is the caller's job, so the decision is testable
against synthetic GitHub results.  Nothing here is wired into any workflow.

Provenance (why app slug is not enough): every Actions job reports app
`github-actions`, so a same-named job from any other workflow would satisfy a
name+app check.  A check run for an Actions job has the job's id, so the join is
check_run.id == job.id -> (job.run_id, job.run_attempt) == run (id, run_attempt)
-> run.path / run.workflow_id / run.repository / run.head_sha / run.event.  The
caller collects `provenance = {"authenticated": true, "runs": [...], "jobs": [...]}`
from the Actions API with an authenticated client.  This module cannot verify
authentication offline; it verifies that three independently fetched payloads
agree on SHA, repository, job name, run and attempt, and rejects missing or
conflicting records rather than guessing.

Scope (release evidence = authenticated exact-candidate records from the release
branch): the caller states the expected `branch` and a non-empty set of allowed
`events`; a run on any other head_branch or event is insufficient even for the
same SHA (a feature-branch push can share the candidate SHA).  The Actions job
record's status/conclusion must equal the check run's; a contradiction (green check
run, failed job) is rejected as unverified rather than trusted from either side.

Ordering: the newest result is chosen by (run_id, run_attempt, job id) from the
join, never by timestamps.  A queued job has `started_at: null`; ordering by time
let an older green attempt mask a newer queued re-run.

Why this is not `ci-watch.py classify`: it counts `skipped`/`neutral` as
non-blocking, caps pagination at three pages silently, and matches names only.
It reuses ci-watch's TERMINAL_CONCLUSIONS so an unknown conclusion is handled by
the same vocabulary.

Verdicts (CLI exit codes): accept 0, reject 1, pending 2, usage 64.
Precedence reject > pending > accept.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("ci_watch_for_receipt", os.path.join(_HERE, "ci-watch.py"))
_ci_watch = importlib.util.module_from_spec(_spec)
sys.modules["ci_watch_for_receipt"] = _ci_watch
_spec.loader.exec_module(_ci_watch)
TERMINAL_CONCLUSIONS = _ci_watch.TERMINAL_CONCLUSIONS

DEFAULT_APP_SLUG = "github-actions"
PER_PAGE = 100
DEFAULT_MAX_PAGES = 20


@dataclass
class Decision:
    verdict: str  # accept | reject | pending
    reasons: list[str] = field(default_factory=list)
    selected: dict[str, dict] = field(default_factory=dict)

    @property
    def exit_code(self) -> int:
        return {"accept": 0, "reject": 1, "pending": 2}[self.verdict]


def _is_id(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass(frozen=True)
class RequiredJob:
    name: str
    workflow_path: str
    workflow_id: int | None = None  # optional pinned numeric workflow id


def _collect(pages: Any, max_pages: int) -> tuple[list[dict], list[str]]:
    """Flatten pages; return (runs, problems). Any problem means reject."""
    if not isinstance(pages, list) or not pages:
        return [], ["no check-runs pages were supplied"]
    if len(pages) > max_pages:
        return [], [f"{len(pages)} pages exceeds the bound of {max_pages}; listing treated as truncated"]
    runs: dict[Any, dict] = {}
    total = None
    for i, page in enumerate(pages, 1):
        if not isinstance(page, dict) or not isinstance(page.get("check_runs"), list):
            return [], [f"page {i} is not a check-runs object"]
        count = page.get("total_count")
        if not _is_id(count) or count < 0:
            return [], [f"page {i} has no non-negative plain integer total_count; completeness cannot be proven"]
        if total is not None and count != total:
            return [], [f"page {i} total_count {count} differs from {total} on an earlier page; mixed snapshots"]
        total = count
        for run in page["check_runs"]:
            if not isinstance(run, dict) or not _is_id(run.get("id")):
                return [], [f"page {i} holds a check run without an integer id"]
            if run["id"] in runs and runs[run["id"]] != run:
                # GitHub can repeat a row across pages while the list shifts; an identical
                # repeat is harmless, a differing one makes the result depend on page order.
                return [], [f"conflicting duplicate check run {run['id']} across pages; evidence is order-dependent"]
            runs[run["id"]] = run
    if len(runs) != total:
        kind = "truncated listing" if len(runs) < total else "listing larger than its total_count"
        return [], [f"{kind}: {len(runs)} unique check run(s) received, total_count is {total}"]
    return list(runs.values()), []


def _index(records: Any, key, what: str) -> tuple[dict, list[str]]:
    """Index provenance records; identical duplicates collapse, differing ones are ambiguous."""
    out: dict = {}
    if not isinstance(records, list):
        return {}, [f"provenance.{what} is not a list"]
    for rec in records:
        k = key(rec) if isinstance(rec, dict) else None
        if k is None:
            return {}, [f"provenance.{what} holds a record without its identity fields"]
        if k in out and out[k] != rec:
            return {}, [f"ambiguous provenance: conflicting {what} records for {k}"]
        out[k] = rec
    return out, []


def decide(
    sha: str,
    required: list[RequiredJob],
    pages: Any,
    provenance: Any,
    repo: str,
    branch: str,
    allowed_events: frozenset[str],
    app_slug: str = DEFAULT_APP_SLUG,
    max_pages: int = DEFAULT_MAX_PAGES,
) -> Decision:
    if not required:
        return Decision("reject", ["no required jobs given; a pass over an empty set is vacuous"])
    if not sha or not repo or not branch:
        return Decision("reject", ["no commit SHA, repository or expected branch given"])
    if not allowed_events:
        return Decision("reject", ["no explicit allowed event given; release evidence needs an approved event scope"])
    runs, problems = _collect(pages, max_pages)
    if problems:
        return Decision("reject", problems)
    rejects = [
        f"check run {r.get('id')} ({r.get('name')!r}) is bound to {str(r.get('head_sha'))[:12]}, "
        f"not {sha[:12]}; the query is for the wrong commit"
        for r in runs if r.get("head_sha") != sha
    ]
    if rejects:
        return Decision("reject", rejects)

    if not isinstance(provenance, dict) or provenance.get("authenticated") is not True:
        return Decision("reject", ["no authenticated workflow-run/job provenance supplied"])
    if provenance.get("run_inventory_complete") is not True:
        return Decision("reject", [
            "provenance does not declare an exact, complete workflow-run inventory "
            "(run_inventory_complete); a newer run missing from it could not be seen"])
    jobs, p1 = _index(provenance.get("jobs"), lambda j: j.get("id") if _is_id(j.get("id")) else None, "jobs")
    wruns, p2 = _index(
        provenance.get("runs"),
        lambda r: (r["id"], r["run_attempt"]) if _is_id(r.get("id")) and _is_id(r.get("run_attempt")) else None,
        "runs",
    )
    if p1 or p2:
        return Decision("reject", p1 + p2)

    malformed = [
        f"check run {r['id']} has a malformed app field" for r in runs
        if r.get("app") is not None and not isinstance(r.get("app"), dict)
    ]
    malformed += [
        f"run {w.get('id')} attempt {w.get('run_attempt')} has a malformed repository field" for w in wruns.values()
        if w.get("repository") is not None
        and not (isinstance(w["repository"], dict) and isinstance(w["repository"].get("full_name", ""), str))
    ]
    malformed += [
        f"job {j['id']} has invalid run/attempt association ids" for j in jobs.values()
        if not (_is_id(j.get("run_id")) and _is_id(j.get("run_attempt")))
    ]
    def _str_or_none(v: Any) -> bool:
        return v is None or isinstance(v, str)

    # Strings only: these values reach set/frozenset membership tests, where a list or
    # dict raises TypeError instead of failing closed.
    malformed += [
        f"check run {r['id']} has malformed status/conclusion" for r in runs
        if not (isinstance(r.get("status"), str) and _str_or_none(r.get("conclusion")))
    ]
    malformed += [
        f"job {j['id']} has malformed status/conclusion" for j in jobs.values()
        if not (("status" not in j or isinstance(j["status"], str)) and _str_or_none(j.get("conclusion")))
    ]
    malformed += [
        f"run {w.get('id')} attempt {w.get('run_attempt')} has a malformed event or status"
        for w in wruns.values()
        if not (isinstance(w.get("event"), str) and w.get("event") and _str_or_none(w.get("status")))
    ]
    if malformed:
        return Decision("reject", [f"malformed provenance: {m}" for m in malformed])

    pending: list[str] = []
    selected: dict[str, dict] = {}
    for req in required:
        label = req.name
        rows = [r for r in runs if r.get("name") == req.name and (r.get("app") or {}).get("slug") == app_slug]
        trusted: list[tuple[tuple[int, int, int], dict]] = []
        elsewhere: list[str] = []
        for r in rows:
            j = jobs.get(r["id"])
            if j is None:
                rejects.append(f"required job {label!r}: check run {r['id']} has no job record; provenance missing")
                continue
            w = wruns.get((j.get("run_id"), j.get("run_attempt")))
            if w is None:
                rejects.append(
                    f"required job {label!r}: check run {r['id']} names run {j.get('run_id')} attempt "
                    f"{j.get('run_attempt')} with no run record; provenance missing"
                )
                continue
            if not w.get("head_branch") or "status" not in j or "conclusion" not in j:
                rejects.append(
                    f"required job {label!r}: check run {r['id']} lacks run head_branch or job status/conclusion; "
                    "provenance missing"
                )
                continue
            repo_of = ((w.get("repository") or {}).get("full_name") or "")
            conflicts = [
                what for what, ok in (
                    ("job name", j.get("name") == r.get("name")),
                    ("job head_sha", j.get("head_sha") == sha),
                    ("run head_sha", w.get("head_sha") == sha),
                    ("run repository", repo_of.lower() == repo.lower()),
                    ("job status", j.get("status") == r.get("status")),
                    ("job conclusion", j.get("conclusion") == r.get("conclusion")),
                ) if not ok
            ]
            if conflicts:
                rejects.append(
                    f"required job {label!r}: check run {r['id']} provenance conflicts with the "
                    f"check run/candidate on {', '.join(conflicts)}"
                )
                continue
            if w.get("path") != req.workflow_path or (req.workflow_id is not None and w.get("workflow_id") != req.workflow_id):
                elsewhere.append(f"{w.get('path')} (run {w['id']})")
                continue
            if w.get("head_branch") != branch:
                elsewhere.append(f"branch {w.get('head_branch')!r} (run {w['id']}) is not {branch!r}")
                continue
            if w.get("event") not in allowed_events:
                elsewhere.append(f"event {w.get('event')!r} (run {w['id']}) outside approved events")
                continue
            trusted.append(((w["id"], w["run_attempt"], r["id"]), r))
        if not trusted:
            if not any(x.startswith(f"required job {label!r}") for x in rejects):
                rejects.append(
                    f"required job {label!r} missing from workflow {req.workflow_path!r}"
                    + (f" (same-named rows came from: {sorted(set(elsewhere))})" if elsewhere else "")
                )
            continue
        # Two trusted rows for one job name inside the same run attempt cannot be ordered
        # (the job id would pick a winner and could hide an earlier failure): fail closed.
        attempt_keys = [t[0][:2] for t in trusted]
        shared = sorted({k for k in attempt_keys if attempt_keys.count(k) > 1})
        if shared:
            rejects.append(
                f"required job {label!r}: more than one row for run {shared[0][0]} attempt {shared[0][1]}; "
                "the latest result in that attempt is ambiguous")
            continue
        sel_key, run = max(trusted, key=lambda t: t[0])
        selected[label] = run
        # A newer authenticated run (or attempt) of the expected workflow on this exact
        # repo/branch/event/SHA that has no row for this job yet (queued before its check
        # rows exist, or finished without the job) is newer evidence we do not have:
        # an older success must not be accepted over it.
        for w in wruns.values():
            if (
                (w["id"], w["run_attempt"]) > sel_key[:2]
                and w.get("path") == req.workflow_path
                and (req.workflow_id is None or w.get("workflow_id") == req.workflow_id)
                and w.get("head_sha") == sha
                and ((w.get("repository") or {}).get("full_name") or "").lower() == repo.lower()
                and w.get("head_branch") == branch
                and w.get("event") in allowed_events
            ):
                if w.get("status") == "completed":
                    rejects.append(
                        f"required job {label!r}: newer run {w['id']} attempt {w['run_attempt']} of "
                        "the expected workflow completed with no row for this job")
                else:
                    pending.append(
                        f"required job {label!r}: newer run {w['id']} attempt {w['run_attempt']} of "
                        f"the expected workflow has no row for this job yet (status {w.get('status')!r})")
        status, conclusion = run.get("status"), run.get("conclusion")
        if status != "completed":
            pending.append(f"required job {label!r} latest result is {status!r}")
        elif conclusion not in TERMINAL_CONCLUSIONS:
            rejects.append(f"required job {label!r} has unknown conclusion {conclusion!r}")
        elif conclusion != "success":
            rejects.append(f"required job {label!r} latest result is {conclusion!r}, not success")
    if rejects:
        return Decision("reject", rejects + pending, selected)
    if pending:
        return Decision("pending", pending, selected)
    return Decision("accept", [f"{len(required)} required job(s) have a latest success on {sha[:12]} from their expected workflow"], selected)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Offline CI receipt decision; stdin JSON {\"pages\": [...], \"provenance\": {...}}.")
    p.add_argument("--sha", required=True)
    p.add_argument("--repo", required=True, help="OWNER/NAME the runs must belong to")
    p.add_argument("--require", action="append", required=True,
                   help="NAME::WORKFLOW_PATH[::WORKFLOW_ID]; repeatable")
    p.add_argument("--branch", required=True, help="expected run head_branch, e.g. main")
    p.add_argument("--event", action="append", required=True, help="approved run event; repeatable")
    p.add_argument("--app-slug", default=DEFAULT_APP_SLUG)
    p.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES)
    a = p.parse_args(argv)
    try:
        req = []
        for spec in a.require:
            parts = spec.split("::")
            if len(parts) not in (2, 3) or not all(parts):
                raise ValueError(spec)
            req.append(RequiredJob(parts[0], parts[1], int(parts[2]) if len(parts) == 3 else None))
        doc = json.load(sys.stdin)
        pages, prov = doc["pages"], doc["provenance"]
    except (ValueError, KeyError, TypeError, RecursionError, json.JSONDecodeError) as e:
        print(json.dumps({"verdict": "reject", "reasons": [f"unusable input: {e!r}"]}))
        return 1
    d = decide(a.sha, req, pages, prov, a.repo, a.branch, frozenset(a.event), a.app_slug, a.max_pages)
    print(json.dumps({"verdict": d.verdict, "reasons": d.reasons}, indent=2))
    return d.exit_code


if __name__ == "__main__":
    sys.exit(main())
