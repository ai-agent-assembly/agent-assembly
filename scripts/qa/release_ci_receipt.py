#!/usr/bin/env python3
"""AAASM-6538 / AA12-T01 — offline decision for a release job's CI prerequisite.

Given the already-fetched, paginated `GET /repos/{repo}/commits/{sha}/check-runs`
pages for ONE exact commit, decide whether the required jobs (e.g. `CI Success`,
`Integration tests (...)`) have a genuine, latest, successful result.  The
function does no I/O: fetching is the caller's job, so the decision can be
tested against synthetic GitHub results and cannot be weakened by a network
quirk.  Nothing here is wired into any workflow.

Why this is not `ci-watch.py classify`:
  * ci-watch answers "may a PR merge / should I keep waiting" and treats
    `skipped`/`neutral` as non-blocking and a completed older row as masking a
    newer in-flight re-run.  A release prerequisite must be a real success.
  * ci-watch caps pagination at three pages and stops silently; a truncated
    listing must be a rejection here, not a pass over what happened to fit.
  * ci-watch matches by check name only; here the producing app must match.
It reuses ci-watch's TERMINAL_CONCLUSIONS so an unknown conclusion is handled
by the same vocabulary rather than a second copy.

Verdicts (exit codes of the CLI): accept 0, reject 1, pending 2, usage 64.
Precedence reject > pending > accept: a terminal failure never waits on a
pending sibling, and nothing short of every required job succeeding accepts.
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


def _newest_key(run: dict) -> tuple[str, int]:
    # started_at exists for in-flight rows too (completed_at does not), so a
    # newer re-run that is still pending outranks an older completed success.
    return (str(run.get("started_at") or ""), int(run.get("id") or 0))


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
        if not isinstance(page.get("total_count"), int):
            return [], [f"page {i} has no integer total_count; completeness cannot be proven"]
        total = page["total_count"] if total is None else max(total, page["total_count"])
        for run in page["check_runs"]:
            if not isinstance(run, dict) or run.get("id") is None:
                return [], [f"page {i} holds a check run without an id"]
            runs[run["id"]] = run
    if len(runs) < total:
        return [], [f"truncated listing: {len(runs)} unique check run(s) received, total_count is {total}"]
    return list(runs.values()), []


def decide(
    sha: str,
    required: list[str],
    pages: Any,
    app_slug: str = DEFAULT_APP_SLUG,
    max_pages: int = DEFAULT_MAX_PAGES,
) -> Decision:
    if not required:
        return Decision("reject", ["no required jobs given; a pass over an empty set is vacuous"])
    if not sha:
        return Decision("reject", ["no commit SHA given"])
    runs, problems = _collect(pages, max_pages)
    if problems:
        return Decision("reject", problems)

    rejects: list[str] = []
    for run in runs:
        if run.get("head_sha") != sha:
            rejects.append(
                f"check run {run.get('id')} ({run.get('name')!r}) is bound to "
                f"{str(run.get('head_sha'))[:12]}, not {sha[:12]}; the query is for the wrong commit"
            )
    if rejects:
        return Decision("reject", rejects)

    pending: list[str] = []
    selected: dict[str, dict] = {}
    for name in required:
        named = [r for r in runs if r.get("name") == name]
        mine = [r for r in named if (r.get("app") or {}).get("slug") == app_slug]
        if not mine:
            other = sorted({str((r.get("app") or {}).get("slug")) for r in named})
            rejects.append(
                f"required job {name!r} missing"
                + (f" (only reported by app(s) {other}, not {app_slug!r})" if other else "")
            )
            continue
        top = max(_newest_key(r) for r in mine)
        newest = [r for r in mine if _newest_key(r) == top]
        # Ordering ends at the unique check-run id, so `newest` has one row.
        run = newest[0]
        selected[name] = run
        status, conclusion = run.get("status"), run.get("conclusion")
        if status != "completed":
            pending.append(f"required job {name!r} latest result is {status!r}")
        elif conclusion not in TERMINAL_CONCLUSIONS:
            rejects.append(f"required job {name!r} has unknown conclusion {conclusion!r}")
        elif conclusion != "success":
            rejects.append(f"required job {name!r} latest result is {conclusion!r}, not success")
    if rejects:
        return Decision("reject", rejects + pending, selected)
    if pending:
        return Decision("pending", pending, selected)
    return Decision("accept", [f"{len(required)} required job(s) have a latest success on {sha[:12]}"], selected)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Offline CI receipt decision (reads pages JSON from stdin).")
    p.add_argument("--sha", required=True)
    p.add_argument("--require", action="append", required=True, help="exact check-run name; repeatable")
    p.add_argument("--app-slug", default=DEFAULT_APP_SLUG)
    p.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES)
    a = p.parse_args(argv)
    try:
        pages = json.load(sys.stdin)
    except json.JSONDecodeError as e:
        print(json.dumps({"verdict": "reject", "reasons": [f"stdin is not JSON: {e}"]}))
        return 1
    d = decide(a.sha, a.require, pages, a.app_slug, a.max_pages)
    print(json.dumps({"verdict": d.verdict, "reasons": d.reasons}, indent=2))
    return d.exit_code


if __name__ == "__main__":
    sys.exit(main())
