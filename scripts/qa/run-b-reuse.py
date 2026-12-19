#!/usr/bin/env python3
"""J79 Run B (native macOS GUI authorization) reuse rule, ADR 0043 decision 6 / amendment A1.

A Run B record is bound to the git blob hash of EVERY tracked file under the `run_b_gui_path`
patterns declared on the J79 entry of qa/golden-journeys.yaml. It is reusable at another commit
only when that set of (path, blob) pairs is identical: a changed, added or deleted file invalidates
it. The pattern set is read from the registry, never copied here, so the declaration and the
checker cannot drift.

  run-b-reuse.py record --repo CHECKOUT --rev REV --out FILE   write the record for REV
  run-b-reuse.py check  --repo CHECKOUT --rev REV --record FILE
Exit: 0 REUSE_VALID / recorded, 1 INVALIDATED or NO_RECORD, 2 usage or registry problem.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import subprocess
import sys
import time
from pathlib import Path

import yaml

class SetupError(Exception):
    """A git or registry problem; exit 2, distinct from INVALIDATED (exit 1)."""


REGISTRY = "qa/golden-journeys.yaml"
JOURNEY = "J79"


def git(repo: str, *args: str) -> str:
    r = subprocess.run(["/usr/bin/git", "-C", repo, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise SetupError(f"git {' '.join(args)} failed: {r.stderr.strip()}")
    return r.stdout


def patterns(repo: str, rev: str) -> list[str]:
    doc = yaml.safe_load(git(repo, "show", f"{rev}:{REGISTRY}"))
    journeys = doc["journeys"] if isinstance(doc, dict) else doc
    entry = next((j for j in journeys if j.get("id") == JOURNEY), None)
    pats = (entry or {}).get("run_b_gui_path")
    if not pats or not all(isinstance(p, str) and p for p in pats):
        raise SetupError(f"{REGISTRY} {JOURNEY} declares no run_b_gui_path; refusing to treat the set as empty")
    return list(pats)


def matches(path: str, pat: str) -> bool:
    if pat.endswith("/**"):
        return path.startswith(pat[:-2])
    return fnmatch.fnmatchcase(path, pat)


def blobs(repo: str, rev: str, pats: list[str], strict: bool) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in git(repo, "ls-tree", "-r", "-z", rev).split("\0"):
        if not line:
            continue
        meta, path = line.split("\t", 1)
        if any(matches(path, p) for p in pats):
            out[path] = meta.split()[2]
    # When recording, a pattern that selects nothing is a typo, not an empty (always-reusable)
    # set. When checking, an emptied pattern is a deletion and reports as INVALIDATED below.
    for p in pats if strict else []:
        if not any(matches(path, p) for path in out):
            raise SetupError(f"run_b_gui_path pattern {p!r} matches no tracked file at {rev}")
    return out


def run() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("record", "check"))
    ap.add_argument("--repo", required=True)
    ap.add_argument("--rev", default="HEAD")
    ap.add_argument("--out")
    ap.add_argument("--record")
    a = ap.parse_args()
    rev = git(a.repo, "rev-parse", "--verify", f"{a.rev}^{{commit}}").strip()
    pats = patterns(a.repo, rev)
    now = blobs(a.repo, rev, pats, strict=a.cmd == "record")
    if a.cmd == "record":
        if not a.out:
            ap.error("record needs --out")
        Path(a.out).write_text(json.dumps({"schema": "run-b-reuse/1", "recorded_at": int(time.time()),
                                           "evidence_commit": rev, "patterns": pats, "blobs": now}, indent=1))
        print(f"recorded {len(now)} files at {rev[:12]} -> {a.out}")
        return 0
    if not a.record or not Path(a.record).is_file():
        print("NO_RECORD: a native Run B observation is needed")
        return 1
    rec = json.loads(Path(a.record).read_text())
    if rec.get("patterns") != pats:
        print("INVALIDATED: the declared run_b_gui_path set changed since the record")
        return 1
    old = rec["blobs"]
    changed = sorted(p for p in old.keys() & now.keys() if old[p] != now[p])
    added = sorted(now.keys() - old.keys())
    deleted = sorted(old.keys() - now.keys())
    if changed or added or deleted:
        print(f"INVALIDATED: changed={changed} added={added} deleted={deleted} since {rec['evidence_commit'][:12]}")
        return 1
    print(f"REUSE_VALID: all {len(now)} GUI-path files are byte-identical to the Run B commit {rec['evidence_commit'][:12]}")
    return 0


def main() -> int:
    try:
        return run()
    except SetupError as e:
        print(f"SETUP_ERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
