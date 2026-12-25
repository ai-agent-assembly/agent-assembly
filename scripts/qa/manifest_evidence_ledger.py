#!/usr/bin/env python3
"""Per-row evidence ledger for governance/capability-manifest.yaml (AAASM-6550).

R11 ages the WHOLE manifest from meta.evidence_date, but a row's evidence is only as fresh as the
files it cites. This reads each row's evidence items, checks them against the checked-out source,
and says what a refresh can honestly claim. It never edits the manifest and never proposes a date:
a row may be re-dated only after its tests were RE-RUN with real results (status RERUN_PASS, which
this static tool cannot produce). Explicit gaps are carried through verbatim, not closed.

Statuses (a row takes its weakest applicable one):
  GAP_ONLY            every item is a recorded gap / unlocated test; nothing to re-derive, gap preserved
  REF_MISSING         a cited path (or a named test in it) is absent at HEAD: evidence is stale or wrong
  CHANGED_SINCE_TREE  a cited path differs between meta.evidence_tree and HEAD: must be re-run
  STATIC_OK_NOT_RERUN refs exist and are unchanged since meta.evidence_tree; NOT yet re-run, so NOT refreshed

Usage: manifest_evidence_ledger.py [--json OUT.json] [--md OUT.md]   (run from the repo root)
"""
from __future__ import annotations

import argparse
import json
import re
import pathlib
import subprocess
import sys

import yaml

REPO = pathlib.Path(__file__).resolve().parents[2]
MANIFEST = REPO / "governance" / "capability-manifest.yaml"


def git(*a: str) -> str:
    return subprocess.run(["git", *a], cwd=REPO, capture_output=True, text=True, check=False).stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", type=pathlib.Path)
    ap.add_argument("--md", type=pathlib.Path)
    args = ap.parse_args()
    doc = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    meta = doc["meta"]
    head = git("rev-parse", "HEAD").strip()
    changed = set(git("diff", "--name-only", meta["evidence_tree"], "HEAD").splitlines())
    out = []
    for row in doc["capabilities"]:
        refs, gaps, state = [], [], "GAP_ONLY"
        order = ["GAP_ONLY", "STATIC_OK_NOT_RERUN", "CHANGED_SINCE_TREE", "REF_MISSING"]
        def bump(s: str) -> None:
            nonlocal state
            if order.index(s) > order.index(state):
                state = s
        for ev in row.get("evidence") or []:
            kind = ev.get("kind")
            if kind in ("gap", "test_unlocated"):
                gaps.append({"kind": kind, "text": ev.get("reason") or ev.get("describes"), "control": ev.get("control")})
                continue
            # Citations may carry a line range (`file.rs:222-272`); the file is what exists, the range is
            # a pointer that can drift and is reported, not trusted.
            path = re.sub(r":\d+(?:-\d+)?$", "", ev["path"])
            p = REPO / path
            r = {"path": path, "cited": ev["path"], "test": ev.get("test"), "exists": p.is_file(), "named_test_found": None, "changed_since_tree": path in changed}
            if not p.is_file():
                bump("REF_MISSING")
            else:
                if ev.get("test"):
                    r["named_test_found"] = ev["test"] in p.read_text(encoding="utf-8", errors="replace")
                    if not r["named_test_found"]:
                        bump("REF_MISSING")
                bump("CHANGED_SINCE_TREE" if r["changed_since_tree"] else "STATIC_OK_NOT_RERUN")
            refs.append(r)
        out.append({"id": row["id"], "capability": row["capability"], "coverage": row["coverage"],
                    "runs_on_main": row.get("evidence_runs_on_main"), "status": state, "refs": refs, "gaps": gaps,
                    "row_evidence_date": row.get("evidence_date")})
    summary: dict[str, int] = {}
    for r in out:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    result = {"source_sha": head, "manifest_evidence_tree": meta["evidence_tree"], "manifest_evidence_date": str(meta["evidence_date"]),
              "rows": len(out), "summary": summary, "ledger": out}
    if args.json:
        args.json.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    if args.md:
        L = [f"# AAASM-6550 evidence ledger", "", f"Source SHA `{head}`; manifest evidence_tree `{meta['evidence_tree']}`, evidence_date `{meta['evidence_date']}`.",
             "Static check only: NO row is refreshed by this file. A row may be re-dated only after its cited tests are re-run with real results.", "",
             "Summary: " + ", ".join(f"{k}={v}" for k, v in sorted(summary.items())) + f" (rows={len(out)})", "",
             "| id | coverage | status | runs_on_main | refs | gaps | changed since tree |", "|---|---|---|---|---|---|---|"]
        for r in out:
            ch = ", ".join(x["path"] for x in r["refs"] if x["changed_since_tree"]) or "-"
            L.append(f"| {r['id']} | {r['coverage']} | {r['status']} | {r['runs_on_main']} | {len(r['refs'])} | {len(r['gaps'])} | {ch} |")
        args.md.write_text("\n".join(L) + "\n", encoding="utf-8")
    print(json.dumps({"source_sha": head, "rows": len(out), "summary": summary}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
