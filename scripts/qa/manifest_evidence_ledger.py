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

Every fact is read from the named REVISION (default HEAD, resolved to a full SHA that the output
records): the manifest, path existence, test names and the evidence_tree diff all come from git objects,
never from the worktree, so uncommitted edits cannot change a result and "at <sha>" is literally true.
Any git failure (unresolvable revision, evidence_tree absent from the object store, diff error) exits 2
with no ledger: an unavailable evidence_tree must never read as an empty diff, i.e. as "nothing changed".

A row is compared against ITS effective evidence tree (row `evidence_tree` override, else meta), resolved per
unique baseline; an unresolvable override fails closed. The ledger exposes each row's effective tree and date.

Usage: manifest_evidence_ledger.py [--rev REV] [--repo DIR] [--json OUT.json] [--md OUT.md]
Exit: 0 ledger written; 2 fail-closed (git could not establish the facts).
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
MANIFEST_PATH = "governance/capability-manifest.yaml"


class GitUnavailable(RuntimeError):
    """git could not establish a fact the ledger depends on; the ledger must not be produced."""


def git(repo: pathlib.Path, *a: str, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(["git", *a], cwd=repo, capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise GitUnavailable(f"git {' '.join(a)} exited {proc.returncode}: {proc.stderr.strip()[:200]}")
    return proc


def blob_text(repo: pathlib.Path, rev: str, path: str) -> str | None:
    """Content of the tracked blob `path` at `rev`, or None when that revision has no such blob."""
    probe = git(repo, "cat-file", "-e", f"{rev}:{path}", check=False)
    if probe.returncode != 0:
        return None
    return git(repo, "show", f"{rev}:{path}").stdout


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rev", default="HEAD")
    ap.add_argument("--repo", type=pathlib.Path, default=REPO)
    ap.add_argument("--json", type=pathlib.Path)
    ap.add_argument("--md", type=pathlib.Path)
    args = ap.parse_args(argv)
    repo = args.repo
    try:
        head = git(repo, "rev-parse", "--verify", f"{args.rev}^{{commit}}").stdout.strip()
        text = blob_text(repo, head, MANIFEST_PATH)
        if text is None:
            raise GitUnavailable(f"{MANIFEST_PATH} is not a tracked blob at {head}")
        doc = yaml.safe_load(text)
        meta = doc["meta"]
        # The baseline a row is judged against is its EFFECTIVE evidence tree: the row's own
        # `evidence_tree` override when present (the schema permits it and the validator honours it),
        # else meta.evidence_tree. Each unique baseline is resolved to a tree object and diffed against
        # the pinned commit once. An override that does not resolve is a failure, never a fallback to
        # meta and never an empty diff.
        baselines: dict[str, set[str]] = {}

        def changed_vs(spec: object, where: str) -> tuple[str, set[str]]:
            if not isinstance(spec, str) or not spec:
                raise GitUnavailable(f"{where}: evidence_tree is not a non-empty string")
            tree = git(repo, "rev-parse", "--verify", f"{spec}^{{tree}}").stdout.strip()
            if tree not in baselines:
                baselines[tree] = set(git(repo, "diff-tree", "-r", "--name-only", tree, head).stdout.splitlines())
            return tree, baselines[tree]

        meta_tree, _ = changed_vs(meta["evidence_tree"], "meta")
        resolved = {}
        for row in doc["capabilities"]:
            if "evidence_tree" in row:
                resolved[row["id"]] = ("row", *changed_vs(row["evidence_tree"], f"row {row['id']}"))
            else:
                resolved[row["id"]] = ("meta", meta_tree, baselines[meta_tree])
    except (GitUnavailable, KeyError, TypeError, yaml.YAMLError) as exc:
        sys.stderr.write(f"manifest_evidence_ledger: FAIL CLOSED, no ledger produced: {exc}\n")
        return 2
    out = []
    for row in doc["capabilities"]:
        tree_source, eff_tree, changed = resolved[row["id"]]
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
            content = blob_text(repo, head, path)
            r = {"path": path, "cited": ev["path"], "test": ev.get("test"), "exists": content is not None, "named_test_found": None, "changed_since_tree": path in changed}
            if content is None:
                bump("REF_MISSING")
            else:
                if ev.get("test"):
                    r["named_test_found"] = ev["test"] in content
                    if not r["named_test_found"]:
                        bump("REF_MISSING")
                bump("CHANGED_SINCE_TREE" if r["changed_since_tree"] else "STATIC_OK_NOT_RERUN")
            refs.append(r)
        out.append({"id": row["id"], "capability": row["capability"], "coverage": row["coverage"],
                    "runs_on_main": row.get("evidence_runs_on_main"), "status": state, "refs": refs, "gaps": gaps,
                    "effective_tree": eff_tree, "effective_tree_source": tree_source,
                    "effective_date": str(row.get("evidence_date") or meta["evidence_date"]),
                    "row_evidence_date": row.get("evidence_date"),
                    # Deduplicated for reading; every citation stays in `refs`.
                    "changed_paths": sorted({x["path"] for x in refs if x["changed_since_tree"]})})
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
             "| id | coverage | status | runs_on_main | effective tree (source) | effective date | refs | gaps | changed since effective tree |", "|---|---|---|---|---|---|---|---|---|"]
        for r in out:
            ch = ", ".join(r["changed_paths"]) or "-"
            L.append(f"| {r['id']} | {r['coverage']} | {r['status']} | {r['runs_on_main']} | `{r['effective_tree'][:12]}` ({r['effective_tree_source']}) | {r['effective_date']} | {len(r['refs'])} | {len(r['gaps'])} | {ch} |")
        args.md.write_text("\n".join(L) + "\n", encoding="utf-8")
    print(json.dumps({"source_sha": head, "rows": len(out), "summary": summary}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
