#!/usr/bin/env python3
"""Test driver: run the production validator with an injected R11 clock (SPE-557).

    python3 validate_at.py YYYY-MM-DD [validator args...]

Imports scripts/validate_capability_manifest.py and calls main(argv, today=...). The production
CLI has no clock flag, so nothing a workflow or release step can invoke excuses R11; only this
test-only file, which no workflow references (r11_clock_probes.py asserts it), can pin a clock.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
VALIDATOR = REPO / "scripts" / "validate_capability_manifest.py"


def main() -> int:
    if len(sys.argv) < 2:
        sys.stderr.write("usage: validate_at.py YYYY-MM-DD [validator args...]\n")
        return 2
    try:
        today = dt.date.fromisoformat(sys.argv[1])
    except ValueError:
        sys.stderr.write(f"validate_at: {sys.argv[1]!r} is not an ISO 8601 date\n")
        return 2
    spec = importlib.util.spec_from_file_location("validate_capability_manifest", VALIDATOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.main(sys.argv[2:], today=today)


if __name__ == "__main__":
    sys.exit(main())
