#!/usr/bin/env python3
"""Cheap, dependency-free guardrails for GitHub workflow hardening."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from release_lib import ToolchainError


USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
TOP_PERMISSIONS_RE = re.compile(r"^permissions:\s*\{\}\s*(?:#.*)?$")
RUNNER_TEMP_RE = re.compile(r"\$\{\{\s*runner\.temp\s*\}\}")


def audit(path: Path) -> list[str]:
    errors: list[str] = []
    lines = path.read_text(encoding="utf-8").splitlines()
    if not any(TOP_PERMISSIONS_RE.match(line) for line in lines):
        errors.append("missing top-level `permissions: {}` default")
    for number, line in enumerate(lines, start=1):
        if re.match(r"^\s*(pull_request_target|workflow_run)\s*:", line):
            errors.append(f"line {number}: untrusted trigger is forbidden")
        match = USES_RE.match(line)
        if not match:
            continue
        action = match.group(1)
        if action.startswith("./"):
            continue
        if not SHA_PIN_RE.fullmatch(action):
            errors.append(f"line {number}: action is not pinned to a full commit SHA: {action}")
    for number, line in enumerate(lines, start=1):
        env_indent = len(line) - len(line.lstrip())
        if line.strip() == "env:" and env_indent <= 4:
            for child_number in range(number + 1, len(lines) + 1):
                child = lines[child_number - 1]
                if not child.strip():
                    continue
                child_indent = len(child) - len(child.lstrip())
                if child_indent <= env_indent:
                    break
                if RUNNER_TEMP_RE.search(child):
                    errors.append(
                        f"line {child_number}: runner.temp is unavailable in workflow/job-level env; "
                        "materialize the path from RUNNER_TEMP in a step"
                    )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workflows", type=Path, default=Path(".github/workflows"))
    args = parser.parse_args()
    try:
        files = sorted((*args.workflows.glob("*.yml"), *args.workflows.glob("*.yaml")))
        if not files:
            raise ToolchainError(f"no workflow files found in {args.workflows}")
        errors = [(path, error) for path in files for error in audit(path)]
        if errors:
            for path, error in errors:
                print(f"workflow audit failed: {path}: {error}")
            return 1
        print(f"workflow audit passed: {len(files)} workflow files")
    except ToolchainError as exc:
        print(f"workflow audit failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
