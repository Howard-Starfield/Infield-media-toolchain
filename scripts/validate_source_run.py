#!/usr/bin/env python3
"""Return the protected successful candidate workflow's source commit."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from release_lib import ToolchainError, load_json


def validated_source_sha(value: dict, repository: str, branch: str, workflow_path: str) -> str:
    """Validate the GitHub REST workflow-run shape used for promotion."""

    if not isinstance(value, dict):
        raise ToolchainError("candidate workflow run response must be an object")
    if value.get("status") != "completed" or value.get("conclusion") != "success":
        raise ToolchainError("candidate workflow did not complete successfully")
    if value.get("path") != workflow_path:
        raise ToolchainError("selected run is not the Build release candidate workflow")
    if value.get("event") != "workflow_dispatch":
        raise ToolchainError("candidate workflow was not manually dispatched")
    if value.get("head_branch") != branch:
        raise ToolchainError(f"candidate workflow did not run from protected {branch}")
    head_repository = value.get("head_repository")
    if not isinstance(head_repository, dict) or not isinstance(head_repository.get("full_name"), str):
        raise ToolchainError("candidate workflow has no source repository")
    if head_repository["full_name"].casefold() != repository.casefold():
        raise ToolchainError("candidate workflow did not run from this repository")
    sha = value.get("head_sha")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ToolchainError("candidate workflow has an invalid source commit")
    return sha


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_json", type=Path)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--branch", default="main")
    parser.add_argument("--workflow-path", default=".github/workflows/build-candidate.yml")
    args = parser.parse_args()
    try:
        value = load_json(args.run_json)
        print(validated_source_sha(value, args.repository, args.branch, args.workflow_path))
    except ToolchainError as exc:
        print(f"source run validation failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
