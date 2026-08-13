#!/usr/bin/env python3
"""Validate a GitHub REST git-ref response against a protected branch SHA."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from release_lib import ToolchainError, load_json


COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def validated_repository_ref_sha(value: object, branch: str, expected_sha: str) -> str:
    if not isinstance(value, dict):
        raise ToolchainError("repository ref response must be an object")
    if not branch or branch.startswith("/") or ".." in branch.split("/"):
        raise ToolchainError("protected branch name is invalid")
    if value.get("ref") != f"refs/heads/{branch}":
        raise ToolchainError("repository ref response is not the protected branch")

    target = value.get("object")
    if not isinstance(target, dict) or target.get("type") != "commit":
        raise ToolchainError("protected branch ref must target a commit")
    actual_sha = target.get("sha")
    if not isinstance(actual_sha, str) or not COMMIT_SHA_RE.fullmatch(actual_sha):
        raise ToolchainError("protected branch ref has an invalid commit SHA")
    if not COMMIT_SHA_RE.fullmatch(expected_sha):
        raise ToolchainError("expected protected branch SHA is invalid")
    if actual_sha != expected_sha:
        raise ToolchainError(
            f"protected branch moved: expected {expected_sha}, found {actual_sha}"
        )
    return actual_sha


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ref_json", type=Path)
    parser.add_argument("--branch", default="main")
    parser.add_argument("--expected-sha", required=True)
    args = parser.parse_args()
    try:
        value = load_json(args.ref_json)
        print(validated_repository_ref_sha(value, args.branch, args.expected_sha))
    except ToolchainError as exc:
        print(f"repository ref validation failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
