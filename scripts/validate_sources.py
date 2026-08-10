#!/usr/bin/env python3
"""Validate reviewable upstream pins without downloading executable artifacts."""

from __future__ import annotations

import argparse
from pathlib import Path

from release_lib import ToolchainError, load_json, validate_source_config


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=Path("config/sources.json"))
    args = parser.parse_args()
    try:
        config = validate_source_config(load_json(args.sources))
    except ToolchainError as exc:
        print(f"source validation failed: {exc}")
        return 1
    print(
        f"source validation passed: {len(config['components'])} component groups, "
        f"{', '.join(config['default_platforms'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
