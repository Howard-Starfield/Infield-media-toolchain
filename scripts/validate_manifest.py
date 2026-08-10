#!/usr/bin/env python3
"""Validate a final v1 manifest or an unsigned canonical payload."""

from __future__ import annotations

import argparse
from pathlib import Path

from release_lib import ToolchainError, canonical_manifest_payload, load_json, validate_manifest, validate_payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--payload", action="store_true", help="validate an unsigned payload")
    parser.add_argument("--print-canonical-sha256", action="store_true")
    args = parser.parse_args()
    try:
        value = load_json(args.manifest)
        (validate_payload if args.payload else validate_manifest)(value)
        if args.print_canonical_sha256:
            import hashlib

            print(hashlib.sha256(canonical_manifest_payload(value)).hexdigest())
        else:
            print(f"manifest validation passed: {args.manifest}")
    except ToolchainError as exc:
        print(f"manifest validation failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
