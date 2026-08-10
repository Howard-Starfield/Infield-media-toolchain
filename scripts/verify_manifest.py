#!/usr/bin/env python3
"""Verify a final manifest against the reviewed Ed25519 public key."""

from __future__ import annotations

import argparse
import base64
import shutil
import subprocess
import tempfile
from pathlib import Path

from release_lib import ToolchainError, canonical_manifest_payload, load_json, validate_manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--expected-key-id")
    args = parser.parse_args()
    try:
        manifest = load_json(args.manifest)
        validate_manifest(manifest)
        if args.expected_key_id and manifest["signature"]["key_id"] != args.expected_key_id:
            raise ToolchainError("manifest key_id does not match the protected expected key ID")
        if not args.public_key.is_file():
            raise ToolchainError(f"reviewed production public key is missing: {args.public_key}")
        openssl = shutil.which("openssl")
        if not openssl:
            raise ToolchainError("OpenSSL is required to verify an Ed25519 signature")
        with tempfile.TemporaryDirectory(prefix="infield-verify-") as temporary:
            root = Path(temporary)
            payload = root / "payload.json"
            signature = root / "signature.bin"
            payload.write_bytes(canonical_manifest_payload(manifest))
            signature.write_bytes(base64.b64decode(manifest["signature"]["value"], validate=True))
            completed = subprocess.run(
                [
                    openssl,
                    "pkeyutl",
                    "-verify",
                    "-rawin",
                    "-pubin",
                    "-inkey",
                    str(args.public_key),
                    "-in",
                    str(payload),
                    "-sigfile",
                    str(signature),
                ],
                text=True,
                capture_output=True,
            )
        if completed.returncode != 0:
            raise ToolchainError(f"manifest signature verification failed: {completed.stderr.strip()}")
        print(f"manifest signature verified: {args.manifest}")
    except ToolchainError as exc:
        print(f"manifest verification failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
