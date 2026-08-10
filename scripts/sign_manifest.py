#!/usr/bin/env python3
"""Sign a canonical manifest payload with a protected Ed25519 OpenSSL key."""

from __future__ import annotations

import argparse
import base64
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from release_lib import (
    ToolchainError,
    canonical_manifest_payload,
    load_json,
    validate_manifest,
    validate_payload,
    write_compact_json,
)


def secret_private_key(variable: str) -> bytes:
    value = os.environ.get(variable, "")
    if not value.strip():
        raise ToolchainError(f"required protected secret {variable} is unavailable")
    try:
        key = base64.b64decode("".join(value.split()), validate=True)
    except ValueError as exc:
        raise ToolchainError(f"{variable} must be base64-encoded PEM: {exc}") from exc
    if b"PRIVATE KEY" not in key:
        raise ToolchainError(f"{variable} does not contain PEM private-key material")
    return key


def openssl_sign(payload: bytes, private_key: bytes) -> bytes:
    openssl = shutil.which("openssl")
    if not openssl:
        raise ToolchainError("OpenSSL is required to create an Ed25519 signature")
    with tempfile.TemporaryDirectory(prefix="infield-sign-") as temporary:
        root = Path(temporary)
        key_path = root / "private-key.pem"
        payload_path = root / "payload.json"
        signature_path = root / "signature.bin"
        key_path.write_bytes(private_key)
        os.chmod(key_path, 0o600)
        payload_path.write_bytes(payload)
        completed = subprocess.run(
            [
                openssl,
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(key_path),
                "-in",
                str(payload_path),
                "-out",
                str(signature_path),
            ],
            text=True,
            capture_output=True,
        )
        if completed.returncode != 0:
            raise ToolchainError(f"OpenSSL signing failed: {completed.stderr.strip()}")
        signature = signature_path.read_bytes()
    if len(signature) != 64:
        raise ToolchainError("signing key is not an Ed25519 key (signature was not 64 bytes)")
    return signature


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--private-key-env", default="MANIFEST_SIGNING_KEY")
    parser.add_argument("--key-id-env", default="MANIFEST_SIGNING_KEY_ID")
    args = parser.parse_args()
    try:
        payload = load_json(args.payload)
        validate_payload(payload)
        key_id = os.environ.get(args.key_id_env, "").strip()
        if not key_id:
            raise ToolchainError(f"required protected secret {args.key_id_env} is unavailable")
        signature = openssl_sign(canonical_manifest_payload(payload), secret_private_key(args.private_key_env))
        manifest = {
            "schema_version": payload["schema_version"],
            "version": payload["version"],
            "platforms": payload["platforms"],
            "signature": {
                "algorithm": "ed25519",
                "key_id": key_id,
                "value": base64.b64encode(signature).decode("ascii"),
            },
        }
        validate_manifest(manifest)
        write_compact_json(args.output, manifest)
        print(f"signed manifest: {args.output}")
    except ToolchainError as exc:
        print(f"manifest signing failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
