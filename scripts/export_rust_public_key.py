#!/usr/bin/env python3
"""Convert a reviewed Ed25519 PEM public key into Infield's raw-key trust entry."""

from __future__ import annotations

import argparse
import base64
import hashlib
import shutil
import subprocess
from pathlib import Path

from release_lib import KEY_ID_RE, ToolchainError


# RFC 8410 SubjectPublicKeyInfo prefix for an Ed25519 public key. The remaining
# 32 bytes are exactly what ed25519-dalek::VerifyingKey::from_bytes expects.
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def raw_ed25519_public_key_from_der(der: bytes) -> bytes:
    if len(der) != len(ED25519_SPKI_PREFIX) + 32 or not der.startswith(ED25519_SPKI_PREFIX):
        raise ToolchainError("public key is not an Ed25519 SubjectPublicKeyInfo value")
    return der[len(ED25519_SPKI_PREFIX) :]


def raw_ed25519_public_key_from_pem(public_key: Path) -> bytes:
    if not public_key.is_file() or public_key.is_symlink():
        raise ToolchainError(f"reviewed public key is missing or unsafe: {public_key}")
    openssl = shutil.which("openssl")
    if not openssl:
        raise ToolchainError("OpenSSL is required to convert the reviewed PEM public key")
    try:
        completed = subprocess.run(
            [openssl, "pkey", "-pubin", "-in", str(public_key), "-pubout", "-outform", "DER"],
            check=False,
            capture_output=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolchainError("timed out reading the reviewed PEM public key") from exc
    if completed.returncode != 0:
        raise ToolchainError(f"OpenSSL could not parse reviewed PEM public key: {completed.stderr.decode().strip()}")
    return raw_ed25519_public_key_from_der(completed.stdout)


def render_rust_trust_entry(key_id: str, raw_key: bytes, pem_bytes: bytes) -> str:
    raw_base64 = base64.b64encode(raw_key).decode("ascii")
    return f'(\"{key_id}\", \"{raw_base64}\"),\n// PEM SHA-256: {hashlib.sha256(pem_bytes).hexdigest()}'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--format", choices=("raw-base64", "rust"), default="rust")
    args = parser.parse_args()
    try:
        if not KEY_ID_RE.fullmatch(args.key_id):
            raise ToolchainError("key-id is invalid")
        raw = raw_ed25519_public_key_from_pem(args.public_key)
        raw_base64 = base64.b64encode(raw).decode("ascii")
        if args.format == "raw-base64":
            print(raw_base64)
        else:
            print(render_rust_trust_entry(args.key_id, raw, args.public_key.read_bytes()))
    except ToolchainError as exc:
        print(f"Rust trust bootstrap failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
