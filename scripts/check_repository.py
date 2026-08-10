#!/usr/bin/env python3
"""Reject release binaries and unreviewed credential/key material in repository source."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from release_lib import ToolchainError


# This intentionally has just two exceptions.  The manifest PEM is the reviewed
# Infield trust bootstrap, and the yt-dlp OpenPGP key is the reviewed upstream
# verifier key.  Every other key-looking file or public-key payload is rejected.
ALLOWED_PUBLIC_KEY_PATHS = frozenset(
    {
        "keys/manifest-signing.pub",
        "third_party/keys/yt-dlp-public.key",
    }
)
FORBIDDEN_BINARY_SUFFIXES = (
    ".exe",
    ".dll",
    ".zip",
    ".7z",
    ".rar",
    ".tar",
    ".gz",
    ".xz",
    ".bz2",
    ".zst",
    ".msi",
    ".dmg",
    ".deb",
    ".rpm",
    ".iso",
)
KEY_MATERIAL_SUFFIXES = (
    ".key",
    ".pem",
    ".der",
    ".crt",
    ".cer",
    ".pub",
    ".asc",
    ".pgp",
    ".gpg",
    ".p8",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----")
PUBLIC_KEY_RE = re.compile(
    r"-----BEGIN (?:(?:PGP|OPENSSH) )?(?:PUBLIC KEY(?: BLOCK)?|CERTIFICATE)-----"
)
OPENSSH_PRIVATE_RE = re.compile(r"openssh-key" + r"-v1")
OPENSSH_PUBLIC_RE = re.compile(
    r"(?m)^ssh-(?:ed25519|rsa|ecdsa-[A-Za-z0-9@._+-]+)\s+[A-Za-z0-9+/]{32,}={0,3}(?:\s|$)"
)
TOKEN_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)
SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"(?im)^\s*[A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PRIVATE_KEY|API_KEY)[A-Z0-9_]*\s*[:=]\s*(.+?)\s*$"
)
MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024


def _looks_like_placeholder(value: str) -> bool:
    normalized = value.strip().lower()
    return (
        not normalized
        or normalized.startswith("${{")
        or normalized.startswith("$")
        or normalized.startswith("<")
        or normalized.startswith("example")
        or normalized.startswith("your-")
        or normalized in {"redacted", "replace-me", "changeme", "..."}
    )


def scan_source_file(root: Path, relative: Path) -> list[str]:
    """Return policy violations for one non-ignored repository source file."""

    normalized = relative.as_posix()
    path = root / relative
    violations: list[str] = []
    if not path.is_file() or path.is_symlink():
        return [f"unsafe or missing repository source path: {normalized}"]
    suffix = path.suffix.lower()
    if suffix in FORBIDDEN_BINARY_SUFFIXES:
        violations.append(f"forbidden binary/archive extension: {normalized}")
    if suffix in KEY_MATERIAL_SUFFIXES and normalized not in ALLOWED_PUBLIC_KEY_PATHS:
        violations.append(f"unapproved key-material extension: {normalized}")
    try:
        data = path.read_bytes()
    except OSError as exc:
        return [f"cannot read repository source path {normalized}: {exc}"]
    if len(data) > MAX_SOURCE_FILE_BYTES:
        return violations + [f"repository source file exceeds scan limit: {normalized}"]
    text = data.decode("utf-8", errors="ignore")
    if PRIVATE_KEY_RE.search(text) or OPENSSH_PRIVATE_RE.search(text):
        violations.append(f"private key material: {normalized}")
    if (PUBLIC_KEY_RE.search(text) or OPENSSH_PUBLIC_RE.search(text)) and normalized not in ALLOWED_PUBLIC_KEY_PATHS:
        violations.append(f"unapproved public key material: {normalized}")
    if any(pattern.search(text) for pattern in TOKEN_PATTERNS):
        violations.append(f"credential-shaped token: {normalized}")
    for match in SENSITIVE_ASSIGNMENT_RE.finditer(text):
        if not _looks_like_placeholder(match.group(1)):
            violations.append(f"literal sensitive assignment: {normalized}")
            break
    return violations


def repository_source_paths(root: Path) -> list[Path]:
    """Return every tracked or non-ignored source path, including unstaged files."""

    completed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    paths: set[Path] = set()
    for raw in completed.stdout.split(b"\0"):
        if not raw:
            continue
        relative = Path(raw.decode("utf-8"))
        if relative.is_absolute() or ".." in relative.parts:
            raise ToolchainError(f"unsafe Git source path: {relative}")
        paths.add(relative)
    return sorted(paths, key=lambda path: path.as_posix())


def scan_repository(root: Path) -> tuple[list[Path], list[str]]:
    paths = repository_source_paths(root)
    violations = [
        violation
        for relative in paths
        for violation in scan_source_file(root, relative)
    ]
    return paths, violations


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    try:
        paths, violations = scan_repository(root)
        if violations:
            raise ToolchainError("repository source policy violations: " + "; ".join(sorted(set(violations))))
        print(f"repository source-only check passed: {len(paths)} tracked or non-ignored source files")
    except (OSError, UnicodeDecodeError, subprocess.CalledProcessError, ToolchainError) as exc:
        print(f"repository source-only check failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
