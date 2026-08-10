#!/usr/bin/env python3
"""Fetch pinned upstream material and verify checksums/signatures before packaging."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from release_lib import (
    ToolchainError,
    check_sha256,
    load_json,
    validate_source_config,
    write_compact_json,
)


USER_AGENT = "Infield-media-toolchain-fetcher/1"
CHECKSUM_LINE = re.compile(r"^([A-Fa-f0-9]{64})\s+[* ]?(.+?)\s*$")
POWERSHELL_CHECKSUM_FIELD = re.compile(
    r"^\s*(Algorithm|Hash|Path)\s*:\s*(.*?)\s*$", re.IGNORECASE
)
GNUPG_VALID_SIG_PREFIX = "[GNUPG:] VALIDSIG "
GNUPG_FINGERPRINT_RE = re.compile(r"^[A-F0-9]{40}$")
GNUPG_DATE_RE = re.compile(r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]+)$")
GNUPG_DECIMAL_RE = re.compile(r"^[0-9]+$")
GNUPG_SIGNATURE_CLASS_RE = re.compile(r"^[0-9A-F]{2}$")
DOWNLOAD_SOCKET_TIMEOUT_SECONDS = 30
DOWNLOAD_TOTAL_TIMEOUT_SECONDS = 20 * 60
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024 * 1024
MAX_METADATA_BYTES = 16 * 1024 * 1024


def download_https(url: str, destination: Path, *, max_bytes: int, label: str) -> None:
    if urlsplit(url).scheme != "https":
        raise ToolchainError(f"refusing non-HTTPS URL: {url}")
    if max_bytes < 1:
        raise ToolchainError(f"download limit must be positive for {label}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".partial")
    temporary.unlink(missing_ok=True)
    request = Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(request, timeout=DOWNLOAD_SOCKET_TIMEOUT_SECONDS) as response, temporary.open("xb") as output:
            final_url = response.geturl()
            if urlsplit(final_url).scheme != "https":
                raise ToolchainError(f"redirected away from HTTPS: {final_url}")
            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                try:
                    advertised_bytes = int(content_length)
                except ValueError as exc:
                    raise ToolchainError(f"invalid Content-Length for {label}: {content_length!r}") from exc
                if advertised_bytes < 0 or advertised_bytes > max_bytes:
                    raise ToolchainError(
                        f"download exceeds {max_bytes} byte limit for {label}: {advertised_bytes}"
                    )
            deadline = time.monotonic() + DOWNLOAD_TOTAL_TIMEOUT_SECONDS
            downloaded = 0
            while True:
                if time.monotonic() > deadline:
                    raise ToolchainError(
                        f"download exceeded {DOWNLOAD_TOTAL_TIMEOUT_SECONDS}s limit for {label}"
                    )
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                downloaded += len(chunk)
                if downloaded > max_bytes:
                    raise ToolchainError(
                        f"download exceeds {max_bytes} byte limit for {label}"
                    )
                output.write(chunk)
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _sidecar_basename(value: str) -> str:
    return value.replace("\\", "/").rsplit("/", 1)[-1]


def _powershell_checksum_matches(text: str, expected_entry: str, sidecar: Path) -> list[str]:
    """Parse the exact three-field PowerShell Format-List output used by Deno.

    Deno's Windows ``.sha256sum`` assets are not POSIX ``sha256sum`` lines. At
    v2.9.5 the sidecar contains ``Algorithm : SHA256``, ``Hash : ...``, and a
    Windows ``Path : C:\\...`` field. Treat any partial or duplicated field set
    as an integrity failure instead of guessing at a checksum.
    """

    fields: dict[str, str] = {}
    saw_field = False
    for line in text.splitlines():
        match = POWERSHELL_CHECKSUM_FIELD.match(line)
        if not match:
            continue
        saw_field = True
        field = match.group(1).casefold()
        if field in fields:
            raise ToolchainError(f"duplicate PowerShell checksum field {field!r} in {sidecar.name}")
        fields[field] = match.group(2)
    if not saw_field:
        return []
    if set(fields) != {"algorithm", "hash", "path"}:
        raise ToolchainError(f"incomplete PowerShell checksum record in {sidecar.name}")
    if fields["algorithm"].casefold() != "sha256":
        raise ToolchainError(f"unsupported PowerShell checksum algorithm in {sidecar.name}")
    if not re.fullmatch(r"[A-Fa-f0-9]{64}", fields["hash"]):
        raise ToolchainError(f"invalid PowerShell SHA-256 value in {sidecar.name}")
    if _sidecar_basename(fields["path"]) != expected_entry:
        return []
    return [fields["hash"].lower()]


def checksum_from_sidecar(sidecar: Path, expected_entry: str) -> str:
    try:
        text = sidecar.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        text = sidecar.read_text(encoding="ascii")
    matches: list[str] = []
    for line in text.splitlines():
        match = CHECKSUM_LINE.match(line)
        if not match:
            continue
        entry = _sidecar_basename(match.group(2))
        if entry == expected_entry:
            matches.append(match.group(1).lower())
    matches.extend(_powershell_checksum_matches(text, expected_entry, sidecar))
    if len(matches) != 1:
        raise ToolchainError(
            f"expected exactly one checksum entry for {expected_entry!r} in {sidecar.name}, found {len(matches)}"
        )
    return matches[0]


def valid_signature_fingerprints(status: str) -> list[str]:
    """Return the primary signer fingerprint from strict GnuPG ``VALIDSIG`` records.

    A detached signature may be made by a signing subkey. GnuPG therefore emits
    its subkey fingerprint first and, when available, the primary-key fingerprint
    as the final field. Source pins identify the reviewed primary key, so prefer
    that final field and require the documented status record shape rather than
    splitting an arbitrary status line at a guessed index.
    """

    fingerprints: list[str] = []
    for line in status.splitlines():
        if not line.startswith(GNUPG_VALID_SIG_PREFIX):
            continue
        fields = line.split()
        if len(fields) not in (11, 12) or fields[:2] != ["[GNUPG:]", "VALIDSIG"]:
            raise ToolchainError(f"malformed GnuPG VALIDSIG status record: {line!r}")
        signing_fingerprint = fields[2]
        creation_date = fields[3]
        numeric_fields = fields[4:10]
        signature_class = fields[10]
        primary_fingerprint = fields[11] if len(fields) == 12 else signing_fingerprint
        if (
            not GNUPG_FINGERPRINT_RE.fullmatch(signing_fingerprint)
            or not GNUPG_DATE_RE.fullmatch(creation_date)
            or not all(GNUPG_DECIMAL_RE.fullmatch(field) for field in numeric_fields)
            or not GNUPG_SIGNATURE_CLASS_RE.fullmatch(signature_class)
            or not GNUPG_FINGERPRINT_RE.fullmatch(primary_fingerprint)
        ):
            raise ToolchainError(f"malformed GnuPG VALIDSIG status record: {line!r}")
        fingerprints.append(primary_fingerprint)
    return fingerprints


def verify_openpgp_checksum(
    checksum_file: Path, signature_file: Path, key_file: Path, expected_fingerprint: str
) -> None:
    gpg = shutil.which("gpg")
    if not gpg:
        raise ToolchainError("GnuPG is required for this upstream signature verification")
    if not key_file.is_file():
        raise ToolchainError(f"reviewed upstream public key is missing: {key_file}")
    with tempfile.TemporaryDirectory(prefix="infield-gpg-") as temporary:
        home = Path(temporary)
        try:
            imported = subprocess.run(
                [gpg, "--batch", "--homedir", str(home), "--import", str(key_file)],
                text=True,
                capture_output=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired as exc:
            raise ToolchainError("timed out importing upstream signing key") from exc
        if imported.returncode != 0:
            raise ToolchainError(f"could not import upstream signing key: {imported.stderr.strip()}")
        try:
            verified = subprocess.run(
                [
                    gpg,
                    "--batch",
                    "--homedir",
                    str(home),
                    "--status-fd",
                    "1",
                    "--verify",
                    str(signature_file),
                    str(checksum_file),
                ],
                text=True,
                capture_output=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired as exc:
            raise ToolchainError("timed out verifying upstream checksum signature") from exc
        if verified.returncode != 0:
            raise ToolchainError(f"upstream checksum signature failed: {verified.stderr.strip()}")
        fingerprints = valid_signature_fingerprints(verified.stdout)
        if fingerprints != [expected_fingerprint]:
            raise ToolchainError(
                "upstream checksum signer fingerprint mismatch: "
                f"expected {expected_fingerprint}, got {fingerprints}"
            )


def fetch_verified_file(
    url: str, destination: Path, expected_sha256: str, label: str, *, max_bytes: int
) -> None:
    if destination.exists():
        check_sha256(destination, expected_sha256, label)
        return
    download_https(url, destination, max_bytes=max_bytes, label=label)
    check_sha256(destination, expected_sha256, label)


def fetch_platform(config: dict, target: str, output: Path, repository_root: Path) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    seen_names: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="infield-upstream-") as temporary:
        verification_root = Path(temporary)
        for component in config["components"]:
            platform = component["platforms"].get(target)
            if platform is None:
                raise ToolchainError(f"component {component['id']} has no {target} source")
            for artifact in platform["artifacts"]:
                filename = artifact["filename"]
                if filename in seen_names:
                    raise ToolchainError(f"duplicate fetched filename: {filename}")
                seen_names.add(filename)
                checksum = artifact["upstream_checksum"]
                checksum_file = verification_root / f"{artifact['id']}-{checksum['filename']}"
                download_https(
                    checksum["url"],
                    checksum_file,
                    max_bytes=MAX_METADATA_BYTES,
                    label=f"checksum sidecar for {filename}",
                )
                upstream_hash = checksum_from_sidecar(checksum_file, checksum["expected_entry"])
                if upstream_hash != artifact["sha256"]:
                    raise ToolchainError(
                        f"upstream checksum disagrees with reviewed pin for {filename}: "
                        f"{upstream_hash} != {artifact['sha256']}"
                    )
                signature = checksum.get("signature")
                if signature:
                    signature_file = verification_root / f"{artifact['id']}.sig"
                    download_https(
                        signature["url"],
                        signature_file,
                        max_bytes=MAX_METADATA_BYTES,
                        label=f"checksum signature for {filename}",
                    )
                    verify_openpgp_checksum(
                        checksum_file,
                        signature_file,
                        repository_root / signature["key_path"],
                        signature["fingerprint"],
                    )
                destination = output / filename
                fetch_verified_file(
                    artifact["url"],
                    destination,
                    artifact["sha256"],
                    filename,
                    max_bytes=MAX_ARTIFACT_BYTES,
                )
                records.append(
                    {
                        "component": component["id"],
                        "filename": filename,
                        "sha256": artifact["sha256"],
                    }
                )
            for supplemental in platform["supplemental_files"]:
                filename = supplemental["filename"]
                if filename in seen_names:
                    raise ToolchainError(f"duplicate fetched filename: {filename}")
                seen_names.add(filename)
                destination = output / filename
                fetch_verified_file(
                    supplemental["url"],
                    destination,
                    supplemental["sha256"],
                    filename,
                    max_bytes=MAX_METADATA_BYTES,
                )
                records.append(
                    {
                        "component": component["id"],
                        "filename": filename,
                        "sha256": supplemental["sha256"],
                    }
                )
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=Path("config/sources.json"))
    parser.add_argument("--platform", default="windows-x86_64")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    repository_root = Path(__file__).resolve().parents[1]
    try:
        config = validate_source_config(load_json(args.sources))
        if args.platform not in config["default_platforms"]:
            raise ToolchainError(f"unsupported configured platform: {args.platform}")
        args.output.mkdir(parents=True, exist_ok=True)
        records = fetch_platform(config, args.platform, args.output, repository_root)
        write_compact_json(args.output / "fetched-index.json", {"platform": args.platform, "files": records})
        print(f"fetched and verified {len(records)} source files for {args.platform}")
    except ToolchainError as exc:
        print(f"source fetch failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
