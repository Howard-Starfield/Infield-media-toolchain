#!/usr/bin/env python3
"""Validate release-tag and draft-release metadata before publication."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from release_lib import MAX_VERSION_BYTES, SEMVER_RE, ToolchainError, load_json


def stable_core_version(version: Any, *, label: str) -> tuple[int, int, int]:
    """Parse a stable SemVer into its precedence-bearing core tuple.

    Build metadata deliberately has no effect here: a release tagged
    ``v1.2.3+second`` must not replace or be replaced by ``v1.2.3+first`` on
    the stable endpoint.
    """

    if (
        not isinstance(version, str)
        or len(version.encode("utf-8")) > MAX_VERSION_BYTES
        or not (match := SEMVER_RE.fullmatch(version))
    ):
        raise ToolchainError(f"{label} must be SemVer and no longer than 120 UTF-8 bytes")
    if "-" in version.split("+", 1)[0]:
        raise ToolchainError(f"{label} must be a non-prerelease SemVer version")
    return tuple(int(match.group(index)) for index in (1, 2, 3))


def latest_stable_core_version(value: Any) -> tuple[int, int, int]:
    """Validate the GitHub `releases/latest` response before comparing it."""

    if not isinstance(value, dict):
        raise ToolchainError("latest stable release response must be an object")
    if value.get("draft") is not False or value.get("prerelease") is not False:
        raise ToolchainError("latest release is not a published non-prerelease stable release")
    tag = value.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("v"):
        raise ToolchainError("latest stable release tag must be a v-prefixed stable SemVer")
    return stable_core_version(tag[1:], label="latest stable release tag")


def require_stable_core_upgrade(requested_version: Any, latest_release: Any) -> None:
    """Require a requested stable core version strictly above GitHub latest."""

    requested = stable_core_version(requested_version, label="requested stable version")
    latest = latest_stable_core_version(latest_release)
    if requested <= latest:
        raise ToolchainError(
            "requested stable core version must be strictly greater than the current "
            "latest stable release; build metadata does not affect this comparison"
        )


def latest_manifest_asset_id(latest_release: Any, expected_version: Any) -> int:
    """Validate that GitHub latest is exactly a just-published stable release."""

    expected_core = stable_core_version(expected_version, label="expected stable version")
    latest_core = latest_stable_core_version(latest_release)
    if latest_core != expected_core or latest_release.get("tag_name") != f"v{expected_version}":
        raise ToolchainError("GitHub latest release tag does not exactly match the published stable version")
    assets = latest_release.get("assets")
    if not isinstance(assets, list):
        raise ToolchainError("GitHub latest release has no asset inventory")
    manifests = [
        asset
        for asset in assets
        if isinstance(asset, dict) and asset.get("name") == "manifest.json"
    ]
    if len(manifests) != 1:
        raise ToolchainError("GitHub latest release must contain exactly one manifest.json asset")
    manifest = manifests[0]
    asset_id = manifest.get("id")
    if manifest.get("state") != "uploaded" or type(asset_id) is not int or asset_id < 1:
        raise ToolchainError("GitHub latest manifest.json asset is not an uploaded asset with a numeric ID")
    return asset_id


def validate_latest_release_unchanged(
    latest_release: Any,
    *,
    expected_release_id: int,
    expected_tag: str,
) -> None:
    """Require a canary publication to preserve the exact stable latest identity."""

    latest_stable_core_version(latest_release)
    if type(expected_release_id) is not int or expected_release_id < 1:
        raise ToolchainError("expected latest release ID must be a positive integer")
    if latest_release.get("id") != expected_release_id:
        raise ToolchainError("canary publication changed the latest release ID")
    if latest_release.get("tag_name") != expected_tag:
        raise ToolchainError("canary publication changed the latest release tag")


def validate_tag_reference(value: Any, expected_sha: str, tag: str) -> None:
    if not isinstance(value, dict):
        raise ToolchainError("release tag response must be an object")
    if value.get("ref") != f"refs/tags/{tag}":
        raise ToolchainError("release tag name does not match the requested version")
    target = value.get("object")
    if not isinstance(target, dict):
        raise ToolchainError("release tag has no target object")
    if target.get("type") != "commit" or target.get("sha") != expected_sha:
        raise ToolchainError("release tag is not a lightweight tag at the verified candidate source SHA")


def _candidate_assets(candidate_directory: Path) -> dict[str, int]:
    if not candidate_directory.is_dir():
        raise ToolchainError(f"candidate directory does not exist: {candidate_directory}")
    assets: dict[str, int] = {}
    for candidate in candidate_directory.iterdir():
        if not candidate.is_file() or candidate.is_symlink():
            raise ToolchainError(f"candidate asset is missing or unsafe: {candidate}")
        if candidate.name in assets:
            raise ToolchainError(f"candidate has duplicate asset name: {candidate.name}")
        assets[candidate.name] = candidate.stat().st_size
    if not assets:
        raise ToolchainError("candidate has no release assets")
    return assets


def validate_asset_directory_bytes(candidate_directory: Path, remote_directory: Path) -> None:
    """Require every downloaded release asset to exactly equal its candidate byte stream."""

    expected_assets = _candidate_assets(candidate_directory)
    remote_assets = _candidate_assets(remote_directory)
    if set(remote_assets) != set(expected_assets):
        raise ToolchainError(
            "downloaded release asset set does not exactly match candidate: "
            f"expected {sorted(expected_assets)}, got {sorted(remote_assets)}"
        )
    for name in sorted(expected_assets):
        candidate = candidate_directory / name
        remote = remote_directory / name
        with candidate.open("rb") as candidate_handle, remote.open("rb") as remote_handle:
            while True:
                candidate_chunk = candidate_handle.read(1024 * 1024)
                remote_chunk = remote_handle.read(1024 * 1024)
                if candidate_chunk != remote_chunk:
                    raise ToolchainError(f"downloaded release asset is not byte-identical to candidate: {name}")
                if not candidate_chunk:
                    break


def validate_release(
    value: Any,
    *,
    candidate_directory: Path,
    version: str,
    channel: str,
    expect_draft: bool,
    allow_partial_assets: bool,
) -> set[str]:
    if not isinstance(value, dict):
        raise ToolchainError("release response must be an object")
    tag = f"v{version}"
    if value.get("tag_name") != tag:
        raise ToolchainError("release tag does not match the requested version")
    if not isinstance(value.get("target_commitish"), str) or not value["target_commitish"]:
        raise ToolchainError("release has no target metadata")
    if value.get("draft") is not expect_draft:
        state = "draft" if expect_draft else "published"
        raise ToolchainError(f"release is not in the expected {state} state")
    if value.get("prerelease") is not (channel == "canary"):
        raise ToolchainError("release prerelease state does not match its channel")
    remote_assets = value.get("assets")
    if not isinstance(remote_assets, list):
        raise ToolchainError("release assets must be an array")
    expected_assets = _candidate_assets(candidate_directory)
    observed: dict[str, int] = {}
    for asset in remote_assets:
        if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
            raise ToolchainError("release asset metadata is invalid")
        name = asset["name"]
        if name in observed:
            raise ToolchainError(f"release has duplicate asset name: {name}")
        if asset.get("state") != "uploaded" or type(asset.get("size")) is not int:
            raise ToolchainError(f"release asset is not an uploaded regular asset: {name}")
        observed[name] = asset["size"]
    if not set(observed).issubset(expected_assets):
        unexpected = sorted(set(observed) - set(expected_assets))
        raise ToolchainError(f"release contains unexpected assets: {unexpected}")
    for name, size in observed.items():
        if size != expected_assets[name]:
            raise ToolchainError(f"release asset size does not match candidate: {name}")
    if not allow_partial_assets and observed != expected_assets:
        raise ToolchainError(
            "release asset set does not exactly match candidate: "
            f"expected {sorted(expected_assets)}, got {sorted(observed)}"
        )
    return set(observed)


def validate_cleanup_release_identity(
    value: Any,
    *,
    release_id: int,
    version: str,
    channel: str,
) -> None:
    """Bind cleanup to the exact hidden release created by this workflow run."""

    if not isinstance(value, dict):
        raise ToolchainError("cleanup release response must be an object")
    if type(release_id) is not int or release_id < 1 or value.get("id") != release_id:
        raise ToolchainError("cleanup release ID does not match the created release")
    if value.get("tag_name") != f"v{version}":
        raise ToolchainError("cleanup release tag does not match the requested version")
    if value.get("draft") is not True:
        raise ToolchainError("cleanup release is no longer a hidden draft")
    if value.get("prerelease") is not (channel == "canary"):
        raise ToolchainError("cleanup release prerelease state does not match its channel")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    tag_parser = subparsers.add_parser("tag")
    tag_parser.add_argument("--json", type=Path, required=True)
    tag_parser.add_argument("--expected-sha", required=True)
    tag_parser.add_argument("--tag", required=True)
    release_parser = subparsers.add_parser("release")
    release_parser.add_argument("--json", type=Path, required=True)
    release_parser.add_argument("--candidate-directory", type=Path, required=True)
    release_parser.add_argument("--version", required=True)
    release_parser.add_argument("--channel", choices=("stable", "canary"), required=True)
    release_parser.add_argument("--expect-draft", choices=("true", "false"), required=True)
    release_parser.add_argument("--allow-partial-assets", action="store_true")
    stable_upgrade_parser = subparsers.add_parser("stable-upgrade")
    stable_upgrade_parser.add_argument("--json", type=Path, required=True)
    stable_upgrade_parser.add_argument("--requested-version", required=True)
    latest_parser = subparsers.add_parser("latest")
    latest_parser.add_argument("--json", type=Path, required=True)
    latest_parser.add_argument("--expected-version", required=True)
    latest_unchanged_parser = subparsers.add_parser("latest-unchanged")
    latest_unchanged_parser.add_argument("--json", type=Path, required=True)
    latest_unchanged_parser.add_argument("--release-id", type=int, required=True)
    latest_unchanged_parser.add_argument("--tag", required=True)
    assets_parser = subparsers.add_parser("assets")
    assets_parser.add_argument("--candidate-directory", type=Path, required=True)
    assets_parser.add_argument("--remote-directory", type=Path, required=True)
    cleanup_parser = subparsers.add_parser("cleanup")
    cleanup_parser.add_argument("--json", type=Path, required=True)
    cleanup_parser.add_argument("--release-id", type=int, required=True)
    cleanup_parser.add_argument("--version", required=True)
    cleanup_parser.add_argument("--channel", choices=("stable", "canary"), required=True)
    args = parser.parse_args()
    try:
        if args.command == "assets":
            validate_asset_directory_bytes(args.candidate_directory, args.remote_directory)
            print(f"release publication metadata validated: {args.command}")
            return 0
        value = load_json(args.json)
        if args.command == "tag":
            validate_tag_reference(value, args.expected_sha, args.tag)
        elif args.command == "release":
            validate_release(
                value,
                candidate_directory=args.candidate_directory,
                version=args.version,
                channel=args.channel,
                expect_draft=args.expect_draft == "true",
                allow_partial_assets=args.allow_partial_assets,
            )
        elif args.command == "stable-upgrade":
            require_stable_core_upgrade(args.requested_version, value)
        elif args.command == "latest":
            print(latest_manifest_asset_id(value, args.expected_version))
            return 0
        elif args.command == "latest-unchanged":
            validate_latest_release_unchanged(
                value,
                expected_release_id=args.release_id,
                expected_tag=args.tag,
            )
        elif args.command == "cleanup":
            validate_cleanup_release_identity(
                value,
                release_id=args.release_id,
                version=args.version,
                channel=args.channel,
            )
        print(f"release publication metadata validated: {args.command}")
    except ToolchainError as exc:
        print(f"release publication validation failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
