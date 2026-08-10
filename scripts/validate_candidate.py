#!/usr/bin/env python3
"""Validate release files, hashes, and flat archive contents before promotion."""

from __future__ import annotations

import argparse
import re
import tempfile
from pathlib import Path

from release_lib import (
    CANDIDATE_ARCHIVE_MAX_MEMBERS,
    CANDIDATE_ARCHIVE_MAX_UNCOMPRESSED_BYTES,
    ToolchainError,
    check_sha256,
    inspect_zip,
    load_json,
    safe_destination,
    safe_extract_zip,
    safe_relpath,
    sha256_file,
    source_artifacts_by_kind,
    source_packages_by_id,
    validate_manifest,
    validate_source_config,
)


SUM_LINE = re.compile(r"^([a-f0-9]{64})  ([A-Za-z0-9._/+:-]+)$")


def verify_sum_file(directory: Path) -> None:
    sums = directory / "SHA256SUMS"
    if not sums.is_file() or sums.is_symlink():
        raise ToolchainError("candidate is missing a regular SHA256SUMS file")
    listed: dict[str, str] = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        match = SUM_LINE.fullmatch(line)
        if not match:
            raise ToolchainError(f"malformed SHA256SUMS line: {line!r}")
        relative = safe_relpath(match.group(2))
        if relative in listed:
            raise ToolchainError(f"duplicate SHA256SUMS entry: {relative}")
        listed[relative] = match.group(1)
    actual = set()
    for candidate in directory.rglob("*"):
        if candidate.is_symlink():
            raise ToolchainError(f"candidate contains symlink: {candidate}")
        if candidate.is_file() and candidate.name != "SHA256SUMS":
            relative = safe_relpath(candidate.relative_to(directory).as_posix())
            actual.add(relative)
            if relative not in listed:
                raise ToolchainError(f"candidate file is absent from SHA256SUMS: {relative}")
            check_sha256(candidate, listed[relative], relative)
    if set(listed) != actual:
        raise ToolchainError("SHA256SUMS lists missing or unexpected files")


def validate_channel(version: str, channel: str) -> None:
    prerelease = version.split("+", 1)[0].split("-", 1)
    is_prerelease = len(prerelease) == 2
    if channel == "stable" and is_prerelease:
        raise ToolchainError("stable promotion requires a non-prerelease SemVer version")
    if channel == "canary" and (not is_prerelease or not prerelease[1].startswith("canary")):
        raise ToolchainError("canary promotion requires a -canary prerelease version")


def validate_archive(directory: Path, manifest: dict, target: str) -> None:
    platform = next((item for item in manifest["platforms"] if item["target"] == target), None)
    if platform is None:
        raise ToolchainError(f"manifest does not contain requested target: {target}")
    archive_url = platform["archive"]["url"]
    if not archive_url.startswith("./"):
        raise ToolchainError("promotable candidate must use a relative archive URL")
    archive_name = safe_relpath(archive_url[2:])
    archive = directory / archive_name
    if not archive.is_file():
        raise ToolchainError(f"manifest archive is missing: {archive_name}")
    check_sha256(archive, platform["archive"]["sha256"], archive_name)
    if "size_bytes" in platform["archive"] and archive.stat().st_size != platform["archive"]["size_bytes"]:
        raise ToolchainError("manifest archive size does not match candidate")
    with tempfile.TemporaryDirectory(prefix="infield-candidate-") as temporary:
        staging = Path(temporary) / "archive"
        safe_extract_zip(
            archive,
            staging,
            max_members=CANDIDATE_ARCHIVE_MAX_MEMBERS,
            max_uncompressed_bytes=CANDIDATE_ARCHIVE_MAX_UNCOMPRESSED_BYTES,
        )
        listed_paths = set()
        for component in platform["components"]:
            listed_paths.add(component["path"])
            file_path = safe_destination(staging, component["path"])
            if not file_path.is_file() or file_path.is_symlink():
                raise ToolchainError(f"manifest component is absent or unsafe: {component['path']}")
            check_sha256(file_path, component["sha256"], component["kind"])
            if "size_bytes" in component and file_path.stat().st_size != component["size_bytes"]:
                raise ToolchainError(f"manifest size mismatch: {component['kind']}")
        for candidate in (staging / "bin").rglob("*") if (staging / "bin").is_dir() else []:
            if candidate.is_file() and candidate.relative_to(staging).as_posix() not in listed_paths:
                raise ToolchainError(f"archive includes unlisted executable-area file: {candidate}")
        if not (staging / "licenses" / "THIRD_PARTY_NOTICES.md").is_file():
            raise ToolchainError("archive is missing third-party notices")


def validate_channel_alias(directory: Path, manifest_path: Path, channel: str) -> None:
    """Require the stable endpoint asset to be exactly the signed versioned manifest."""

    alias = directory / "manifest.json"
    if channel == "canary":
        if alias.exists() or alias.is_symlink():
            raise ToolchainError("canary candidates must not publish the stable manifest.json alias")
        return
    if not alias.is_file() or alias.is_symlink():
        raise ToolchainError("stable candidate is missing a regular manifest.json alias")
    if alias.read_bytes() != manifest_path.read_bytes():
        raise ToolchainError("stable manifest.json alias is not byte-identical to its versioned manifest")
    validate_manifest(load_json(alias))


def validate_sbom(directory: Path, manifest: dict, target: str, source_config: dict) -> None:
    """Validate the SPDX package/file provenance emitted alongside the archive."""

    sbom_path = directory / f"infield-media-toolchain-v{manifest['version']}.spdx.json"
    sbom = load_json(sbom_path)
    if sbom.get("spdxVersion") != "SPDX-2.3" or not isinstance(sbom.get("packages"), list):
        raise ToolchainError("candidate SBOM is not an SPDX 2.3 package document")
    if not isinstance(sbom.get("files"), list) or not isinstance(sbom.get("relationships"), list):
        raise ToolchainError("candidate SBOM has no file or relationship inventory")
    platform = next((item for item in manifest["platforms"] if item["target"] == target), None)
    if platform is None:
        raise ToolchainError(f"manifest does not contain requested target {target} for SBOM validation")
    expected_namespace = (
        "https://github.com/Howard-Starfield/Infield-media-toolchain/spdx/"
        + manifest["version"]
        + "/"
        + target
        + "/"
        + platform["archive"]["sha256"]
    )
    if sbom.get("documentNamespace") != expected_namespace:
        raise ToolchainError("candidate SBOM document namespace is not bound to the immutable archive hash")
    packages = {
        package.get("SPDXID"): package
        for package in sbom["packages"]
        if isinstance(package, dict) and isinstance(package.get("SPDXID"), str)
    }
    files = {
        file.get("SPDXID"): file
        for file in sbom["files"]
        if isinstance(file, dict) and isinstance(file.get("SPDXID"), str)
    }
    relationships = {
        (
            relationship.get("spdxElementId"),
            relationship.get("relationshipType"),
            relationship.get("relatedSpdxElement"),
        )
        for relationship in sbom["relationships"]
        if isinstance(relationship, dict)
    }
    if len(packages) != len(sbom["packages"]) or len(files) != len(sbom["files"]):
        raise ToolchainError("candidate SBOM has duplicate or malformed package/file identifiers")
    if len(relationships) != len(sbom["relationships"]):
        raise ToolchainError("candidate SBOM has duplicate or malformed relationships")

    source_artifacts = source_artifacts_by_kind(source_config, target)
    source_packages = source_packages_by_id(source_config, target)
    expected_package_ids = {"SPDXRef-Package-Toolchain"} | {
        f"SPDXRef-Source-{source_id}" for source_id in source_packages
    }
    if set(packages) != expected_package_ids:
        raise ToolchainError("candidate SBOM package inventory does not exactly match reviewed upstream sources")

    toolchain = packages["SPDXRef-Package-Toolchain"]
    if (
        toolchain.get("name") != f"infield-media-toolchain-{manifest['version']}-{target}"
        or toolchain.get("versionInfo") != manifest["version"]
        or toolchain.get("downloadLocation") != "NOASSERTION"
        or toolchain.get("filesAnalyzed") is not False
        or toolchain.get("licenseConcluded") != "NOASSERTION"
        or toolchain.get("licenseDeclared") != "NOASSERTION"
    ):
        raise ToolchainError("candidate SBOM toolchain package metadata is invalid")
    expected_archive_checksum = [{"algorithm": "SHA256", "checksumValue": platform["archive"]["sha256"]}]
    if toolchain.get("checksums") != expected_archive_checksum:
        raise ToolchainError("candidate SBOM toolchain checksum does not match the signed archive")
    expected_relationships = {
        ("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Package-Toolchain"),
    }

    for source_id, source in source_packages.items():
        spdx_id = f"SPDXRef-Source-{source_id}"
        source_package = packages[spdx_id]
        if (
            source_package.get("filesAnalyzed") is not False
            or source_package.get("name") != source["name"]
            or source_package.get("versionInfo") != source["version"]
            or source_package.get("downloadLocation") != source["download_location"]
            or source_package.get("licenseConcluded") != source["license"]
            or source_package.get("licenseDeclared") != source["license"]
        ):
            raise ToolchainError(f"candidate SBOM source package is invalid: {source_id}")
        expected_relationships.add(("SPDXRef-Package-Toolchain", "DEPENDS_ON", spdx_id))

    expected_file_ids = {f"SPDXRef-File-{component['kind']}" for component in platform["components"]}
    if set(files) != expected_file_ids:
        raise ToolchainError("candidate SBOM file inventory does not exactly match v1 components")
    for component in platform["components"]:
        kind = component["kind"]
        source = source_artifacts[kind]["source_package"]
        file_id = f"SPDXRef-File-{kind}"
        file = files[file_id]
        if (
            file.get("fileName") != component["path"]
            or file.get("licenseConcluded") != source["file_license_concluded"]
        ):
            raise ToolchainError(f"candidate SBOM file provenance is invalid: {kind}")
        expected_checksum = [{"algorithm": "SHA256", "checksumValue": component["sha256"]}]
        if file.get("checksums") != expected_checksum or file.get("licenseInfoInFiles") != ["NOASSERTION"]:
            raise ToolchainError(f"candidate SBOM file integrity is invalid: {kind}")
        source_package = f"SPDXRef-Source-{source['id']}"
        expected_relationships.add((file_id, "GENERATED_FROM", source_package))
    if relationships != expected_relationships:
        raise ToolchainError(
            "candidate SBOM relationships must exactly describe standalone files "
            "without CONTAINS in filesAnalyzed:false packages"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--sources", type=Path, default=Path("config/sources.json"))
    parser.add_argument("--version", required=True)
    parser.add_argument("--channel", choices=("stable", "canary"), required=True)
    parser.add_argument("--target", default="windows-x86_64")
    args = parser.parse_args()
    try:
        directory = args.directory.resolve()
        if not directory.is_dir():
            raise ToolchainError(f"candidate directory does not exist: {directory}")
        manifest_path = directory / f"infield-media-toolchain-manifest-v{args.version}.json"
        manifest = load_json(manifest_path)
        validate_manifest(manifest)
        source_config = validate_source_config(load_json(args.sources))
        if manifest["version"] != args.version:
            raise ToolchainError("candidate manifest version does not match requested version")
        validate_channel(args.version, args.channel)
        verify_sum_file(directory)
        validate_channel_alias(directory, manifest_path, args.channel)
        validate_archive(directory, manifest, args.target)
        validate_sbom(directory, manifest, args.target, source_config)
        archive_name = manifest["platforms"][0]["archive"]["url"].removeprefix("./")
        expected_files = {
            archive_name,
            f"infield-media-toolchain-manifest-v{args.version}.json",
            f"infield-media-toolchain-v{args.version}.spdx.json",
            "SHA256SUMS",
        }
        if args.channel == "stable":
            expected_files.add("manifest.json")
        actual_files = {
            candidate.relative_to(directory).as_posix()
            for candidate in directory.rglob("*")
            if candidate.is_file() and not candidate.is_symlink()
        }
        if actual_files != expected_files:
            raise ToolchainError(
                "candidate contains an unexpected release file set: "
                f"expected {sorted(expected_files)}, got {sorted(actual_files)}"
            )
        print(f"candidate validation passed: {args.version} {args.channel} {args.target}")
    except ToolchainError as exc:
        print(f"candidate validation failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
