#!/usr/bin/env python3
"""Create deterministic, flat per-platform release archives and unsigned payloads."""

from __future__ import annotations

import argparse
import shutil
import tempfile
from pathlib import Path

from release_lib import (
    KNOWN_COMPONENT_KINDS,
    ToolchainError,
    check_sha256,
    deterministic_zip,
    load_json,
    safe_destination,
    safe_extract_zip,
    safe_relpath,
    sha256_file,
    validate_payload,
    validate_source_config,
    write_compact_json,
)


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def copy_checked(source: Path, destination: Path) -> None:
    if not source.is_file() or source.is_symlink():
        raise ToolchainError(f"required regular file is missing: {source}")
    if destination.exists():
        raise ToolchainError(f"packaging layout has duplicate destination: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def stage_mapping(
    source: Path, mapping: dict, staging: Path, components: dict[str, dict]
) -> None:
    destination_rel = safe_relpath(mapping["destination"])
    destination = safe_destination(staging, destination_rel)
    copy_checked(source, destination)
    kind = mapping.get("kind")
    if kind:
        if kind in components:
            raise ToolchainError(f"duplicate staged v1 component: {kind}")
        components[kind] = {
            "kind": kind,
            "path": destination_rel,
            "sha256": sha256_file(destination),
            "size_bytes": destination.stat().st_size,
        }


def stage_artifact(
    artifact: dict, downloads: Path, staging: Path, scratch: Path, components: dict[str, dict]
) -> None:
    input_file = downloads / artifact["filename"]
    if not input_file.is_file():
        raise ToolchainError(f"downloaded artifact is missing: {input_file}")
    check_sha256(input_file, artifact["sha256"], artifact["filename"])
    extract = artifact["extract"]
    if extract["format"] == "direct":
        for mapping in extract["files"]:
            if mapping["source"] != artifact["filename"]:
                raise ToolchainError(
                    f"direct artifact mapping must name its source filename: {artifact['filename']}"
                )
            stage_mapping(input_file, mapping, staging, components)
        return

    extraction = scratch / artifact["id"]
    safe_extract_zip(
        input_file,
        extraction,
        max_members=extract["max_members"],
        max_uncompressed_bytes=extract["max_uncompressed_bytes"],
    )
    root = extraction
    if extract["root"]:
        root = safe_destination(extraction, extract["root"])
    if not root.is_dir() or root.is_symlink():
        raise ToolchainError(f"expected archive root is missing or unsafe: {extract['root']!r}")
    for mapping in extract["files"]:
        source = safe_destination(root, mapping["source"])
        stage_mapping(source, mapping, staging, components)


def stage_supplementals(component: dict, platform: dict, downloads: Path, staging: Path) -> None:
    for supplemental in platform["supplemental_files"]:
        source = downloads / supplemental["filename"]
        if not source.is_file():
            raise ToolchainError(f"supplemental file is missing: {source}")
        check_sha256(source, supplemental["sha256"], supplemental["filename"])
        copy_checked(source, safe_destination(staging, supplemental["destination"]))


def package_platform(config: dict, target: str, downloads: Path, output: Path, version: str) -> Path:
    archive_name = f"infield-media-toolchain-{target}-v{version}.zip"
    archive_path = output / archive_name
    components: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="infield-package-", dir=output.parent) as temporary:
        scratch = Path(temporary)
        staging = scratch / "staging"
        staging.mkdir()
        for component in config["components"]:
            platform = component["platforms"].get(target)
            if platform is None:
                raise ToolchainError(f"component {component['id']} lacks target {target}")
            for artifact in platform["artifacts"]:
                stage_artifact(artifact, downloads, staging, scratch / "extract", components)
            stage_supplementals(component, platform, downloads, staging)
        copy_checked(
            REPOSITORY_ROOT / "docs" / "THIRD_PARTY_NOTICES.md",
            safe_destination(staging, "licenses/THIRD_PARTY_NOTICES.md"),
        )
        if set(components) != set(KNOWN_COMPONENT_KINDS):
            raise ToolchainError("staging did not produce exactly the four v1 executable components")
        deterministic_zip(staging, archive_path)

    platform_payload = {
        "target": target,
        "archive": {
            "url": f"./{archive_name}",
            "sha256": sha256_file(archive_path),
            "size_bytes": archive_path.stat().st_size,
        },
        "components": [components[kind] for kind in KNOWN_COMPONENT_KINDS],
    }
    return archive_path, platform_payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=Path("config/sources.json"))
    parser.add_argument("--downloads", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--platform", default="windows-x86_64")
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        config = validate_source_config(load_json(args.sources))
        if args.platform not in config["default_platforms"]:
            raise ToolchainError(f"unsupported configured platform: {args.platform}")
        if args.output.exists() and any(args.output.iterdir()):
            raise ToolchainError(f"output directory must be empty: {args.output}")
        args.output.mkdir(parents=True, exist_ok=True)
        _, platform_payload = package_platform(
            config, args.platform, args.downloads, args.output, args.version
        )
        payload = {
            "schema_version": 1,
            "version": args.version,
            "platforms": [platform_payload],
        }
        validate_payload(payload)
        payload_path = args.output / f"infield-media-toolchain-manifest-v{args.version}.payload.json"
        write_compact_json(payload_path, payload)
        print(f"packaged {platform_payload['archive']['url']} and {payload_path.name}")
    except ToolchainError as exc:
        print(f"packaging failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
