#!/usr/bin/env python3
"""Generate a deterministic SPDX 2.3 source-and-artifact SBOM."""

from __future__ import annotations

import argparse
import datetime as dt
from pathlib import Path

from release_lib import (
    ToolchainError,
    check_sha256,
    load_json,
    source_artifacts_by_kind,
    source_packages_by_id,
    validate_payload,
    validate_source_config,
    write_compact_json,
)


def valid_timestamp(value: str) -> str:
    try:
        dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ToolchainError("created-at must be an RFC 3339 timestamp") from exc
    if not value.endswith("Z"):
        raise ToolchainError("created-at must be UTC and end in Z")
    return value


def build_sbom(config: dict, payload: dict, platform: dict, target: str, created_at: str) -> dict:
    """Create the deterministic SPDX document for one packaged platform."""

    archive = platform["archive"]
    packages = [
        {
            "name": f"infield-media-toolchain-{payload['version']}-{target}",
            "SPDXID": "SPDXRef-Package-Toolchain",
            "versionInfo": payload["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "checksums": [{"algorithm": "SHA256", "checksumValue": archive["sha256"]}],
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
    ]
    source_artifacts = source_artifacts_by_kind(config, target)
    source_packages = source_packages_by_id(config, target)
    for source_id, source in source_packages.items():
        packages.append(
            {
                "name": source["name"],
                "SPDXID": f"SPDXRef-Source-{source_id}",
                "versionInfo": source["version"],
                "downloadLocation": source["download_location"],
                "filesAnalyzed": False,
                "licenseConcluded": source["license"],
                "licenseDeclared": source["license"],
                "copyrightText": "NOASSERTION",
            }
        )

    files = []
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Package-Toolchain",
        }
    ]
    for source_id in source_packages:
        relationships.append(
            {
                "spdxElementId": "SPDXRef-Package-Toolchain",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": f"SPDXRef-Source-{source_id}",
            }
        )
    for component in platform["components"]:
        kind = component["kind"]
        source = source_artifacts[kind]["source_package"]
        source_package = f"SPDXRef-Source-{source['id']}"
        file = {
            "fileName": component["path"],
            "SPDXID": f"SPDXRef-File-{kind}",
            "checksums": [{"algorithm": "SHA256", "checksumValue": component["sha256"]}],
            "licenseConcluded": source["file_license_concluded"],
            "licenseInfoInFiles": ["NOASSERTION"],
            "copyrightText": "NOASSERTION",
        }
        files.append(file)
        relationships.extend(
            (
                {
                    "spdxElementId": file["SPDXID"],
                    "relationshipType": "GENERATED_FROM",
                    "relatedSpdxElement": source_package,
                },
            )
        )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"infield-media-toolchain-{payload['version']}-{target}",
        "documentNamespace": "https://github.com/Howard-Starfield/Infield-media-toolchain/spdx/"
        + payload["version"]
        + "/"
        + target
        + "/"
        + archive["sha256"],
        "creationInfo": {"created": created_at, "creators": ["Tool: infield-media-toolchain"]},
        "packages": packages,
        "files": files,
        "relationships": relationships,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=Path("config/sources.json"))
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--target", default="windows-x86_64")
    parser.add_argument("--created-at", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        config = validate_source_config(load_json(args.sources))
        payload = load_json(args.payload)
        validate_payload(payload)
        created_at = valid_timestamp(args.created_at)
        platform = next((item for item in payload["platforms"] if item["target"] == args.target), None)
        if platform is None:
            raise ToolchainError(f"payload has no target {args.target}")
        archive_name = platform["archive"]["url"].removeprefix("./")
        archive_path = args.dist / archive_name
        if not archive_path.is_file():
            raise ToolchainError(f"platform archive is missing: {archive_path}")
        check_sha256(archive_path, platform["archive"]["sha256"], archive_name)
        sbom = build_sbom(config, payload, platform, args.target, created_at)
        write_compact_json(args.output, sbom)
        print(f"wrote SPDX SBOM: {args.output}")
    except ToolchainError as exc:
        print(f"SBOM generation failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
