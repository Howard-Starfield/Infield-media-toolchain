from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
import sys

sys.path.insert(0, str(SCRIPTS))

from export_rust_public_key import (  # noqa: E402
    ED25519_SPKI_PREFIX,
    raw_ed25519_public_key_from_der,
    render_rust_trust_entry,
)
from generate_sbom import build_sbom  # noqa: E402
from release_lib import (  # noqa: E402
    CANDIDATE_ARCHIVE_MAX_MEMBERS,
    CANDIDATE_ARCHIVE_MAX_UNCOMPRESSED_BYTES,
    ToolchainError,
    load_json,
    source_packages_by_id,
    validate_spdx_expression,
    validate_source_config,
    write_compact_json,
)
from validate_candidate import validate_channel_alias, validate_sbom  # noqa: E402
from validate_release_publication import (  # noqa: E402
    latest_manifest_asset_id,
    latest_stable_core_version,
    require_stable_core_upgrade,
    validate_cleanup_release_identity,
    validate_latest_release_unchanged,
    validate_release,
    validate_asset_directory_bytes,
    validate_tag_reference,
)


ROOT = Path(__file__).resolve().parents[1]


class ReleaseContractsTests(unittest.TestCase):
    def test_candidate_archive_limits_are_the_documented_v1_consumer_boundary(self) -> None:
        self.assertEqual(CANDIDATE_ARCHIVE_MAX_MEMBERS, 1024)
        self.assertEqual(CANDIDATE_ARCHIVE_MAX_UNCOMPRESSED_BYTES, 1610612736)

    def test_source_config_requires_the_reviewed_yt_dlp_detached_signature_pin(self) -> None:
        config = load_json(ROOT / "config" / "sources.json")
        yt_dlp = config["components"][1]["platforms"]["windows-x86_64"]["artifacts"][0]
        broken = copy.deepcopy(config)
        broken["components"][1]["platforms"]["windows-x86_64"]["artifacts"][0]["upstream_checksum"].pop(
            "signature"
        )
        with self.assertRaisesRegex(ToolchainError, "reviewed detached checksum signature"):
            validate_source_config(broken)
        self.assertEqual(
            yt_dlp["upstream_checksum"]["signature"]["fingerprint"],
            "AC0CBBE6848D6A873464AF4E57CF65933B5A7581",
        )
        wrong_url = copy.deepcopy(config)
        wrong_url["components"][1]["platforms"]["windows-x86_64"]["artifacts"][0][
            "upstream_checksum"
        ]["signature"]["url"] = "https://example.test/unsigned-sidecar.sig"
        with self.assertRaisesRegex(ToolchainError, "reviewed detached checksum signature"):
            validate_source_config(wrong_url)
        signed_unsigned_source = copy.deepcopy(config)
        signed_unsigned_source["components"][1]["platforms"]["windows-x86_64"]["artifacts"][1][
            "upstream_checksum"
        ]["signature"] = {
            "url": "https://example.test/deno.sha256sum.sig",
            "key_path": "third_party/keys/yt-dlp-public.key",
            "fingerprint": "A" * 40,
        }
        with self.assertRaisesRegex(ToolchainError, "explicitly unsigned"):
            validate_source_config(signed_unsigned_source)

    def test_source_config_rejects_malformed_spdx_and_conflicting_source_package_identity(self) -> None:
        self.assertEqual(validate_spdx_expression("Unlicense AND MIT", "test"), "Unlicense AND MIT")
        for malformed in ("Unlicense OR", "Unknown-License", "MIT AND (Unlicense"):
            with self.assertRaisesRegex(ToolchainError, "SPDX license expression|unsupported SPDX"):
                validate_spdx_expression(malformed, "test")

        config = load_json(ROOT / "config" / "sources.json")
        malformed = copy.deepcopy(config)
        malformed["components"][1]["platforms"]["windows-x86_64"]["artifacts"][0][
            "source_package"
        ]["license"] = "Unlicense OR"
        with self.assertRaisesRegex(ToolchainError, "SPDX license expression"):
            validate_source_config(malformed)

        conflicting = copy.deepcopy(config)
        artifacts = conflicting["components"][0]["platforms"]["windows-x86_64"]["artifacts"]
        primary = artifacts[0]
        primary["extract"]["files"] = [
            entry for entry in primary["extract"]["files"] if entry.get("kind") != "ffprobe"
        ]
        ffprobe_artifact = copy.deepcopy(primary)
        ffprobe_artifact["id"] = "ffprobe-lgpl-win64"
        ffprobe_artifact["extract"]["files"] = [
            {"source": "bin/ffprobe.exe", "destination": "bin/ffprobe.exe", "kind": "ffprobe"}
        ]
        ffprobe_artifact["source_package"]["notice"] = "docs/THIRD_PARTY_NOTICES.md#conflict"
        artifacts.append(ffprobe_artifact)
        with self.assertRaisesRegex(ToolchainError, "sharing an SPDX identity"):
            source_packages_by_id(conflicting, "windows-x86_64")
        with self.assertRaisesRegex(ToolchainError, "sharing an SPDX identity"):
            validate_source_config(conflicting)

    def test_rust_trust_entry_uses_only_the_raw_32_byte_ed25519_key(self) -> None:
        raw = bytes(range(32))
        self.assertEqual(raw_ed25519_public_key_from_der(ED25519_SPKI_PREFIX + raw), raw)
        self.assertEqual(
            render_rust_trust_entry("infield-ed25519-2026-01", raw, b"reviewed pem"),
            '("infield-ed25519-2026-01", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),\n'
            "// PEM SHA-256: c2338da741558eb57b9746d4632ba3b6a2ff8cb22229a646699333390c49f571",
        )
        with self.assertRaisesRegex(ToolchainError, "not an Ed25519"):
            raw_ed25519_public_key_from_der(b"not-a-public-key")

    def test_sbom_records_declared_licenses_and_source_file_relationships(self) -> None:
        config = validate_source_config(load_json(ROOT / "config" / "sources.json"))
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        platform = manifest["platforms"][0]
        sbom = build_sbom(config, manifest, platform, "windows-x86_64", "2026-08-09T00:00:00Z")
        packages = {package["SPDXID"]: package for package in sbom["packages"]}
        self.assertTrue(sbom["documentNamespace"].endswith(platform["archive"]["sha256"]))
        self.assertEqual(packages["SPDXRef-Source-ffmpeg"]["licenseDeclared"], "LGPL-2.1-or-later")
        self.assertEqual(packages["SPDXRef-Source-yt-dlp"]["licenseDeclared"], "Unlicense")
        self.assertEqual(packages["SPDXRef-Source-deno"]["licenseDeclared"], "MIT")
        self.assertEqual(packages["SPDXRef-Source-deno"]["versionInfo"], "2.9.5")
        files = {file["SPDXID"]: file for file in sbom["files"]}
        self.assertEqual(files["SPDXRef-File-yt_dlp"]["licenseConcluded"], "NOASSERTION")
        self.assertEqual(files["SPDXRef-File-deno"]["licenseConcluded"], "MIT")
        self.assertEqual(files["SPDXRef-File-ffmpeg"]["licenseConcluded"], "LGPL-2.1-or-later")
        self.assertEqual(files["SPDXRef-File-yt_dlp"]["licenseInfoInFiles"], ["NOASSERTION"])
        relationships = {
            (item["spdxElementId"], item["relationshipType"], item["relatedSpdxElement"])
            for item in sbom["relationships"]
        }
        self.assertIn(
            ("SPDXRef-File-yt_dlp", "GENERATED_FROM", "SPDXRef-Source-yt-dlp"),
            relationships,
        )
        self.assertNotIn(
            ("SPDXRef-Package-Toolchain", "CONTAINS", "SPDXRef-File-yt_dlp"),
            relationships,
        )
        self.assertIn(
            ("SPDXRef-Package-Toolchain", "DEPENDS_ON", "SPDXRef-Source-yt-dlp"),
            relationships,
        )
        self.assertIn(
            ("SPDXRef-File-ffprobe", "GENERATED_FROM", "SPDXRef-Source-ffmpeg"),
            relationships,
        )
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            write_compact_json(directory / "infield-media-toolchain-v0.1.0.spdx.json", sbom)
            validate_sbom(directory, manifest, "windows-x86_64", config)
            namespace = sbom["documentNamespace"]
            sbom["documentNamespace"] = "https://example.test/reused-namespace"
            write_compact_json(directory / "infield-media-toolchain-v0.1.0.spdx.json", sbom)
            with self.assertRaisesRegex(ToolchainError, "immutable archive hash"):
                validate_sbom(directory, manifest, "windows-x86_64", config)
            sbom["documentNamespace"] = namespace
            files["SPDXRef-File-yt_dlp"]["licenseConcluded"] = "Unlicense"
            write_compact_json(directory / "infield-media-toolchain-v0.1.0.spdx.json", sbom)
            with self.assertRaisesRegex(ToolchainError, "file provenance"):
                validate_sbom(directory, manifest, "windows-x86_64", config)
            files["SPDXRef-File-yt_dlp"]["licenseConcluded"] = "NOASSERTION"
            sbom["relationships"].append(
                {
                    "spdxElementId": "SPDXRef-Package-Toolchain",
                    "relationshipType": "CONTAINS",
                    "relatedSpdxElement": "SPDXRef-File-yt_dlp",
                }
            )
            write_compact_json(directory / "infield-media-toolchain-v0.1.0.spdx.json", sbom)
            with self.assertRaisesRegex(ToolchainError, "filesAnalyzed:false"):
                validate_sbom(directory, manifest, "windows-x86_64", config)

    def test_stable_alias_must_equal_versioned_manifest_and_canary_must_not_have_one(self) -> None:
        manifest_bytes = (ROOT / "manifests" / "stable.example.json").read_bytes()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            manifest_path = directory / "infield-media-toolchain-manifest-v0.1.0.json"
            manifest_path.write_bytes(manifest_bytes)
            alias = directory / "manifest.json"
            alias.write_bytes(manifest_bytes)
            validate_channel_alias(directory, manifest_path, "stable")
            alias.write_bytes(b"{}\n")
            with self.assertRaisesRegex(ToolchainError, "byte-identical"):
                validate_channel_alias(directory, manifest_path, "stable")
            alias.unlink()
            validate_channel_alias(directory, manifest_path, "canary")

    def test_draft_publication_requires_exact_tag_target_and_asset_set(self) -> None:
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as temporary:
            candidate = Path(temporary) / "candidate"
            candidate.mkdir()
            (candidate / "archive.zip").write_bytes(b"archive")
            (candidate / "manifest.json").write_bytes(b"manifest")
            validate_tag_reference(
                {"ref": "refs/tags/v1.2.3", "object": {"type": "commit", "sha": sha}},
                sha,
                "v1.2.3",
            )
            release = {
                "tag_name": "v1.2.3",
                "target_commitish": sha,
                "draft": True,
                "prerelease": False,
                "assets": [
                    {"name": "archive.zip", "size": 7, "state": "uploaded"},
                    {"name": "manifest.json", "size": 8, "state": "uploaded"},
                ],
            }
            self.assertEqual(
                validate_release(
                    release,
                    candidate_directory=candidate,
                    version="1.2.3",
                    channel="stable",
                    expect_draft=True,
                    allow_partial_assets=False,
                ),
                {"archive.zip", "manifest.json"},
            )
            release["target_commitish"] = ""
            with self.assertRaisesRegex(ToolchainError, "no target metadata"):
                validate_release(
                    release,
                    candidate_directory=candidate,
                    version="1.2.3",
                    channel="stable",
                    expect_draft=True,
                    allow_partial_assets=False,
                )

    def test_retrieved_release_assets_must_be_byte_identical_to_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            candidate = root / "candidate"
            remote = root / "remote"
            candidate.mkdir()
            remote.mkdir()
            (candidate / "manifest.json").write_bytes(b"signed-manifest")
            (candidate / "release.spdx.json").write_bytes(b"sbom-payload")
            (remote / "manifest.json").write_bytes(b"signed-manifest")
            (remote / "release.spdx.json").write_bytes(b"sbom-payload")
            validate_asset_directory_bytes(candidate, remote)
            (remote / "release.spdx.json").write_bytes(b"tampered-sbom")
            with self.assertRaisesRegex(ToolchainError, "not byte-identical"):
                validate_asset_directory_bytes(candidate, remote)

    def test_hidden_release_cleanup_is_bound_to_exact_draft_identity(self) -> None:
        release = {
            "id": 123,
            "tag_name": "v0.1.0-canary.3",
            "draft": True,
            "prerelease": True,
        }
        validate_cleanup_release_identity(
            release,
            release_id=123,
            version="0.1.0-canary.3",
            channel="canary",
        )
        for field, value, message in (
            ("id", 124, "ID"),
            ("tag_name", "v0.1.0-canary.4", "tag"),
            ("draft", False, "hidden draft"),
            ("prerelease", False, "prerelease state"),
        ):
            tampered = copy.deepcopy(release)
            tampered[field] = value
            with self.assertRaisesRegex(ToolchainError, message):
                validate_cleanup_release_identity(
                    tampered,
                    release_id=123,
                    version="0.1.0-canary.3",
                    channel="canary",
                )

        resumed_then_published = copy.deepcopy(release)
        resumed_then_published["draft"] = False
        with self.assertRaisesRegex(ToolchainError, "hidden draft"):
            validate_cleanup_release_identity(
                resumed_then_published,
                release_id=123,
                version="0.1.0-canary.3",
                channel="canary",
            )

    def test_canary_latest_guard_requires_the_exact_existing_stable_identity(self) -> None:
        latest = {
            "id": 321,
            "tag_name": "v1.2.3",
            "draft": False,
            "prerelease": False,
        }
        validate_latest_release_unchanged(
            latest,
            expected_release_id=321,
            expected_tag="v1.2.3",
        )
        for field, value, message in (
            ("id", 322, "release ID"),
            ("tag_name", "v1.2.4", "release tag"),
            ("prerelease", True, "non-prerelease"),
        ):
            changed = copy.deepcopy(latest)
            changed[field] = value
            with self.assertRaisesRegex(ToolchainError, message):
                validate_latest_release_unchanged(
                    changed,
                    expected_release_id=321,
                    expected_tag="v1.2.3",
                )

    def test_stable_promotion_requires_a_strict_core_version_upgrade(self) -> None:
        latest = {"tag_name": "v1.2.3+first-build", "draft": False, "prerelease": False}
        self.assertEqual(latest_stable_core_version(latest), (1, 2, 3))
        require_stable_core_upgrade("1.2.4+second-build", latest)
        for requested in ("1.2.3+replacement-build", "1.2.2"):
            with self.assertRaisesRegex(ToolchainError, "strictly greater"):
                require_stable_core_upgrade(requested, latest)
        with self.assertRaisesRegex(ToolchainError, "v-prefixed stable SemVer"):
            latest_stable_core_version({"tag_name": "1.2.3", "draft": False, "prerelease": False})
        with self.assertRaisesRegex(ToolchainError, "non-prerelease"):
            latest_stable_core_version(
                {"tag_name": "v1.2.3-canary.1", "draft": False, "prerelease": True}
            )

    def test_published_stable_latest_must_have_exact_tag_and_one_uploaded_alias_asset(self) -> None:
        latest = {
            "tag_name": "v1.2.4",
            "draft": False,
            "prerelease": False,
            "assets": [{"id": 42, "name": "manifest.json", "state": "uploaded"}],
        }
        self.assertEqual(latest_manifest_asset_id(latest, "1.2.4"), 42)
        with self.assertRaisesRegex(ToolchainError, "does not exactly match"):
            latest_manifest_asset_id(latest, "1.2.5")
        latest["assets"].append({"id": 43, "name": "manifest.json", "state": "uploaded"})
        with self.assertRaisesRegex(ToolchainError, "exactly one manifest"):
            latest_manifest_asset_id(latest, "1.2.4")


if __name__ == "__main__":
    unittest.main()
