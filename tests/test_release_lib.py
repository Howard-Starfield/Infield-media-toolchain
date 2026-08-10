from __future__ import annotations

import copy
import hashlib
import re
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

from release_lib import (  # noqa: E402
    CANDIDATE_ARCHIVE_MAX_MEMBERS,
    CANDIDATE_ARCHIVE_MAX_UNCOMPRESSED_BYTES,
    SEMVER_RE,
    ToolchainError,
    canonical_manifest_payload,
    deterministic_zip,
    inspect_zip,
    load_json,
    validate_manifest,
    validate_payload,
    validate_source_config,
    V1_COMPONENT_PATHS,
)


ROOT = Path(__file__).resolve().parents[1]


class ReleaseLibTests(unittest.TestCase):
    def test_manifest_schema_requires_one_windows_platform_and_all_four_unique_kinds(self) -> None:
        schema = load_json(ROOT / "schema" / "manifest.schema.json")
        self.assertEqual(schema["properties"]["schema_version"], {"type": "integer", "const": 1})
        platforms = schema["properties"]["platforms"]
        self.assertEqual(platforms["minItems"], 1)
        self.assertEqual(platforms["maxItems"], 1)
        self.assertEqual(platforms["items"], {"$ref": "#/$defs/windowsPlatform"})
        platform = schema["$defs"]["windowsPlatform"]
        self.assertEqual(platform["properties"]["target"], {"const": "windows-x86_64"})
        components = platform["properties"]["components"]
        self.assertEqual((components["minItems"], components["maxItems"]), (4, 4))
        self.assertEqual(
            {rule["contains"]["properties"]["kind"]["const"] for rule in components["allOf"]},
            {"ffmpeg", "ffprobe", "yt_dlp", "deno"},
        )
        self.assertTrue(
            all(rule["minContains"] == rule["maxContains"] == 1 for rule in components["allOf"])
        )
        variants = schema["$defs"]["component"]["allOf"][0]["oneOf"]
        self.assertEqual(
            {
                variant["properties"]["kind"]["const"]: variant["properties"]["path"]["const"]
                for variant in variants
            },
            V1_COMPONENT_PATHS,
        )

    def test_candidate_archive_constants_are_shared_with_candidate_validation(self) -> None:
        validator = (ROOT / "scripts" / "validate_candidate.py").read_text(encoding="utf-8")
        self.assertEqual(CANDIDATE_ARCHIVE_MAX_MEMBERS, 1024)
        self.assertEqual(CANDIDATE_ARCHIVE_MAX_UNCOMPRESSED_BYTES, 1610612736)
        self.assertIn("max_members=CANDIDATE_ARCHIVE_MAX_MEMBERS", validator)
        self.assertIn("max_uncompressed_bytes=CANDIDATE_ARCHIVE_MAX_UNCOMPRESSED_BYTES", validator)

    def test_example_manifest_has_locked_canonical_payload(self) -> None:
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        validate_manifest(manifest)
        canonical = canonical_manifest_payload(manifest)
        self.assertEqual(
            hashlib.sha256(canonical).hexdigest(),
            "a433749e514eb702260960d3659fee41aeb66067ab8dde34caf6a96044092bac",
        )
        self.assertFalse(canonical.endswith(b"\n"))
        self.assertNotIn(b"signature", canonical)

    def test_duplicate_json_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "duplicate.json"
            path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
            with self.assertRaises(ToolchainError):
                load_json(path)

    def test_zip_traversal_is_rejected_before_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "bad.zip"
            with zipfile.ZipFile(archive, "w") as source:
                source.writestr("../escape.txt", b"no")
            with self.assertRaisesRegex(ToolchainError, "unsafe path"):
                inspect_zip(archive, max_members=10, max_uncompressed_bytes=1024)

    def test_zip_symlink_is_rejected_before_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "symlink.zip"
            info = zipfile.ZipInfo("link")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(archive, "w") as source:
                source.writestr(info, "target")
            with self.assertRaisesRegex(ToolchainError, "symlink"):
                inspect_zip(archive, max_members=10, max_uncompressed_bytes=1024)

    def test_deterministic_zip_is_byte_stable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "input"
            root.mkdir()
            (root / "b.txt").write_bytes(b"b")
            nested = root / "a"
            nested.mkdir()
            (nested / "a.txt").write_bytes(b"a")
            first = Path(temporary) / "one.zip"
            second = Path(temporary) / "two.zip"
            deterministic_zip(root, first)
            deterministic_zip(root, second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with zipfile.ZipFile(first) as archive:
                self.assertEqual(archive.namelist(), ["a/a.txt", "b.txt"])
                self.assertEqual(archive.infolist()[0].date_time, (1980, 1, 1, 0, 0, 0))

    def test_manifest_requires_all_current_component_kinds(self) -> None:
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        manifest["platforms"][0]["components"].pop()
        with self.assertRaisesRegex(ToolchainError, "exactly the v1 component kinds"):
            validate_manifest(manifest)

    def test_manifest_v1_rejects_extra_or_non_windows_platforms(self) -> None:
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        manifest["platforms"].append(manifest["platforms"][0])
        with self.assertRaisesRegex(ToolchainError, "exactly one platform"):
            validate_manifest(manifest)
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        manifest["platforms"][0]["target"] = "linux-x86_64"
        with self.assertRaisesRegex(ToolchainError, "windows-x86_64"):
            validate_manifest(manifest)

    def test_manifest_rejects_non_direct_or_nested_v1_component_paths(self) -> None:
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        manifest["platforms"][0]["components"][0]["path"] = "lib/ffmpeg.exe"
        with self.assertRaisesRegex(ToolchainError, "fixed v1 executable path"):
            validate_manifest(manifest)
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        manifest["platforms"][0]["components"][2]["path"] = "bin/tools/yt-dlp.exe"
        with self.assertRaisesRegex(ToolchainError, "fixed v1 executable path"):
            validate_manifest(manifest)

    def test_manifest_rejects_relative_archive_traversal(self) -> None:
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        manifest["platforms"][0]["archive"]["url"] = "./../escape.zip"
        with self.assertRaisesRegex(ToolchainError, "unsafe relative archive path"):
            validate_manifest(manifest)

    def test_manifest_rejects_https_archive_url_without_a_host(self) -> None:
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        manifest["platforms"][0]["archive"]["url"] = "https:///toolchain.zip"
        with self.assertRaisesRegex(ToolchainError, "non-empty host"):
            validate_manifest(manifest)
        schema = load_json(ROOT / "schema" / "manifest.schema.json")
        archive_pattern = re.compile(schema["$defs"]["archive"]["properties"]["url"]["pattern"])
        self.assertIsNone(archive_pattern.fullmatch("https:///toolchain.zip"))
        self.assertIsNotNone(archive_pattern.fullmatch("https://example.test/toolchain.zip"))

    def test_manifest_rejects_version_over_120_utf8_bytes(self) -> None:
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        manifest["version"] = "1.2.3-" + "a" * 115
        with self.assertRaisesRegex(ToolchainError, "120 UTF-8 bytes"):
            validate_payload(
                {
                    "schema_version": manifest["schema_version"],
                    "version": manifest["version"],
                    "platforms": manifest["platforms"],
                }
            )

    def test_semver_prerelease_grammar_matches_the_v1_schema_and_rejects_numeric_leading_zeroes(self) -> None:
        schema = load_json(ROOT / "schema" / "manifest.schema.json")
        schema_pattern = re.compile(schema["properties"]["version"]["pattern"])
        accepted = ("1.2.3", "1.2.3-0", "1.2.3-canary.1", "1.2.3-01a", "1.2.3+01")
        rejected = ("1.2.3-01", "1.2.3-canary.01", "1.2.3-alpha..1", "1.2.3-")
        for version in accepted:
            self.assertIsNotNone(SEMVER_RE.fullmatch(version), version)
            self.assertIsNotNone(schema_pattern.fullmatch(version), version)
        for version in rejected:
            self.assertIsNone(SEMVER_RE.fullmatch(version), version)
            self.assertIsNone(schema_pattern.fullmatch(version), version)

        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        for version in rejected:
            payload = {
                "schema_version": manifest["schema_version"],
                "version": version,
                "platforms": manifest["platforms"],
            }
            with self.assertRaisesRegex(ToolchainError, "SemVer"):
                validate_payload(payload)

    def test_schema_version_requires_a_json_integer_not_boolean_or_float(self) -> None:
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        for invalid_version in (True, 1.0):
            broken = copy.deepcopy(manifest)
            broken["schema_version"] = invalid_version
            with self.assertRaisesRegex(ToolchainError, "schema_version 1"):
                validate_manifest(broken)
        source_config = load_json(ROOT / "config" / "sources.json")
        for invalid_version in (True, 1.0):
            broken_config = copy.deepcopy(source_config)
            broken_config["schema_version"] = invalid_version
            with self.assertRaisesRegex(ToolchainError, "source config schema_version"):
                validate_source_config(broken_config)

    def test_manifest_rejects_size_larger_than_u64(self) -> None:
        manifest = load_json(ROOT / "manifests" / "stable.example.json")
        manifest["platforms"][0]["archive"]["size_bytes"] = 1 << 64
        with self.assertRaisesRegex(ToolchainError, "must be a u64"):
            validate_manifest(manifest)
