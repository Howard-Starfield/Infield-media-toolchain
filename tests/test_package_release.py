from __future__ import annotations

import copy
import hashlib
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

from package_release import package_platform  # noqa: E402
from release_lib import load_json, sha256_file, validate_payload, validate_source_config  # noqa: E402


ROOT = Path(__file__).resolve().parents[1]


def write_zip(path: Path, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)


class PackageReleaseTests(unittest.TestCase):
    def test_flat_archive_and_component_hashes_are_reproducible(self) -> None:
        config = copy.deepcopy(load_json(ROOT / "config" / "sources.json"))
        with tempfile.TemporaryDirectory() as temporary:
            temporary_root = Path(temporary)
            downloads = temporary_root / "downloads"
            downloads.mkdir()
            ffmpeg = config["components"][0]["platforms"]["windows-x86_64"]["artifacts"][0]
            write_zip(
                downloads / ffmpeg["filename"],
                {
                    f"{ffmpeg['extract']['root']}/bin/ffmpeg.exe": b"ffmpeg-test",
                    f"{ffmpeg['extract']['root']}/bin/ffprobe.exe": b"ffprobe-test",
                    f"{ffmpeg['extract']['root']}/LICENSE.txt": b"LGPL test notice",
                },
            )
            ffmpeg["sha256"] = sha256_file(downloads / ffmpeg["filename"])

            web_platform = config["components"][1]["platforms"]["windows-x86_64"]
            yt_dlp, deno = web_platform["artifacts"]
            (downloads / yt_dlp["filename"]).write_bytes(b"yt-dlp-test")
            yt_dlp["sha256"] = sha256_file(downloads / yt_dlp["filename"])
            write_zip(downloads / deno["filename"], {"deno.exe": b"deno-test"})
            deno["sha256"] = sha256_file(downloads / deno["filename"])
            for supplemental in web_platform["supplemental_files"]:
                (downloads / supplemental["filename"]).write_bytes(
                    supplemental["filename"].encode("utf-8")
                )
                supplemental["sha256"] = sha256_file(downloads / supplemental["filename"])

            validate_source_config(config)
            first_output = temporary_root / "first"
            second_output = temporary_root / "second"
            first_output.mkdir()
            second_output.mkdir()
            first_archive, first_platform = package_platform(
                config, "windows-x86_64", downloads, first_output, "1.2.3"
            )
            second_archive, _ = package_platform(
                config, "windows-x86_64", downloads, second_output, "1.2.3"
            )
            self.assertEqual(first_archive.read_bytes(), second_archive.read_bytes())
            self.assertEqual(first_platform["archive"]["sha256"], sha256_file(first_archive))
            payload = {"schema_version": 1, "version": "1.2.3", "platforms": [first_platform]}
            validate_payload(payload)
            with zipfile.ZipFile(first_archive) as archive:
                self.assertEqual(
                    archive.namelist(),
                    [
                        "bin/deno.exe",
                        "bin/ffmpeg.exe",
                        "bin/ffprobe.exe",
                        "bin/yt-dlp.exe",
                        "licenses/THIRD_PARTY_NOTICES.md",
                        "licenses/deno-LICENSE.md",
                        "licenses/ffmpeg-LGPL.txt",
                        "licenses/yt-dlp-LICENSE",
                        "licenses/yt-dlp-THIRD_PARTY_LICENSES.txt",
                    ],
                )
                for component in first_platform["components"]:
                    content = archive.read(component["path"])
                    self.assertEqual(component["sha256"], hashlib.sha256(content).hexdigest())
                    self.assertEqual(component["size_bytes"], len(content))
