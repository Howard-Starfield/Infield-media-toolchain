from __future__ import annotations

import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

from audit_workflows import audit  # noqa: E402
from fetch_sources import (  # noqa: E402
    checksum_from_sidecar,
    download_https,
    verify_openpgp_checksum,
)
from release_lib import ToolchainError  # noqa: E402


class FetchAndWorkflowGuardTests(unittest.TestCase):
    def test_checksum_parser_accepts_real_deno_powershell_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sidecar = Path(temporary) / "deno.sha256sum"
            sidecar.write_text(
                "Algorithm : SHA256\n"
                "Hash      : 171EFAB55AC6B9881FD53EE4C20F8BF3BB1340FFC618483746909014DB12216A\n"
                "Path      : C:\\a\\deno\\deno\\target\\release\\deno-x86_64-pc-windows-msvc.zip\n",
                encoding="utf-8",
            )
            self.assertEqual(
                checksum_from_sidecar(sidecar, "deno-x86_64-pc-windows-msvc.zip"),
                "171efab55ac6b9881fd53ee4c20f8bf3bb1340ffc618483746909014db12216a",
            )

    def test_checksum_parser_rejects_duplicate_target_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sidecar = Path(temporary) / "checksums"
            sidecar.write_text("a" * 64 + "  x.exe\n" + "b" * 64 + "  x.exe\n", encoding="utf-8")
            with self.assertRaises(ToolchainError):
                checksum_from_sidecar(sidecar, "x.exe")

    def test_checksum_parser_rejects_incomplete_powershell_record(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sidecar = Path(temporary) / "deno.sha256sum"
            sidecar.write_text("Algorithm : SHA256\nHash : " + "a" * 64 + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ToolchainError, "incomplete PowerShell"):
                checksum_from_sidecar(sidecar, "deno.exe")

    def test_download_rejects_oversize_content_length_and_cleans_partial_file(self) -> None:
        class FakeResponse(io.BytesIO):
            headers = {"Content-Length": "9"}

            def geturl(self) -> str:
                return "https://example.test/tool.zip"

            def __enter__(self) -> "FakeResponse":
                return self

            def __exit__(self, *args: object) -> None:
                self.close()

        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "tool.zip"
            with patch("fetch_sources.urlopen", return_value=FakeResponse(b"123456789")):
                with self.assertRaisesRegex(ToolchainError, "exceeds 8 byte limit"):
                    download_https(
                        "https://example.test/tool.zip",
                        destination,
                        max_bytes=8,
                        label="test archive",
                    )
            self.assertFalse(destination.exists())
            self.assertFalse(destination.with_name("tool.zip.partial").exists())

    def test_openpgp_verification_reads_the_real_validsig_fingerprint_field(self) -> None:
        expected = "AC0CBBE6848D6A873464AF4E57CF65933B5A7581"
        signing_subkey = "0123456789ABCDEF0123456789ABCDEF01234567"
        status = (
            "[GNUPG:] NEWSIG\n"
            "[GNUPG:] GOODSIG 0123456789ABCDEF maintainer\n"
            f"[GNUPG:] VALIDSIG {signing_subkey} 2026-08-09 1786262400 0 4 0 1 10 00 {expected}\n"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checksum = root / "SHA2-256SUMS"
            signature = root / "SHA2-256SUMS.sig"
            key = root / "yt-dlp-public.key"
            checksum.write_text("checksum", encoding="utf-8")
            signature.write_text("signature", encoding="utf-8")
            key.write_text("key", encoding="utf-8")
            imported = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            verified = subprocess.CompletedProcess([], 0, stdout=status, stderr="")
            with patch("fetch_sources.shutil.which", return_value="gpg"), patch(
                "fetch_sources.subprocess.run", side_effect=[imported, verified]
            ):
                verify_openpgp_checksum(checksum, signature, key, expected)

            mismatch_status = status.replace(expected, "A" * 40)
            mismatch = subprocess.CompletedProcess([], 0, stdout=mismatch_status, stderr="")
            with patch("fetch_sources.shutil.which", return_value="gpg"), patch(
                "fetch_sources.subprocess.run", side_effect=[imported, mismatch]
            ), self.assertRaisesRegex(ToolchainError, "signer fingerprint mismatch"):
                verify_openpgp_checksum(checksum, signature, key, expected)

    def test_workflow_audit_rejects_tag_pinned_action_and_unsafe_trigger(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workflow = Path(temporary) / "bad.yml"
            workflow.write_text(
                "name: bad\non:\n  pull_request_target:\npermissions: {}\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            errors = audit(workflow)
            self.assertTrue(any("untrusted trigger" in error for error in errors))
            self.assertTrue(any("full commit SHA" in error for error in errors))

    def test_workflow_audit_rejects_runner_context_in_job_level_env(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workflow = Path(temporary) / "bad-runner-context.yml"
            workflow.write_text(
                "name: bad\non:\n  workflow_dispatch:\npermissions: {}\njobs:\n  test:\n    env:\n      OUTPUT: ${{ runner.temp }}/output\n    steps:\n      - run: echo bad\n",
                encoding="utf-8",
            )
            errors = audit(workflow)
            self.assertTrue(any("runner.temp is unavailable" in error for error in errors))
