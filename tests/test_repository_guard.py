from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

from check_repository import ALLOWED_PUBLIC_KEY_PATHS, scan_source_file  # noqa: E402


class RepositoryGuardTests(unittest.TestCase):
    def test_only_explicitly_reviewed_public_key_paths_are_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for relative_name in ALLOWED_PUBLIC_KEY_PATHS:
                relative = Path(relative_name)
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                if path.suffix == ".key":
                    path.write_text("-----BEGIN " + "PGP PUBLIC KEY BLOCK-----", encoding="utf-8")
                else:
                    path.write_text("-----BEGIN " + "PUBLIC KEY-----", encoding="utf-8")
                self.assertEqual(scan_source_file(root, relative), [])
            unreviewed = root / "keys" / "other.pem"
            unreviewed.write_text("not a key", encoding="utf-8")
            self.assertIn(
                "unapproved key-material extension: keys/other.pem",
                scan_source_file(root, Path("keys/other.pem")),
            )
            unreviewed_public = root / "notes.txt"
            unreviewed_public.write_text("-----BEGIN " + "PUBLIC KEY-----", encoding="utf-8")
            self.assertIn(
                "unapproved public key material: notes.txt",
                scan_source_file(root, Path("notes.txt")),
            )

    def test_content_scan_rejects_private_keys_and_literal_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.txt"
            source.write_text(
                "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\n"
                + "API_" + "TOKEN" + "=" + "not-a-placeholder\n"
                + "gh" + "p_" + "a" * 36,
                encoding="utf-8",
            )
            violations = scan_source_file(root, Path("source.txt"))
            self.assertIn("private key material: source.txt", violations)
            self.assertIn("literal sensitive assignment: source.txt", violations)
            self.assertIn("credential-shaped token: source.txt", violations)


if __name__ == "__main__":
    unittest.main()
