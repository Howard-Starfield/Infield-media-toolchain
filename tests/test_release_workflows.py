from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from audit_workflows import audit  # noqa: E402
from release_lib import ToolchainError, load_json  # noqa: E402
from validate_repository_ref import validated_repository_ref_sha  # noqa: E402
from validate_source_run import validated_source_sha  # noqa: E402


BUILD_WORKFLOW = ROOT / ".github" / "workflows" / "build-candidate.yml"
PROMOTE_WORKFLOW = ROOT / ".github" / "workflows" / "promote-release.yml"
VERIFY_WORKFLOW = ROOT / ".github" / "workflows" / "verify-release.yml"
SOURCE_RUN_VALIDATOR = ROOT / "scripts" / "validate_source_run.py"
RELEASE_RUNBOOK = ROOT / "docs" / "RELEASE_RUNBOOK.md"
THREAT_MODEL = ROOT / "docs" / "THREAT_MODEL.md"


class ReleaseWorkflowContractTests(unittest.TestCase):
    def test_protected_branch_ref_must_still_equal_the_approved_revision(self) -> None:
        approved_sha = "a" * 40
        response = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": approved_sha},
        }
        self.assertEqual(
            validated_repository_ref_sha(response, "main", approved_sha),
            approved_sha,
        )
        response["object"]["sha"] = "b" * 40
        with self.assertRaisesRegex(ToolchainError, "protected branch moved"):
            validated_repository_ref_sha(response, "main", approved_sha)
        response["object"]["sha"] = approved_sha
        response["ref"] = "refs/heads/not-main"
        with self.assertRaisesRegex(ToolchainError, "not the protected branch"):
            validated_repository_ref_sha(response, "main", approved_sha)

    def test_single_maintainer_model_is_explicit_and_stable_remains_no_go(self) -> None:
        runbook = RELEASE_RUNBOOK.read_text(encoding="utf-8")
        runbook_flat = " ".join(runbook.split())
        threat_model = THREAT_MODEL.read_text(encoding="utf-8")
        for required in (
            "single-maintainer release model",
            "no separation of duties or independent human authorization",
            "administrator bypass disabled",
            "advisory independent Codex adversarial review",
            "Stable publication remains an explicit NO-GO",
        ):
            self.assertIn(required, runbook_flat)
        self.assertIn("Single-maintainer account compromise or misconduct", threat_model)
        self.assertIn("prerelease canaries", threat_model)

    def test_deno_v2_9_5_pin_uses_release_asset_and_tag_commit_license(self) -> None:
        config = load_json(ROOT / "config" / "sources.json")
        web_media = next(component for component in config["components"] if component["id"] == "web-media")
        self.assertEqual(web_media["version"], "2026.07.04+deno.2.9.5")
        platform = web_media["platforms"]["windows-x86_64"]
        deno = next(artifact for artifact in platform["artifacts"] if artifact["id"] == "deno-win64")
        self.assertEqual(
            deno["url"],
            "https://github.com/denoland/deno/releases/download/v2.9.5/deno-x86_64-pc-windows-msvc.zip",
        )
        self.assertEqual(
            deno["sha256"],
            "171efab55ac6b9881fd53ee4c20f8bf3bb1340ffc618483746909014db12216a",
        )
        self.assertEqual(
            deno["upstream_checksum"]["url"],
            "https://github.com/denoland/deno/releases/download/v2.9.5/deno-x86_64-pc-windows-msvc.zip.sha256sum",
        )
        deno_license = next(
            supplemental
            for supplemental in platform["supplemental_files"]
            if supplemental["filename"] == "deno-LICENSE.md"
        )
        self.assertEqual(
            deno_license["url"],
            "https://raw.githubusercontent.com/denoland/deno/17fadf33a8df3af9488b9f42efd1f2290d6dc7a3/LICENSE.md",
        )
        self.assertEqual(
            deno_license["sha256"],
            "f62497fffecc0852960c8d3e6934b9db86d16396e9b604072e923892cae3a588",
        )
        yt_dlp_notices = next(
            supplemental
            for supplemental in platform["supplemental_files"]
            if supplemental["filename"] == "yt-dlp-THIRD_PARTY_LICENSES.txt"
        )
        self.assertEqual(
            yt_dlp_notices["sha256"],
            "b085c65586a953cdb4b13c6390d63ec984d66912e4b6a19e66ba3582f2ed104b",
        )

    def test_candidate_workflow_is_manual_signed_immutable_and_attested(self) -> None:
        workflow = BUILD_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(audit(BUILD_WORKFLOW), [])
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("if: github.ref == 'refs/heads/main'", workflow)
        self.assertIn("group: toolchain-release-${{ inputs.version }}", workflow)
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertIn("name: release-signing", workflow)
        self.assertIn("MANIFEST_SIGNING_KEY", workflow)
        self.assertIn("MANIFEST_SIGNING_KEY_ID", workflow)
        self.assertGreaterEqual(workflow.count("scripts/validate_repository_ref.py"), 2)
        self.assertLess(
            workflow.index("Confirm protected main did not move during approval"),
            workflow.index("Validate the candidate request"),
        )
        self.assertLess(
            workflow.index("Recheck protected main before candidate upload"),
            workflow.index("Upload immutable candidate"),
        )
        for script in (
            "scripts/fetch_sources.py",
            "scripts/package_release.py",
            "scripts/sign_manifest.py",
            "scripts/verify_manifest.py",
            "scripts/generate_sbom.py",
            "scripts/generate_hashes.py",
            "scripts/validate_candidate.py",
        ):
            self.assertIn(script, workflow)
        self.assertIn("actions/upload-artifact@", workflow)
        self.assertIn(
            "actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1",
            workflow,
        )
        self.assertNotIn("ea165f8d65b6e75b540449e92b4886f43607fa02", workflow)
        self.assertIn("overwrite: false", workflow)
        self.assertIn("retention-days: 14", workflow)
        self.assertIn("actions/attest-build-provenance@", workflow)
        self.assertIn("4d101475d8b20a2381f78447822ac1eab6504dd8", workflow)
        self.assertIn("subject-checksums:", workflow)
        self.assertIn("Materialize the stable manifest alias", workflow)
        self.assertIn("$DIST/manifest.json", workflow)
        self.assertNotIn("DIST: ${{ runner.temp }}", workflow)
        self.assertNotIn("DOWNLOADS: ${{ runner.temp }}", workflow)
        self.assertIn(
            'echo "DIST=$RUNNER_TEMP/infield-toolchain-candidate"', workflow
        )
        self.assertIn(
            'echo "DOWNLOADS=$RUNNER_TEMP/infield-toolchain-downloads"', workflow
        )
        self.assertIn('} >> "$GITHUB_ENV"', workflow)
        self.assertIn("cmp --silent", workflow)
        self.assertNotIn("gh release create", workflow)
        self.assertLess(
            workflow.index("Check repository source policy before protected secrets"),
            workflow.index("MANIFEST_SIGNING_KEY"),
        )

    def test_promotion_verifies_the_immutable_candidate_before_release(self) -> None:
        workflow = PROMOTE_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(audit(PROMOTE_WORKFLOW), [])
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("if: github.ref == 'refs/heads/main'", workflow)
        self.assertIn(
            "group: toolchain-promote-release-channel",
            workflow,
        )
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertIn("name: release-promotion", workflow)
        self.assertIn("actions: read", workflow)
        self.assertIn("attestations: read", workflow)
        self.assertIn("contents: write", workflow)
        self.assertIn("candidate_run_id:", workflow)
        self.assertIn("stable_confirmation:", workflow)
        self.assertIn("PROMOTE_STABLE", workflow)
        self.assertIn("scripts/validate_source_run.py", workflow)
        self.assertIn('if [[ "$head_sha" != "$GITHUB_SHA" ]]', workflow)
        self.assertGreaterEqual(workflow.count("scripts/validate_repository_ref.py"), 3)
        self.assertLess(
            workflow.index("Confirm protected main did not move during approval"),
            workflow.index("Validate the promotion request and source run"),
        )
        self.assertLess(
            workflow.index('main_ref="$RUNNER_TEMP/protected-main-before-draft.json"'),
            workflow.index('gh api --method POST "repos/$GITHUB_REPOSITORY/git/refs"'),
        )
        self.assertLess(
            workflow.index('main_ref="$RUNNER_TEMP/protected-main-before-publish.json"'),
            workflow.index('gh api --method PATCH "repos/$GITHUB_REPOSITORY/releases/$RELEASE_ID"'),
        )
        self.assertNotIn("Check out the candidate verifier revision", workflow)
        self.assertNotIn("Check candidate verifier source policy", workflow)
        self.assertIn("gh run download", workflow)
        self.assertIn("gh attestation verify", workflow)
        self.assertIn("--deny-self-hosted-runners", workflow)
        self.assertIn("scripts/validate_candidate.py", workflow)
        self.assertIn("scripts/verify_manifest.py", workflow)
        self.assertIn("--expected-key-id", workflow)
        self.assertIn("gh release create", workflow)
        self.assertIn("scripts/validate_release_publication.py tag", workflow)
        self.assertIn("scripts/validate_release_publication.py stable-upgrade", workflow)
        self.assertIn("repos/$GITHUB_REPOSITORY/releases/latest", workflow)
        self.assertIn("Reject stable downgrade before tag or draft release", workflow)
        self.assertIn("Recheck stable version before publishing", workflow)
        self.assertIn("make_latest=false", workflow)
        self.assertIn("make_latest=true", workflow)
        self.assertIn('-f "make_latest=$make_latest"', workflow)
        self.assertNotIn('-F "make_latest=$make_latest"', workflow)
        self.assertIn("Verify stable latest manifest endpoint", workflow)
        self.assertIn("Verify public canary endpoint and stable latest isolation", workflow)
        self.assertIn("https://github.com/$GITHUB_REPOSITORY/releases/download/$tag/", workflow)
        self.assertIn("Snapshot stable latest selection before canary publication", workflow)
        self.assertIn("scripts/validate_release_publication.py latest-unchanged", workflow)
        self.assertIn("Clean up a newly created hidden release after pre-publication failure", workflow)
        self.assertIn("scripts/validate_release_publication.py cleanup", workflow)
        self.assertIn('"repos/$GITHUB_REPOSITORY/releases/$RELEASE_ID"', workflow)
        self.assertGreaterEqual(workflow.count("release_cleanup_confirmed="), 4)
        self.assertIn('"$created_tag" == 1 && "$release_cleanup_confirmed" == 1', workflow)
        self.assertIn(
            '"$CREATED_TAG" == \'true\' && "$release_cleanup_confirmed" == \'true\'',
            workflow,
        )
        self.assertLess(
            workflow.index("scripts/validate_release_publication.py cleanup"),
            workflow.index('"$created_tag" == 1 && "$release_cleanup_confirmed" == 1'),
        )
        self.assertNotIn("Roll back a failed public canary verification", workflow)
        self.assertNotIn('gh release delete "$tag"', workflow)
        self.assertIn("scripts/validate_release_publication.py latest", workflow)
        self.assertIn('"repos/$GITHUB_REPOSITORY/releases/assets/$asset_id"', workflow)
        self.assertIn('retry_asset_to_file "$latest_asset_id"', workflow)
        self.assertIn("retry_api_to_file", workflow)
        self.assertIn("for attempt in 1 2 3 4 5", workflow)
        self.assertLess(
            workflow.index("Reject stable downgrade before tag or draft release"),
            workflow.index("Create or resume a hidden verified release"),
        )
        self.assertLess(
            workflow.index("Recheck stable version before publishing"),
            workflow.index("Publish the revalidated draft release"),
        )
        self.assertLess(
            workflow.index("Publish the revalidated draft release"),
            workflow.index("Verify stable latest manifest endpoint"),
        )
        self.assertIn("repos/$GITHUB_REPOSITORY/git/refs", workflow)
        self.assertIn("release_flags=(--draft)", workflow)
        self.assertIn("gh release upload", workflow)
        self.assertIn("gh release download", workflow)
        self.assertIn("--method PATCH", workflow)
        self.assertIn("--verify-tag", workflow)
        self.assertIn("Re-download and verify hidden release bytes", workflow)
        self.assertIn('-f "sha=$CANDIDATE_SHA"', workflow)
        self.assertNotIn('gh release create "$tag" "$CANDIDATE_DIR"/*', workflow)
        self.assertNotIn("scripts/fetch_sources.py", workflow)
        self.assertNotIn("scripts/package_release.py", workflow)
        self.assertNotIn("scripts/sign_manifest.py", workflow)
        self.assertNotIn("${{ secrets.MANIFEST_SIGNING_KEY }}", workflow)
        self.assertIn("scripts/validate_repository_ref.py", workflow)
        self.assertNotIn("CANDIDATE_DIR: ${{ runner.temp }}", workflow)
        self.assertNotIn("REMOTE_VERIFY_DIR: ${{ runner.temp }}", workflow)
        self.assertNotIn("LATEST_MANIFEST_DIR: ${{ runner.temp }}", workflow)
        self.assertIn('echo "CANDIDATE_DIR=$RUNNER_TEMP/infield-toolchain-candidate"', workflow)
        self.assertIn('} >> "$GITHUB_ENV"', workflow)
        self.assertLess(
            workflow.index("Check protected workflow source policy"),
            workflow.index("MANIFEST_SIGNING_KEY_ID"),
        )

    def test_verify_workflow_is_read_only_recovery_with_a_guard_before_secret_use(self) -> None:
        workflow = VERIFY_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(audit(VERIFY_WORKFLOW), [])
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("if: github.ref == 'refs/heads/main'", workflow)
        self.assertIn("group: toolchain-verify-${{ inputs.version }}", workflow)
        self.assertIn("timeout-minutes: 45", workflow)
        self.assertIn("name: release-promotion", workflow)
        self.assertIn("attestations: read", workflow)
        self.assertIn("contents: read", workflow)
        self.assertNotIn("contents: write", workflow)
        self.assertNotIn("${{ secrets.MANIFEST_SIGNING_KEY }}", workflow)
        self.assertIn("MANIFEST_SIGNING_KEY_ID", workflow)
        self.assertIn("scripts/validate_repository_ref.py", workflow)
        self.assertLess(
            workflow.index("Confirm protected main did not move during approval"),
            workflow.index("Read the published lightweight tag"),
        )
        for forbidden in ("gh release create", "gh release upload", "--method PATCH", "--method POST", "--method DELETE"):
            self.assertNotIn(forbidden, workflow)
        self.assertIn("gh release download", workflow)
        self.assertNotIn("Check out the published tag verifier revision", workflow)
        self.assertNotIn("ref: ${{ steps.published_tag.outputs.target_sha }}", workflow)
        self.assertIn("gh attestation verify", workflow)
        self.assertIn("--deny-self-hosted-runners", workflow)
        self.assertIn("scripts/validate_release_publication.py release", workflow)
        self.assertIn("scripts/validate_candidate.py", workflow)
        self.assertIn("scripts/verify_manifest.py", workflow)
        self.assertIn("Verify stable latest manifest endpoint without mutation", workflow)
        self.assertIn('retry_asset_to_file "$latest_asset_id"', workflow)
        self.assertIn("for attempt in 1 2 3 4 5", workflow)
        self.assertNotIn("PUBLISHED_DIR: ${{ runner.temp }}", workflow)
        self.assertNotIn("LATEST_MANIFEST_DIR: ${{ runner.temp }}", workflow)
        self.assertIn('echo "PUBLISHED_DIR=$RUNNER_TEMP/infield-toolchain-published-release"', workflow)
        self.assertIn('} >> "$GITHUB_ENV"', workflow)
        self.assertLess(
            workflow.index("Check protected verification workflow source policy"),
            workflow.index("MANIFEST_SIGNING_KEY_ID"),
        )

    def test_all_dispatch_workflows_use_the_strict_semver_prerelease_grammar(self) -> None:
        strict_prerelease = "(?:[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
        for workflow_path in (BUILD_WORKFLOW, PROMOTE_WORKFLOW, VERIFY_WORKFLOW):
            workflow = workflow_path.read_text(encoding="utf-8")
            self.assertIn(strict_prerelease, workflow)
            self.assertNotIn('r"(?:-[0-9A-Za-z-]+', workflow)

    def test_source_run_validation_requires_the_real_rest_contract(self) -> None:
        validator = SOURCE_RUN_VALIDATOR.read_text(encoding="utf-8")
        self.assertIn(".github/workflows/build-candidate.yml", validator)
        self.assertIn('value.get("event") != "workflow_dispatch"', validator)
        self.assertIn('value.get("head_branch") != branch', validator)
        source_run = {
            "status": "completed",
            "conclusion": "success",
            "path": ".github/workflows/build-candidate.yml",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_repository": {"full_name": "Howard-Starfield/Infield-media-toolchain"},
            "head_sha": "a" * 40,
        }
        self.assertEqual(
            validated_source_sha(
                source_run,
                "howard-starfield/infield-media-toolchain",
                "main",
                ".github/workflows/build-candidate.yml",
            ),
            "a" * 40,
        )
        source_run["event"] = "push"
        with self.assertRaisesRegex(ToolchainError, "manually dispatched"):
            validated_source_sha(
                source_run,
                "howard-starfield/infield-media-toolchain",
                "main",
                ".github/workflows/build-candidate.yml",
            )


if __name__ == "__main__":
    unittest.main()
