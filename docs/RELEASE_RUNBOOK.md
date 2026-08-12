# Release and signing runbook

This runbook deliberately has a manual trust bootstrap. The repository must
never create, store, or commit a production private key.

## One-time production bootstrap

Perform this on an isolated administrator-controlled machine, outside this
checkout. Record the ceremony, custodian, public-key SHA-256, and key ID in the
private release register.

1. Create an Ed25519 key pair outside the repository:

   ```bash
   umask 077
   openssl genpkey -algorithm Ed25519 -out manifest-signing.key
   openssl pkey -in manifest-signing.key -pubout -out manifest-signing.pub
   base64 -w0 manifest-signing.key
   ```

   The last command produces the value for the GitHub secret. Do not paste it
   into an issue, shell history, this repository, or Infield configuration.

2. Choose a stable, non-secret ID such as `infield-ed25519-2026-01`. In the
   protected GitHub environment named `release-signing`, create these required
   secrets:

   - `MANIFEST_SIGNING_KEY`: the base64-encoded PEM private key from step 1.
   - `MANIFEST_SIGNING_KEY_ID`: the chosen key ID.

   Require approval by release owners, restrict the environment to protected
   `main`, and do not grant it to pull-request workflows. The candidate
   workflow fails closed when either secret is missing.

   Create a separate protected `release-promotion` environment for the
   promotion and read-only verification workflows. It needs only
   `MANIFEST_SIGNING_KEY_ID`, not the private key. Give both environments
   required reviewers and restrict them to protected `main`; the candidate
   workflow uses `release-signing`, while promotion and verification use
   `release-promotion`.

3. Review and commit only `manifest-signing.pub` as
   `keys/manifest-signing.pub`. Compute and record its PEM-byte SHA-256 using
   `sha256sum manifest-signing.pub` or `Get-FileHash` before committing.
   A reviewer independently compares the recorded hash, the committed public
   key, and the secret ceremony record.

4. Derive the exact Rust trust tuple from the same reviewed PEM, then have an
   independent reviewer compare the emitted PEM SHA-256 comment with the hash
   recorded in step 3:

   ```bash
   python3 scripts/export_rust_public_key.py \
     --public-key keys/manifest-signing.pub \
     --key-id infield-ed25519-2026-01 \
     --format rust
   ```

   The value copied to Infield is the base64 of the **raw 32-byte Ed25519
   public key**, not the PEM text or a DER/SPKI value. Add the emitted tuple to
   Infield's `TRUSTED_MANIFEST_KEYS` alongside the key ID. Before publishing
   any endpoint, ship an Infield build containing that tuple. Infield must not
   obtain its key from this repository or the release server. See
   [CONSUMER_CONTRACT.md](CONSUMER_CONTRACT.md).

5. Configure GitHub repository settings: protect `main`, require source-pin
   owner review, restrict workflow-dispatch permissions, and retain artifact
   attestations for the release retention period.

## Repository controls bootstrap (release-blocking)

**NO-GO for the first release:** source code and a green candidate are not
enough. An administrator with repository-policy authority must complete and
record this checklist before enabling either release environment. Do not choose
reviewers or relax any setting from a workflow or pull request.

1. Protect `main` with pull-request-only changes, required approving reviews,
   required status checks, CODEOWNERS review for release-sensitive paths, and
   stale-review dismissal. Disable administrator/app/user bypasses and force
   pushes/deletions for the release path. The exact reviewer count and people
   are an owner decision, but the policy must prevent the author from approving
   their own release-sensitive change.
2. Set the repository Actions policy to selected/reviewed actions only and
   require full commit-SHA pinning. Review and allow the exact pinned actions
   used by the workflows; do not leave the repository-wide Actions policy open.
3. Create `release-signing` as a protected environment restricted to protected
   `main`. Require independent deployment reviewers, enable no-self-review,
   and scope it to only `MANIFEST_SIGNING_KEY` and
   `MANIFEST_SIGNING_KEY_ID`. No pull-request, fork, or unprotected branch may
   access it.
4. Create `release-promotion` as a separately protected environment, also
   restricted to protected `main`, with independent deployment reviewers and
   no-self-review. Give it only `MANIFEST_SIGNING_KEY_ID`; it must never receive
   the private signing key.
5. Record evidence of the protected branch/ruleset, Actions policy, both
   environment branch restrictions, reviewer/no-self-review settings, and
   secret scopes in the private release register. Recheck this evidence before
   the first promotion and after any repository-policy change.

Until these controls exist, the workflows intentionally cannot establish a
production release trust boundary. A code PR may be ready, but the first
release remains blocked.

## Produce a candidate

1. Land reviewed source pins on protected `main`; validation must be green.
2. Open **Actions > Build release candidate > Run workflow** on protected
   `main`. Select `canary` with a SemVer `-canary` version, or `stable` with a
   normal SemVer version.
3. The workflow verifies upstream material, safely packages a flat archive,
   generates an SPDX SBOM and SHA256SUMS, embeds an Ed25519 signature in the
   manifest, verifies it against the committed public key, and emits GitHub
   provenance attestations. It uploads an immutable
   `release-candidate-v<version>` Actions artifact with a 14-day retention; it
   does not create a GitHub Release or channel endpoint. A stable candidate
   also contains a byte-identical, hashed `manifest.json` alias; a canary
   candidate deliberately does not.
   Each upstream transfer has a 30-second socket timeout, a 20-minute total
   transfer deadline, and a size limit (4 GiB for tool archives, 16 MiB for
   checksum/signature/license metadata). Candidate archive validation and the
   Infield installer share an extraction ceiling of 1,024 members and
   1,610,612,736 uncompressed bytes (1.5 GiB). Candidate and promotion jobs
   are each capped at 60 minutes.
4. For a canary, test native Infield installation, media import, web download,
   update/downgrade handling, and rollback. Retain the candidate run ID.

## Promote a candidate

1. Open **Actions > Promote release > Run workflow** on protected `main`.
2. Supply the successful candidate run ID, identical version, and its channel.
   For `stable`, type exactly `PROMOTE_STABLE` in the confirmation field. A
   stable promotion rejects prerelease versions; a canary promotion requires a
   `-canary` prerelease and rejects the stable confirmation.
3. The protected `release-promotion` environment verifies that the source run
   was built from the exact current protected `main` revision. It executes only
   the current reviewed verifier code, downloads the run's immutable named
   candidate artifact, verifies its GitHub-hosted build attestations, and checks
   SHA256SUMS, safe archive content, component hashes, manifest signature,
   expected key ID, and channel asset contract. An older candidate must be
   rebuilt after any release-workflow or verifier change. Before any stable tag
   or draft release is created or resumed, promotion
   queries GitHub's current `releases/latest` release. A current release must
   be a published non-prerelease with a `v`-prefixed stable SemVer tag, and the
   requested stable core version must be strictly greater; build metadata does
   not bypass this. A 404 is allowed for the first stable release. Stable
   and canary promotions share a publication lock; stable repeats the version
   check immediately before publication. The workflow then creates an atomic lightweight tag at
   that exact source SHA. It never fetches, rebuilds, re-signs, or rewrites a
   candidate.
4. Promotion creates or resumes only a matching **draft** release for that tag,
   uploads its complete expected asset set while it is hidden, downloads and
   revalidates those remote assets, then publishes the release. A rerun may
   resume the same matching draft; it fails closed for a mismatched or already
   published tag/release. A final failure handler validates ownership and cleans
   up only a draft and tag created by that run if hidden verification fails.
5. Complete native Infield UAT on the candidate before running promotion. A
   stable release publishes the `manifest.json` alias consumed by the stable
   `releases/latest` endpoint. A canary release is prerelease-only and has no
   stable alias; use an explicitly configured development/test endpoint for
   its versioned manifest. Stable endpoints must not point at a prerelease. The
   publish PATCH explicitly sets `make_latest=true` for stable and
   `make_latest=false` for canary. Canary publication re-downloads and validates
   the public release and proves that the stable latest selection is unchanged.
   A failed public read is retained as release-incident evidence and must be
   rechecked with the read-only verification workflow; automation never deletes
   an already-published release or tag. After stable publication, the workflow reads
   `/releases/latest`, requires the exact `v<version>` tag, downloads that
   release's `manifest.json`, proves it byte-identical to the immutable versioned
   manifest, and verifies its Ed25519 signature again.

## Recover from a post-publication verification failure

The publish PATCH is deliberately not retried. If it succeeds but a later tag,
`releases/latest`, or asset read exhausts its bounded retries, the promotion
job fails rather than risk replacing a published release on a rerun. Do **not**
run promotion again to recover that state.

On protected `main`, dispatch **Verify published release** with the exact
published version and channel instead. It is a protected, read-only workflow:
it keeps the current reviewed verifier revision checked out, reads the existing
lightweight tag and release assets, validates GitHub build attestations and the
candidate archive, SHA256SUMS, SBOM, signed manifest, and expected key ID, and
for stable releases rechecks the exact latest tag plus byte-identical signed
`manifest.json` alias. It creates no tags, releases, or assets. Escalate a
failed verify-only run as a release incident; it is evidence of a real hosting,
policy, or artifact discrepancy rather than authorization to re-promote.

## BtbN source-release and rehosting boundary

The configured BtbN FFmpeg source is an `autobuild-...` GitHub release. Its
timestamped URL and release label are useful retrieval coordinates, but they
are not an immutable cryptographic identity: upstream release metadata, assets,
and checksum sidecars can be changed, removed, or made unavailable. Treat a
changed sidecar or download as a failed build, not as permission to update a
pin in place.

The reviewed SHA-256 in `config/sources.json` is the source acceptance
boundary. `fetch_sources.py` requires the BtbN sidecar entry and downloaded
archive to agree with that exact hash. A proposed BtbN update therefore needs
two independent retrievals/reviews of the artifact, sidecar, LGPL build
variant, and source route before its hash changes. Preserve the prior stable
candidate for rollback.

After candidate creation, GitHub Actions stores an immutable, attested copy of
the flat Infield payload. The GitHub Release is Infield's rehosted distribution
boundary: installers trust the reviewed Ed25519 manifest plus archive and
component hashes, not a live BtbN URL. Rehosting does not make a BtbN autobuild
an official FFmpeg release or remove LGPL notice/source obligations; retain the
upstream license and compliance evidence with the release record.

## Rotate or revoke a key

1. Generate a new key outside the repository and follow the public-key review
   procedure above with a new `MANIFEST_SIGNING_KEY_ID`.
2. Release an Infield update that trusts both old and new IDs during a bounded
   overlap. Verify a canary signed by the new key.
3. Change the protected signing secrets, promote a new stable release, then
   remove the old key from new Infield builds after the overlap window.
4. For suspected compromise, stop promotion immediately, remove the affected
   ID from service configuration, publish remediation guidance, rotate the key,
   and issue a replacement manifest. Do not silently replace an existing asset.
