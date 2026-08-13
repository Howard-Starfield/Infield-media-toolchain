# Infield Media Toolchain

This repository promotes verified upstream media tools into a small,
versioned, signed installer payload for [Infield](https://github.com/Howard-Starfield/Infield).
It contains **no executable binaries**. GitHub Release assets contain the
reviewed distribution.

The initial target is `windows-x86_64` and has four installable files:

- `ffmpeg` and `ffprobe`, sourced from BtbN's explicitly LGPL FFmpeg build;
- `yt_dlp`, sourced from the official yt-dlp standalone release; and
- `deno`, sourced from the official Deno release.

Infield treats `ffmpeg` and `ffprobe` as **media-core**, and `yt_dlp` plus
`deno` as **web-media**. `web-media` is usable only when media-core is ready.

## What a release proves

1. `config/sources.json` pins every upstream URL, reviewed release/ref where
   available, expected SHA-256, and upstream checksum/signature source. BtbN
   `autobuild-*` releases are mutable retrieval coordinates, not immutable
   identities; their exact reviewed hash is the acceptance boundary.
2. The fetcher verifies the reviewed SHA-256 and the upstream checksum; it
   also verifies yt-dlp's signed checksum manifest with the bundled upstream
   public key.
3. The packager rejects unsafe archive paths, duplicate paths, and symlinks
   before extracting. It produces one deterministic archive per platform.
4. The manifest lists each installable file and the platform archive by hash
   and size, then signs the canonical manifest payload with the protected
   production Ed25519 key.
5. The release workflow emits an SPDX SBOM, SHA256SUMS, and GitHub artifact
   provenance attestations. Promotion verifies the manifest before publishing
   and prevents a stable core version from replacing the same or newer stable
   `releases/latest` release. A separate protected, read-only **Verify published
   release** workflow revalidates an exact existing version after a transient
   post-publication read failure; it cannot create or change release state.

The consumer-facing format is deliberately small and exact. See
[docs/CONSUMER_CONTRACT.md](docs/CONSUMER_CONTRACT.md); it is the handoff
contract for the Infield backend.

Stable releases alone contain `manifest.json`, byte-identical to their signed
versioned manifest, so GitHub's `releases/latest/download/manifest.json`
endpoint always selects a non-prerelease release. Canary releases intentionally
omit that alias and must be tested through an explicitly configured versioned
development endpoint.

## Repository layout

| Path | Purpose |
| --- | --- |
| `config/sources.json` | Reviewable upstream pins and package layout. |
| `schema/manifest.schema.json` | Manifest v1 structural preflight JSON Schema; the Python and Infield validators remain normative for duplicate-key and byte-level checks. |
| `scripts/` | Standard-library Python validation, fetching, packaging, signing, and SBOM tools. |
| `tests/` | Offline unit and packaging tests. |
| `manifests/` | Structurally valid stable/canary examples; their signatures are illustrative. |
| `docs/` | Consumer contract, security model, release runbook, and licensing records. |

## Local checks

Python 3.11+ is the only local runtime dependency for normal validation.

```powershell
py -3.11 scripts/validate_sources.py
py -3.11 scripts/validate_manifest.py manifests/stable.example.json
py -3.11 -m unittest discover -s tests -v
py -3.11 scripts/audit_workflows.py
py -3.11 scripts/check_repository.py
```

`fetch_sources.py` deliberately fails if GnuPG is unavailable for the signed
yt-dlp checksum verification. Release CI runs it on Ubuntu with GnuPG.

## Release trust bootstrap

No signing key is in this repository. Before the first release, follow the
protected-environment procedure in [docs/RELEASE_RUNBOOK.md](docs/RELEASE_RUNBOOK.md):

- generate the production **Ed25519** key outside this checkout;
- commit only `keys/manifest-signing.pub` after a recorded byte comparison and
  advisory fresh-lens review;
- configure protected GitHub environment secrets `MANIFEST_SIGNING_KEY` and
  `MANIFEST_SIGNING_KEY_ID`; and
- pin the same public key and allowed key ID in Infield before enabling the
  release endpoint. Infield pins the base64 raw 32-byte Ed25519 key tuple
  derived from the reviewed PEM with `scripts/export_rust_public_key.py`.

The release and promotion workflows fail closed if the key material, key ID,
or reviewed public key is absent.

This is currently a single-maintainer repository. Environment approval is an
explicit Howard-Starfield self-confirmation, not independent authorization.
Administrator bypass is disabled, strict CI and exact-SHA provenance remain
mandatory, and prerelease canary is the maximum allowed channel until packaged
Infield/native UAT and a separate stable-release decision are recorded.

The first production release is additionally blocked until the repository's
protected-branch, Actions policy, and protected-environment controls are
configured by an authorized repository owner. See
[docs/RELEASE_RUNBOOK.md](docs/RELEASE_RUNBOOK.md#repository-controls-bootstrap-release-blocking).

## License and third-party material

Repository code is MIT-licensed. The upstream media tools retain their own
licenses and notices; see [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).
Do not change a source pin or redistribute a release without reviewing its
license and security impact.
