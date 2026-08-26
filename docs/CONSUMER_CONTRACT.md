# Media toolchain manifest v1 consumer contract

This is the compatibility seam for consumer backends (Infield and LinkedVault).
Treat every failed check below as a hard, user-visible installation failure;
never fall back to an unsigned, partially verified, or older untrusted
artifact.

## Manifest shape and signature

The complete v1 object is exactly:

```json
{
  "schema_version": 1,
  "version": "0.1.0",
  "platforms": [{
    "target": "windows-x86_64",
    "archive": {"url": "./file.zip", "sha256": "...", "size_bytes": 1},
    "components": [
      {"kind": "ffmpeg", "path": "bin/ffmpeg.exe", "sha256": "...", "size_bytes": 1}
    ]
  }],
  "signature": {"algorithm": "ed25519", "key_id": "…", "value": "base64-raw-signature"}
}
```

The JSON Schema is a structural preflight: it requires exactly one
`windows-x86_64` platform and exactly one of each v1 component kind. The
security-critical parser and validator are still normative because JSON Schema
cannot detect duplicate JSON object members after parsing or enforce every
byte-level rule below.

The only v1 component kinds are `ffmpeg`, `yt_dlp`, and `deno`.
Unknown fields, duplicate JSON keys, duplicate targets, duplicate component
kinds, unsafe paths, unexpected component kinds, an unknown `key_id`, and a
signature that is not exactly 64 decoded bytes must be rejected.

`version` is SemVer and no more than 120 UTF-8 bytes. `size_bytes`, when
present, is an unsigned 64-bit integer. Component paths and relative archive
URLs use only ASCII letters, digits, `.`, `_`, `-`, and `/`; they reject empty,
`.` or `..` segments, drive prefixes, backslashes, and traversal. The Python
reference validator and each consumer's Rust validator enforce the same rules.
For v1, component paths are stricter still: the only accepted paths are
`bin/ffmpeg.exe`, `bin/yt-dlp.exe`, and `bin/deno.exe`,
matched to their respective kinds. Nested or alternative executable paths are
not a v1 extension point.

Signature bytes are Ed25519 over UTF-8 bytes of the payload **excluding
`signature`**, serialized as minified JSON with this fixed order:

1. Root: `schema_version`, `version`, `platforms`.
2. Platform: `target`, `archive`, `components`.
3. Archive: `url`, `sha256`, then `size_bytes` when present.
4. Component: `kind`, `path`, `sha256`, then `size_bytes` when present.

No whitespace is allowed in the signed serialization. The reference
canonicalizer is `scripts/release_lib.py:canonical_manifest_payload`.

## Trust bootstrap and rotation

The release workflow verifies the signature against the reviewed
`keys/manifest-signing.pub` **Ed25519 PEM**. Consumers do not consume that PEM
at runtime: each app's Rust `TRUSTED_MANIFEST_KEYS` store must contain the
matching `(key_id, base64(raw-32-byte-Ed25519-public-key))` tuple. Generate the
exact entry from the reviewed PEM with:

```bash
python3 scripts/export_rust_public_key.py \
  --public-key keys/manifest-signing.pub \
  --key-id "$MANIFEST_SIGNING_KEY_ID" \
  --format rust
```

An independent reviewer must compare the command's PEM SHA-256 comment with
the reviewed PEM hash before copying the tuple into a consumer. Consumers must
not fetch a PEM, raw key, or key ID from the manifest, GitHub, or a redirect
target. A key rotation is a consumer app update that adds the new tuple before
any manifest signed by it is offered. The old key remains accepted only for the
documented overlap window.

## Channels and endpoint names

The production stable endpoint is the byte-for-byte signed asset
`https://github.com/Howard-Starfield/Infield-media-toolchain/releases/latest/download/manifest.json`.
Only a non-prerelease stable release contains that alias; it is hashed,
candidate-validated, attested, and then published with its versioned manifest.
Promotion explicitly sets stable `make_latest=true` and, after publication,
requires GitHub's `releases/latest` tag to equal the new `v<version>`. It then
downloads the latest `manifest.json`, compares its bytes to the immutable
versioned manifest, and verifies its signature again. Canary publication sets
`make_latest=false`.

Canary releases are prereleases and deliberately contain only
`infield-media-toolchain-manifest-v<version>.json`; they never publish
`manifest.json` and cannot be reached via GitHub's `releases/latest` endpoint.
Testing one requires an explicitly configured development/test consumer
endpoint for that versioned asset. Production consumer builds must continue to
use the stable endpoint.

## Download and install procedure

1. Fetch the configured channel manifest over HTTPS without a downgrade. Resolve a
   relative archive URL against the manifest URL only; reject a different
   origin unless the application has an explicit allowlist.
2. Parse with duplicate-key detection, validate this exact v1 shape, check
   version downgrade policy, and verify the Ed25519 signature with the pinned
   public key before downloading the archive.
3. Select the exact `target` for the running platform. Stream the archive to a
   staging file, enforce `size_bytes` when present, then verify SHA-256.
4. Before extraction, reject absolute paths, drive-qualified paths, `.`/`..`
   traversal, NULs, duplicate normalized paths, symlinks/reparse points, and
   entries outside a fresh staging root. The v1 candidate boundary is at most
   **1,024 archive members** and **1,610,612,736 uncompressed bytes (1.5 GiB)**;
   enforce those limits before extraction.
5. Verify every listed component's normalized relative path, size, and SHA-256
   after extraction. Require all three v1 kinds for this first target; reject
   extra executable files under `bin/`.
6. Atomically replace the installed version only after all checks succeed.
   Preserve the prior known-good installation for rollback.

Readiness is derived by the consumer, not encoded as another manifest field:
`media-core` needs `ffmpeg`; `web-media` needs `yt_dlp`, `deno`, and a ready
media-core. Do not expose web-media as installed if media-core is missing or
mismatched. LinkedVault uses `ffmpeg` for post-download media verification as
well as yt-dlp merge; it does not require a separate `ffprobe` binary. LinkedVault install-root guidance is in
[LINKEDVAULT_CONSUMER.md](LINKEDVAULT_CONSUMER.md).

## Stable release ordering

Before stable promotion creates or resumes its tag/draft release, the workflow
queries GitHub's current `releases/latest` release. If one exists, it must be a
published, non-prerelease release with a `v`-prefixed stable SemVer tag, and the
requested stable **core** (`major.minor.patch`) must be strictly greater. Build
metadata does not change that comparison, so `1.2.3+new` cannot replace
`1.2.3+old`. The workflow repeats this check immediately before publishing;
canary releases do not participate in stable ordering.
