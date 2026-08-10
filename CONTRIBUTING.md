# Contributing

Contributions should make the release chain more reviewable, deterministic, or
safe. This is not a fork of FFmpeg, yt-dlp, or Deno; submit product changes to
their upstream projects.

## Before opening a pull request

1. Do not add binaries, downloaded archives, signing keys, credentials, or
   generated release output to Git. `scripts/check_repository.py` scans both
   tracked and non-ignored working-tree source; its only key exceptions are the
   reviewed manifest public key and reviewed yt-dlp upstream public key.
2. Keep upstream updates confined to `config/sources.json`, notices, and tests
   that prove the changed contract.
3. Run the commands in the README. Changes to workflows must also pass
   `scripts/audit_workflows.py`.
4. Explain the upstream release/tag, checksum source, signature status,
   licensing impact, and rollback path in the pull request.

## Source-pin changes

Changing a SHA-256 is a security-sensitive review. The change needs two
reviewers, independent retrieval of the upstream checksum/signature, and a
canary release before stable promotion. Never replace a pin with a mutable
`latest` URL or make verification optional.

## Signing and release changes

Do not add a private key or use an unprotected GitHub secret. The bootstrap,
rotation, and release procedure is deliberately manual; follow
[docs/RELEASE_RUNBOOK.md](docs/RELEASE_RUNBOOK.md).
