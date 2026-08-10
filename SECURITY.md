# Security policy

## Reporting a vulnerability

Do not open a public issue for a suspected signing-key compromise, malicious
upstream artifact, manifest verification bypass, archive traversal, or
credential exposure. Use GitHub's private security advisory flow for this
repository, or contact the repository owner through the contact route listed
in the repository profile. Include the affected release/version, reproduction
steps, and any observed hashes.

We will acknowledge a report promptly, triage it privately, revoke affected
release guidance, and publish remediation details when users can act safely.

## Supported release channels

- `stable`: intended for normal Infield installation after promotion.
- `canary`: evaluation-only and never an implicit upgrade target for stable
  installations.

Only signed manifests whose key IDs are explicitly trusted by the installed
Infield version are supported. An unsigned manifest, an unknown key ID, or a
signature failure is a hard installation failure.

## Security boundaries

This repository protects the promotion pipeline; it does not make an upstream
tool safe to execute against arbitrary media or network locations. Releases
are built from pinned public upstream artifacts and should be reviewed for
their own advisories before promotion. The detailed assumptions and mitigations
are in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
