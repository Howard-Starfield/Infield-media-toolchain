# ADR 0001: Signed flat platform archives

## Status

Accepted.

## Context

Infield and LinkedVault need one-click installation of media tools without
putting binaries in application source control. Nested component archives would
require a second untrusted extraction pass and obscure the exact executable
paths each backend must validate.

## Decision

Each release contains one signed manifest and one outer archive per target.
The archive directly contains `bin/ffmpeg.exe`, `bin/ffprobe.exe`,
`bin/yt-dlp.exe`, and `bin/deno.exe`, plus notices/licenses. Manifest v1 lists
each executable separately by kind, path, hash, and optional size. The root
manifest signature is Ed25519 over the fixed-order canonical payload excluding
the signature object.

## Consequences

The backend has a single archive extraction boundary and can reason about
media-core and web-media readiness from four concrete files. Manifest v1 is
intentionally fixed to one `windows-x86_64` platform; adding another platform,
changing component kinds, or changing canonicalization requires a new schema
version and a coordinated consumer update.
