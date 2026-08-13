# Third-party notices and redistribution instructions

The repository contains source pins and verification metadata, not the
third-party executables. Each release archive copies the applicable notices
and license files into `licenses/` alongside the tools.

## FFmpeg and FFprobe

`ffmpeg` and `ffprobe` are promoted from BtbN's specifically selected
`win64-lgpl` build, not a GPL build. FFmpeg is licensed under LGPL-2.1-or-later
when configured without GPL-only components. The release retains the upstream
`LICENSE.txt` and identifies its BtbN artifact, timestamped upstream release
coordinate, and reviewed SHA-256 in `config/sources.json`. The BtbN
`autobuild-*` coordinate is mutable and must not be treated as a cryptographic
identity.

Before redistribution, maintainers must review the exact build configuration,
the bundled license, and FFmpeg's LGPL compliance requirements. Preserve the
license notices and provide the corresponding-source route required by the
applicable LGPL terms; do not relabel a BtbN build as an official FFmpeg binary
release.

## yt-dlp and Deno

yt-dlp's Windows standalone is distributed under the upstream release terms;
the release copies its upstream `LICENSE` and
`THIRD_PARTY_LICENSES.txt`. Its release checksum file is GPG-signed and is
verified against the reviewed upstream public key at
`third_party/keys/yt-dlp-public.key` (fingerprint
`AC0CBBE6848D6A873464AF4E57CF65933B5A7581`).

Deno's Windows release is distributed under MIT terms. The release copies the
upstream `LICENSE.md` pinned to the Deno release commit. Deno publishes an
upstream SHA-256 sidecar; no upstream detached signature is configured for the
selected Windows asset, so the reviewed pin and sidecar must both match.

The SPDX SBOM records separate reviewed source packages for FFmpeg, yt-dlp,
and Deno from explicit per-artifact metadata in `config/sources.json`; it does
not infer individual versions from the combined web-media component version.
Those source packages declare LGPL-2.1-or-later, Unlicense, and MIT,
respectively. The FFmpeg/ffprobe files conclude `LGPL-2.1-or-later` and the
Deno file concludes `MIT`, each with a `GENERATED_FROM` relationship to its
upstream package. The `yt_dlp.exe` standalone is a PyInstaller bundle whose
included `THIRD_PARTY_LICENSES.txt` covers additional dependencies, so its file
`licenseConcluded` is deliberately `NOASSERTION`; this pipeline does not model
every bundled dependency. `licenseInfoInFiles` is `NOASSERTION` for every
executable because the pipeline does not scan embedded executable contents.
The archive/source packages are explicitly `filesAnalyzed: false` and do not
claim `CONTAINS` relationships for these standalone analyzed file records. The
SBOM document namespace includes the immutable archive SHA-256. The copied
license files and this notice remain in every release archive.

## Update checklist

For every source update: retrieve the release from the upstream project,
record reviewed URLs/revisions and SHA-256 values, verify a signature where
upstream provides one, confirm license/build variant, update this notice when
terms change, run canary, and retain the previous stable manifest for rollback.
For mutable BtbN autobuild coordinates, retain evidence from separate
retrievals plus a recorded fresh-lens review of the sidecar and exact artifact
hash rather than calling the URL immutable. In the documented
single-maintainer model that review is advisory analysis, not a second human
authorization.
