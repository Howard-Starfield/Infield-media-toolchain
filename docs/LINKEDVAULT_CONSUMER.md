# LinkedVault consumer notes

LinkedVault may consume the same signed toolchain release as Infield.
Manifest v1, signature rules, archive layout, and readiness derivation are
defined only in [CONSUMER_CONTRACT.md](CONSUMER_CONTRACT.md). This note adds
LinkedVault-specific install placement and integrity handoff; it does not
relax the contract.

## Why LinkedVault uses this toolchain

LinkedVault’s YouTube provider requires three reviewed helpers (`ffmpeg`,
`yt-dlp`, `deno`). LinkedVault uses the bundled `ffmpeg` for both yt-dlp merge
and post-download media verification, so a separate `ffprobe` binary is not
shipped. The preferred size-preserving path is:

1. keep the LinkedVault app installer small;
2. on first YouTube use (or an explicit “Download YouTube helpers” action),
   fetch this repository’s stable `manifest.json`;
3. verify the Ed25519 signature with a **build-time pinned** public key;
4. download, extract, and hash-check the platform archive;
5. only then admit helper execution.

Do not download helper binaries from upstream project release pages at
runtime. The reviewed pins live in this toolchain’s release manifest.

## Pin alignment with LinkedVault

`config/sources.json` is aligned with LinkedVault’s reviewed helper lock
(`docs/third-party/youtube-helpers-lock.json` in the LinkedVault repo) for:

| Component | Reviewed identity |
| --- | --- |
| yt-dlp | `2026.08.19` (`66674953…`) |
| deno | `2.9.5` zip (`171efab55…`) |
| ffmpeg | BtbN `n9.0.1-6-g9d4ca21220` LGPL win64 (`ccaa910d…` archive) |

When either side bumps a helper, update **both** the toolchain sources pin
and LinkedVault’s lock (or stop treating the old lock as the launch gate and
trust only the signed toolchain manifest + installed component digests).

## Recommended install root

Keep the contract layout (`bin/*.exe` + `licenses/`). Do not flatten into the
LinkedVault install directory unless a later ADR changes the consumer
contract.

Recommended Windows path:

```text
%LINKVAULT_DATA_DIR%\media-toolchain\<manifest-version>\
  bin\ffmpeg.exe
  bin\yt-dlp.exe
  bin\deno.exe
  licenses\...
  manifest.json          # exact bytes that were signature-verified
```

Default `%LINKVAULT_DATA_DIR%` is the existing `LinkVaultData` folder next to
the LinkedVault executable (same override env LinkedVault already uses).

Reasons:

- writing under `LinkVaultData` avoids Program Files permission failures;
- versioned directories allow atomic promote + keep-last-known-good rollback;
- the contract’s `bin/` layout stays intact for shared validation code.

## Helper resolution for LinkedVault

LinkedVault resolves the active toolchain root under `LinkVaultData` first:

1. read the recorded current toolchain version under `LinkVaultData`;
2. open `...\media-toolchain\<version>\bin\<name>.exe`;
3. re-verify size/SHA-256 against the stored verified manifest components
   before every launch (same fail-closed policy as today);
4. pass the verified `ffmpeg` directory to yt-dlp via `--ffmpeg-location`
   and Deno via `--js-runtimes` exactly as the existing managed-process
   adapter already does for bundled sidecars;
5. run post-download media verification through the same bundled `ffmpeg`
   binary (`-print_format json -show_format -show_streams`).

Do not copy unverified files beside `linkvault.exe`. If a flat install-dir
layout is required later, promote only after the same post-extract hash
checks succeed, and keep the signed manifest as the source of truth.

## Trust bootstrap

Pin the same Ed25519 raw public key tuple Infield uses, generated from
`keys/manifest-signing.pub` with `scripts/export_rust_public_key.py`. LinkedVault
must not fetch the PEM or key ID from the network. Key rotation is an app
update, not a manifest field.

Stable endpoint:

`https://github.com/Howard-Starfield/Infield-media-toolchain/releases/latest/download/manifest.json`

## Product gates still owned by LinkedVault

This toolchain does not satisfy LinkedVault’s `Y-PUBLIC-REVIEW` or
user-facing YouTube copy requirements. Publishing a toolchain release makes
helpers available; LinkedVault still decides when YouTube is enabled in a
public build and what acknowledgement text ships.
