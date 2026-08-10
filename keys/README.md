# Manifest signing public key

`manifest-signing.pub` is intentionally absent until production trust is
bootstrapped. It must be an OpenSSL-readable Ed25519 PEM public key, reviewed
and committed separately from the protected private-key secret.

The release workflow requires it and verifies each signature against it before
the candidate is retained. Infield must pin the allowed
`MANIFEST_SIGNING_KEY_ID` plus the matching raw 32-byte Ed25519 public key as
base64, not the PEM text. Generate the exact Rust tuple with:

```bash
python3 scripts/export_rust_public_key.py \
  --public-key keys/manifest-signing.pub \
  --key-id "$MANIFEST_SIGNING_KEY_ID" \
  --format rust
```

Record and independently compare the PEM SHA-256 printed by that command; do
not fetch a key dynamically from the release server.

Never place a private key, an encrypted private key, or a `.p12` file in this
directory. `.gitignore` blocks common private-key names, but that is only a
safety net.
