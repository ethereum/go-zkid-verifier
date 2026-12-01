#!/usr/bin/env bash
set -euo pipefail

RELEASE_URL="https://github.com/privacy-ethereum/zkID/releases/download/RSA-X.509-Cert-v2.0.0"
KEYS_DIR="$(cd "$(dirname "$0")/.." && pwd)/keys"

KEYS=(
  cert_chain_rs2048_verifying.key
  cert_chain_rs4096_verifying.key
  user_sig_rs2048_verifying.key
)

mkdir -p "$KEYS_DIR"

# Always re-download, so a key left from an older release is replaced.
for key in "${KEYS[@]}"; do
  echo "Downloading $key.gz..."
  curl -fL --progress-bar "$RELEASE_URL/$key.gz" -o "$KEYS_DIR/$key.gz.tmp"
  gunzip -c "$KEYS_DIR/$key.gz.tmp" > "$KEYS_DIR/$key.tmp"
  rm "$KEYS_DIR/$key.gz.tmp"
  mv "$KEYS_DIR/$key.tmp" "$KEYS_DIR/$key"
  echo "Extracted $key"
done

echo "All verifying keys ready in $KEYS_DIR"
