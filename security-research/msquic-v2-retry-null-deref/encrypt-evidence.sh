#!/usr/bin/env bash
set -Eeuo pipefail

RESULTS="$GITHUB_WORKSPACE/msquic-e2e-results"
OUT="$GITHUB_WORKSPACE/encrypted-evidence"
PUB="$GITHUB_WORKSPACE/security-research/msquic-v2-retry-null-deref/evidence-encryption-public.pem"
mkdir -p "$RESULTS" "$OUT"

{
  echo "target_source_sha=26aef1155cc92466bd1d9e462343737dc1dcb36a"
  echo "workflow_commit=$GITHUB_SHA"
  echo "runner=$RUNNER_OS/$RUNNER_ARCH"
  uname -a
  cat /etc/os-release
  lscpu | sed -n '1,30p'
  gcc --version | head -n 1
  g++ --version | head -n 1
  cmake --version | head -n 1
  gdb --version | head -n 1
  dotnet --info
  if [[ -d "$RUNNER_TEMP/msquic" ]]; then
    echo "source_sha=$(git -C "$RUNNER_TEMP/msquic" rev-parse HEAD)"
    git -C "$RUNNER_TEMP/msquic" status --short
    git -C "$RUNNER_TEMP/msquic" submodule status
  fi
  if [[ -e "$RUNNER_TEMP/msquic/build/bin/Release/libmsquic.so.2" ]]; then
    sha256sum "$RUNNER_TEMP/msquic/build/bin/Release/libmsquic.so.2"
    readelf -n "$RUNNER_TEMP/msquic/build/bin/Release/libmsquic.so.2" | grep -A2 'Build ID' || true
    ldd "$RUNNER_TEMP/msquic/build/bin/Release/libmsquic.so.2" || true
  fi
  echo "build_exit=$(cat "$RESULTS/build.exit" 2>/dev/null || echo not-run)"
  echo "matrix_exit=$(cat "$RESULTS/matrix.exit" 2>/dev/null || echo not-run)"
} > "$RESULTS/environment.txt" 2>&1

# Test-only CA/server private keys are never placed in the downloadable evidence.
find "$RESULTS" -type f \( -name '*.key' -o -name '*.csr' -o -name '*.srl' -o -name '*.ext' \) -delete

tar -czf "$OUT/evidence.tar.gz" -C "$GITHUB_WORKSPACE" msquic-e2e-results
MASTER_HEX="$(openssl rand -hex 64)"
AES_HEX="${MASTER_HEX:0:64}"
MAC_HEX="${MASTER_HEX:64:64}"
IV_HEX="$(openssl rand -hex 16)"

openssl enc -aes-256-cbc -K "$AES_HEX" -iv "$IV_HEX" \
  -in "$OUT/evidence.tar.gz" -out "$OUT/evidence.ciphertext"
python3 - "$IV_HEX" "$OUT/iv.bin" <<'PY'
import pathlib, sys
pathlib.Path(sys.argv[2]).write_bytes(bytes.fromhex(sys.argv[1]))
PY
cat "$OUT/iv.bin" "$OUT/evidence.ciphertext" > "$OUT/authenticated.bin"
openssl dgst -sha256 -mac HMAC -macopt "hexkey:$MAC_HEX" -binary \
  "$OUT/authenticated.bin" > "$OUT/mac.bin"
cat "$OUT/iv.bin" "$OUT/evidence.ciphertext" "$OUT/mac.bin" > "$OUT/evidence.enc"

python3 - "$MASTER_HEX" "$OUT/master-key.bin" <<'PY'
import pathlib, sys
pathlib.Path(sys.argv[2]).write_bytes(bytes.fromhex(sys.argv[1]))
PY
openssl pkeyutl -encrypt -pubin -inkey "$PUB" \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 \
  -in "$OUT/master-key.bin" -out "$OUT/master-key.enc"

sha256sum "$OUT/evidence.enc" "$OUT/master-key.enc" > "$OUT/SHA256SUMS.txt"
rm -f "$OUT/evidence.tar.gz" "$OUT/evidence.ciphertext" "$OUT/iv.bin" \
  "$OUT/authenticated.bin" "$OUT/mac.bin" "$OUT/master-key.bin"
echo "Encrypted evidence package prepared."
