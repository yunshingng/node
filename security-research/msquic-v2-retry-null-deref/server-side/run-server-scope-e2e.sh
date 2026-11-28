#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="security-research/msquic-v2-retry-null-deref"
RESULTS="$GITHUB_WORKSPACE/msquic-server-scope-results"
APP="$ROOT/bin/Release/net10.0/MsQuicRetryE2E.dll"
LIB_DIR="${MSQUIC_LIB_DIR:?MSQUIC_LIB_DIR must point to the official Release MsQuic build}"
CASE="$RESULTS/established-server-connection"
CERT_DIR="$RESULTS/cert"
mkdir -p "$CASE" "$CERT_DIR"

export DOTNET_ROLL_FORWARD=LatestPatch
export LD_LIBRARY_PATH="$LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
ulimit -c unlimited

# Test-only CA and certificate; no TLS validation bypass is used.
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 2 \
  -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" \
  -subj "/CN=MsQuic server-scope E2E Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -newkey rsa:2048 -sha256 -nodes \
  -keyout "$CERT_DIR/server.key" -out "$CERT_DIR/server.csr" \
  -subj "/CN=localhost"

cat >"$CERT_DIR/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
EOF

openssl x509 -req -in "$CERT_DIR/server.csr" \
  -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
  -out "$CERT_DIR/server.crt" -days 2 -sha256 -extfile "$CERT_DIR/server.ext"

sudo install -m 0644 "$CERT_DIR/ca.crt" \
  /usr/local/share/ca-certificates/msquic-server-scope-e2e-ca.crt
sudo update-ca-certificates >/dev/null

SERVER_PID=""
RELAY_PID=""
CLIENT_PID=""
WATCHDOG_PID=""

cleanup() {
  set +e
  [ -n "$WATCHDOG_PID" ] && kill "$WATCHDOG_PID" 2>/dev/null
  [ -n "$CLIENT_PID" ] && kill "$CLIENT_PID" 2>/dev/null
  [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
  [ -n "$CLIENT_PID" ] && wait "$CLIENT_PID" 2>/dev/null
  [ -n "$RELAY_PID" ] && wait "$RELAY_PID" 2>/dev/null
  [ -n "$SERVER_PID" ] && wait "$SERVER_PID" 2>/dev/null
}
trap cleanup EXIT

MARKER="$CASE/client-connected"
INJECTED="$CASE/server-injection.txt"
rm -f "$MARKER" "$INJECTED"

dotnet "$APP" server "$CERT_DIR/server.crt" "$CERT_DIR/server.key" \
  >"$CASE/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 120); do
  if grep -q "SERVER_LISTENING=" "$CASE/server.log"; then break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$CASE/server.log"
    echo "FAIL: server exited before listening"
    exit 1
  fi
  sleep 0.1
done
grep -q "SERVER_LISTENING=" "$CASE/server.log" || {
  cat "$CASE/server.log"
  echo "FAIL: server did not become ready"
  exit 1
}

python3 "$ROOT/server-side/server-relay.py" \
  --listen 4567 --upstream 4568 \
  --marker "$MARKER" --injection-marker "$INJECTED" \
  >"$CASE/relay.log" 2>&1 &
RELAY_PID=$!
sleep 0.2

QUIC_REMOTE_IP=127.0.0.1 QUIC_REMOTE_PORT=4567 \
  dotnet "$APP" client "$MARKER" >"$CASE/client.log" 2>&1 &
CLIENT_PID=$!

for _ in $(seq 1 300); do
  if [ -s "$INJECTED" ]; then break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "FAIL: server exited before attack injection"
    cat "$CASE/server.log" "$CASE/relay.log"
    exit 1
  fi
  if ! kill -0 "$CLIENT_PID" 2>/dev/null && [ ! -s "$MARKER" ]; then
    set +e; wait "$CLIENT_PID"; CLIENT_EARLY_RC=$?; set -e
    echo "FAIL: client exited before handshake marker (exit=$CLIENT_EARLY_RC)"
    cat "$CASE/client.log" "$CASE/server.log" "$CASE/relay.log"
    exit 1
  fi
  sleep 0.1
done

if [ ! -s "$MARKER" ] || [ ! -s "$INJECTED" ]; then
  echo "FAIL: did not establish QUIC connection and inject server-addressed packet"
  cat "$CASE/client.log" "$CASE/server.log" "$CASE/relay.log"
  exit 1
fi

# A 45-second watchdog is longer than the server's normal 30-second stream.
(sleep 45; kill -TERM "$CLIENT_PID" "$SERVER_PID" 2>/dev/null || true) &
WATCHDOG_PID=$!

set +e
wait "$CLIENT_PID"; CLIENT_RC=$?
wait "$SERVER_PID"; SERVER_RC=$?
set -e

kill "$WATCHDOG_PID" 2>/dev/null || true
wait "$WATCHDOG_PID" 2>/dev/null || true
WATCHDOG_PID=""

{
  echo "client_exit=$CLIENT_RC"
  echo "server_exit=$SERVER_RC"
  echo "server_injection:"
  cat "$INJECTED"
  echo "server_stream_finished=$(grep -c SERVER_STREAM_FINISHED "$CASE/server.log" || true)"
  echo "client_stream_eof=$(grep -c CLIENT_STREAM_EOF "$CASE/client.log" || true)"
} | tee "$CASE/result.txt"

cat "$CASE/client.log" "$CASE/server.log" "$CASE/relay.log"

if [ "$SERVER_RC" -eq 0 ] && grep -q "SERVER_STREAM_FINISHED" "$CASE/server.log"; then
  echo "PASS: established MsQuic server survived the QUICv2 Retry-shaped packet addressed to its active server CID"
  exit 0
fi

if [ "$SERVER_RC" -eq 139 ]; then
  echo "FAIL: server process crashed with SIGSEGV"
else
  echo "FAIL: server did not complete normally (exit=$SERVER_RC)"
fi
exit 1
