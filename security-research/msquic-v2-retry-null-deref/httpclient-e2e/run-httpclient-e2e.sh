#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="security-research/msquic-v2-retry-null-deref"
APP="$ROOT/httpclient-e2e/bin/Release/net10.0/HttpClientE2E.dll"
RESULTS="$GITHUB_WORKSPACE/msquic-httpclient-results"
LIB_DIR="${MSQUIC_LIB_DIR:?MSQUIC_LIB_DIR must point to the Release MsQuic build}"
mkdir -p "$RESULTS"

export DOTNET_ROLL_FORWARD=LatestPatch
export LD_LIBRARY_PATH="$LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
ulimit -c unlimited
sudo sysctl -w kernel.core_pattern="$RESULTS/core.%e.%p" >/dev/null

CERT_DIR="$RESULTS/cert"
mkdir -p "$CERT_DIR"

# Create a test-only CA and a server certificate for the loopback endpoint.
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 2 \
  -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" \
  -subj "/CN=MsQuic HTTPClient E2E Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -newkey rsa:2048 -sha256 -nodes \
  -keyout "$CERT_DIR/server.key" -out "$CERT_DIR/server.csr" \
  -subj "/CN=127.0.0.1"

cat > "$CERT_DIR/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
EOF

openssl x509 -req -in "$CERT_DIR/server.csr" \
  -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
  -out "$CERT_DIR/server.crt" -days 2 -sha256 -extfile "$CERT_DIR/server.ext"

openssl pkcs12 -export -out "$CERT_DIR/server.pfx" \
  -inkey "$CERT_DIR/server.key" -in "$CERT_DIR/server.crt" -passout pass:

sudo install -m 0644 "$CERT_DIR/ca.crt" \
  /usr/local/share/ca-certificates/msquic-httpclient-e2e-ca.crt
sudo update-ca-certificates >/dev/null

dotnet build "$ROOT/httpclient-e2e/HttpClientE2E.csproj" --configuration Release

CASE="$RESULTS/attack-httpclient-h3"
mkdir -p "$CASE"
MARKER="$CASE/client-http3-connected"
INJECTED="$CASE/injected"
rm -f "$MARKER" "$INJECTED"

dotnet "$APP" server "$CERT_DIR/server.pfx" >"$CASE/server.log" 2>&1 &
SERVER_PID=$!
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

for _ in $(seq 1 120); do
  if grep -q "SERVER_READY" "$CASE/server.log"; then break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$CASE/server.log"
    echo "FAIL: Kestrel HTTP/3 server exited before readiness"
    exit 1
  fi
  sleep 0.25
done
grep -q "SERVER_READY" "$CASE/server.log" || {
  cat "$CASE/server.log"
  echo "FAIL: Kestrel HTTP/3 server did not become ready"
  exit 1
}

python3 "$ROOT/relay.py" \
  --bind-address 127.0.0.1 --upstream-address 127.0.0.1 \
  --listen 4567 --upstream 4568 --mode attack-original \
  --marker "$MARKER" --injection-marker "$INJECTED" --delay-ms 10 \
  >"$CASE/relay.log" 2>&1 &
RELAY_PID=$!
sleep 0.3

dotnet "$APP" client "$MARKER" >"$CASE/client.log" 2>&1 &
CLIENT_PID=$!

for _ in $(seq 1 240); do
  if [ -s "$MARKER" ]; then break; fi
  if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
    set +e
    wait "$CLIENT_PID"
    RC=$?
    set -e
    echo "FAIL: HttpClient exited before receiving HTTP/3 response headers (exit=$RC)"
    cat "$CASE/client.log" "$CASE/server.log" "$CASE/relay.log"
    exit 1
  fi
  sleep 0.25
done

if [ ! -s "$MARKER" ]; then
  echo "FAIL: .NET HttpClient did not complete an HTTP/3 request"
  cat "$CASE/client.log" "$CASE/server.log" "$CASE/relay.log"
  exit 1
fi

grep -q "CLIENT_HTTP_VERSION=3.0" "$CASE/client.log" || {
  echo "FAIL: client did not negotiate HTTP/3"
  cat "$CASE/client.log"
  exit 1
}

for _ in $(seq 1 120); do
  if [ -s "$INJECTED" ]; then break; fi
  if ! kill -0 "$CLIENT_PID" 2>/dev/null; then break; fi
  sleep 0.25
done

if [ ! -s "$INJECTED" ]; then
  echo "FAIL: relay did not inject the QUICv2 datagram from the connected peer tuple"
  cat "$CASE/client.log" "$CASE/server.log" "$CASE/relay.log"
  exit 1
fi

(sleep 30; kill -TERM "$CLIENT_PID" 2>/dev/null || true) &
WATCHDOG_PID=$!
set +e
wait "$CLIENT_PID"
RC=$?
set -e
kill "$WATCHDOG_PID" 2>/dev/null || true
wait "$WATCHDOG_PID" 2>/dev/null || true
WATCHDOG_PID=""

if [ "$RC" -eq 139 ]; then
  CORE_FILE="$(find "$RESULTS" -maxdepth 1 -type f -name 'core.dotnet.*' -print -quit || true)"
  if [ -n "$CORE_FILE" ]; then
    gdb --batch --quiet \
      -ex "set pagination off" \
      -ex "set debuginfod enabled off" \
      -ex "thread apply all bt 20" \
      -ex "thread 1" \
      -ex "info registers rax rbx rcx rdx rsi rdi rbp rsp rip" \
      -ex 'x/12i $pc-24' \
      /usr/share/dotnet/dotnet "$CORE_FILE" >"$CASE/core-backtrace.txt" 2>&1 || true
    cp "$CORE_FILE" "$CASE/$(basename "$CORE_FILE").dump"
    sha256sum "$CASE/$(basename "$CORE_FILE").dump" >"$CASE/core.sha256"
  fi
  {
    echo "result=PASS"
    echo "client_exit=$RC"
    echo "http_version=3.0"
    echo "trigger_packet=$(cat "$INJECTED")"
    echo "trigger_source=connected HTTP/3 peer relay tuple 127.0.0.1:4567"
    echo "native_library=$LIB_DIR/libmsquic.so.2"
  } | tee "$CASE/result.txt"
  cat "$CASE/client.log" "$CASE/relay.log"
  echo "PASS: the standard .NET HttpClient HTTP/3 process terminated with SIGSEGV after one peer datagram"
  exit 0
fi

{
  echo "result=FAIL"
  echo "client_exit=$RC"
  echo "http_version=3.0"
  echo "trigger_packet=$(cat "$INJECTED")"
} | tee "$CASE/result.txt"
cat "$CASE/client.log" "$CASE/server.log" "$CASE/relay.log"
echo "FAIL: expected HttpClient process SIGSEGV (139), got exit $RC"
exit 1
