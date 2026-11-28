#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="security-research/msquic-v2-retry-null-deref"
APP="$ROOT/quic-punch-app/bin/Release/net10.0/MsQuicPunchE2E.dll"
RESULTS="$GITHUB_WORKSPACE/msquic-punch-results/server"
mkdir -p "$RESULTS"
export DOTNET_ROLL_FORWARD=LatestPatch
export DYLD_LIBRARY_PATH="$MSQUIC_LIB_DIR${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=msquic-punch-test" -keyout "$RESULTS/server.key" -out "$RESULTS/server.crt" >/dev/null 2>&1
python3 "$ROOT/quic-punch-server.py"
QUIC_LISTEN_PORT=4568 dotnet "$APP" server "$RESULTS/server.crt" "$RESULTS/server.key" >"$RESULTS/server.log" 2>&1 &
PID=$!
cleanup(){ set +e; kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; }
trap cleanup EXIT
for _ in $(seq 1 150); do
  if grep -q '^SERVER_CLIENT_REMOTE=' "$RESULTS/server.log"; then break; fi
  if ! kill -0 "$PID" 2>/dev/null; then cat "$RESULTS/server.log"; exit 1; fi
  sleep 1
done
REMOTE="$(sed -n 's/^SERVER_CLIENT_REMOTE=//p' "$RESULTS/server.log" | head -1)"
test -n "$REMOTE" || { echo "FAIL: QUIC client did not connect"; cat "$RESULTS/server.log"; exit 1; }
python3 - "$RESULTS/quic-ready.json" "$REMOTE" <<'PY'
import json,pathlib,sys
p=json.loads(pathlib.Path("msquic-punch-results/client/client-punch.json").read_text())
obj={"server_peer":p["server_peer"],"client_remote":sys.argv[2],"server_listen_local":"0.0.0.0:4568"}
pathlib.Path(sys.argv[1]).write_text(json.dumps(obj,indent=2)+"\n")
print("QUIC_READY="+json.dumps(obj,sort_keys=True),flush=True)
PY
python3 "$ROOT/nettest-coord.py" publish "quic-ready.json" "$RESULTS/quic-ready.json"
set +e
wait "$PID"
RC=$?
set -e
echo "SERVER_EXIT=$RC"
cat "$RESULTS/server.log"
exit 0
