#!/usr/bin/env python3
import json, pathlib, socket, time, os, subprocess

LOCAL_PORT = int(os.environ.get("LOCAL_PORT", "45679"))
pathlib.Path("hole-punch-results").mkdir(exist_ok=True)
subprocess.run(["python3","security-research/msquic-v2-retry-null-deref/nettest-coord.py","wait","peer-mappings.json","hole-punch-results/peer-mappings.json","180"],check=True)
obj = json.loads(pathlib.Path("hole-punch-results/peer-mappings.json").read_text())
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", LOCAL_PORT))
sock.settimeout(0.5)
sent = []
for index, row in enumerate(obj.get("mappings", [])):
    dest = (row["mapped_ip"], int(row["mapped_port"]))
    payload = f"PING-{index}".encode()
    try:
        sock.sendto(payload, dest)
        sent.append({"index":index,"dest":f"{dest[0]}:{dest[1]}","payload":payload.decode()})
        print("TARGET_SENT=" + json.dumps(sent[-1], sort_keys=True), flush=True)
    except Exception as e:
        print(f"TARGET_SEND_ERROR={dest} {e}", flush=True)
    time.sleep(0.1)
deadline = time.time()+40
received = []
while time.time() < deadline:
    try:
        data, addr = sock.recvfrom(2048)
    except socket.timeout:
        continue
    row = {"payload":data.decode("ascii","replace"),"payload_hex":data.hex(),"peer_seen_as":f"{addr[0]}:{addr[1]}"}
    received.append(row)
    print("TARGET_RECEIVED=" + json.dumps(row, sort_keys=True), flush=True)
pathlib.Path("hole-punch-results/target-result.json").write_text(json.dumps({"sent":sent,"received":received},indent=2)+"\n")
sock.close()
print(f"TARGET_RECEIVED_TOTAL={len(received)}", flush=True)
if not received:
    raise SystemExit("FAIL: no cross-runner UDP reply")
