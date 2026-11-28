#!/usr/bin/env python3
import json, pathlib, secrets, socket, struct, time, os, subprocess

LOCAL_PORT = int(os.environ.get("LOCAL_PORT", "45680"))
SERVERS = [
    ("google", "74.125.250.129", 19302),
    ("sonetel", "195.201.132.113", 3478),
    ("aws", "52.26.251.34", 3478),
    ("oracle", "129.153.212.128", 3478),
    ("hetzner", "136.243.59.79", 3478),
    ("eutelia", "83.211.9.232", 3478),
]
COOKIE = 0x2112A442

def parse(data, txid):
    if len(data) < 20:
        return None
    typ, n, cookie, got = struct.unpack("!HHI12s", data[:20])
    if typ != 0x0101 or cookie != COOKIE or got != txid:
        return None
    off, end = 20, min(len(data), 20+n)
    while off+4 <= end:
        attr, alen = struct.unpack("!HH", data[off:off+4]); off += 4
        value = data[off:off+alen]; off += (alen+3)&~3
        if attr == 0x0020 and alen >= 8 and value[1] == 1:
            port = struct.unpack("!H", value[2:4])[0] ^ 0x2112
            mask = struct.pack("!I", COOKIE)
            ip = bytes(value[4+i]^mask[i] for i in range(4))
            return socket.inet_ntoa(ip), port
    return None

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", LOCAL_PORT))
sock.settimeout(0.25)
rows = []
for name, ip, port in SERVERS:
    txid = secrets.token_bytes(12)
    request = struct.pack("!HHI12s", 0x0001, 0, COOKIE, txid)
    sock.sendto(request, (ip, port))
    deadline = time.time() + 1.25
    found = None
    while time.time() < deadline:
        try:
            data, peer = sock.recvfrom(2048)
        except socket.timeout:
            continue
        mapped = parse(data, txid)
        if mapped:
            found = {"name": name, "stun_peer": f"{peer[0]}:{peer[1]}", "mapped_ip": mapped[0], "mapped_port": mapped[1]}
            break
    if found:
        rows.append(found)
        print("PEER_STUN_MAPPING=" + json.dumps(found, sort_keys=True), flush=True)
    else:
        print(f"PEER_STUN_TIMEOUT={name} {ip}:{port}", flush=True)

public_ip = subprocess.run(["curl","-4","--connect-timeout","5","--max-time","10","-fsS","https://api.ipify.org"],capture_output=True,text=True,timeout=15).stdout.strip()
obj = {
    "run_id": os.environ.get("GITHUB_RUN_ID",""),
    "local_port": LOCAL_PORT,
    "public_ip_from_ipify": public_ip,
    "mappings": rows,
    "unique_mapped_endpoints": sorted({f'{r["mapped_ip"]}:{r["mapped_port"]}' for r in rows})
}
pathlib.Path("hole-punch-results").mkdir(exist_ok=True)
pathlib.Path("hole-punch-results/peer-mappings.json").write_text(json.dumps(obj,indent=2)+"\n")
subprocess.run(["python3","security-research/msquic-v2-retry-null-deref/nettest-coord.py","publish","peer-mappings.json","hole-punch-results/peer-mappings.json"],check=True)

end = time.time() + 90
sock.settimeout(1)
received = []
while time.time() < end:
    try:
        data, addr = sock.recvfrom(2048)
    except socket.timeout:
        continue
    row = {"payload": data.decode("ascii","replace"), "payload_hex": data.hex(), "target_seen_as": f"{addr[0]}:{addr[1]}"}
    received.append(row)
    print("PEER_RECEIVED=" + json.dumps(row, sort_keys=True), flush=True)
    if data.startswith(b"PING-"):
        index = data.split(b"-",1)[1]
        response = b"PONG-" + index
        sock.sendto(response, addr)
        print(f"PEER_REPLIED_TO={addr[0]}:{addr[1]} payload={response.decode()}", flush=True)
pathlib.Path("hole-punch-results/peer-received.json").write_text(json.dumps(received,indent=2)+"\n")
sock.close()
print(f"PEER_RECEIVED_TOTAL={len(received)}", flush=True)
