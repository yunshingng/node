#!/usr/bin/env python3
"""Measure one macOS runner UDP mapping, then connect MsQuic from the same local port."""
import json, pathlib, secrets, socket, struct, subprocess, sys, time, os

OUT = pathlib.Path("msquic-internet-results/client")
OUT.mkdir(parents=True, exist_ok=True)
LOCAL_PORT = 45678
COOKIE = 0x2112A442
STUNS = [
    ("google", "74.125.250.129", 19302),
    ("sonetel", "195.201.132.113", 3478),
    ("aws", "52.26.251.34", 3478),
    ("oracle", "129.153.212.128", 3478),
    ("hetzner", "136.243.59.79", 3478),
]
def parse(data, txid):
    if len(data) < 20: return None
    typ, n, cookie, got = struct.unpack("!HHI12s", data[:20])
    if typ != 0x0101 or cookie != COOKIE or got != txid: return None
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
rows=[]
for name, ip, port in STUNS:
    txid=secrets.token_bytes(12)
    request=struct.pack("!HHI12s",0x0001,0,COOKIE,txid)
    sock.sendto(request,(ip,port))
    deadline=time.time()+1.5
    found=None
    while time.time()<deadline:
        try: data,peer=sock.recvfrom(2048)
        except socket.timeout: continue
        mapped=parse(data,txid)
        if mapped:
            found={"stun_peer":f"{peer[0]}:{peer[1]}","mapped_ip":mapped[0],"mapped_port":mapped[1]}
            break
    if not found: raise SystemExit(f"FAIL: STUN mapping unavailable for {name}")
    rows.append({"name":name,**found})
    print("MAC_TARGET_STUN="+json.dumps(rows[-1],sort_keys=True),flush=True)
sock.close()
mapped={(x["mapped_ip"],x["mapped_port"]) for x in rows}
if len(mapped)!=1:
    (OUT/"stun-mappings.json").write_text(json.dumps(rows,indent=2)+"\n")
    raise SystemExit("FAIL: Mac runner NAT mapping is endpoint-dependent across STUN peers")
client_ip,client_port=next(iter(mapped))
quic_ip=socket.getaddrinfo("cloudflare-quic.com",443,family=socket.AF_INET,type=socket.SOCK_DGRAM)[0][4][0]
obj={
 "peer_host":"cloudflare-quic.com","peer_ip":quic_ip,"peer_port":443,
 "client_public_ip":client_ip,"client_public_port":client_port,
 "local_port":LOCAL_PORT,"stun_mappings":rows,
 "mapping_basis":"same external IP:port observed for five independent STUN peers on the same local UDP port"
}
(OUT/"mapping.json").write_text(json.dumps(obj,indent=2)+"\n")
(OUT/"server.json").write_text(json.dumps({"server_ip":quic_ip,"server_port":443,"server_host":"cloudflare-quic.com"},indent=2)+"\n")
subprocess.run(["python3","security-research/msquic-v2-retry-null-deref/nettest-coord.py","publish","mapping.json",str(OUT/"mapping.json")],check=True)
subprocess.run(["python3","security-research/msquic-v2-retry-null-deref/nettest-coord.py","publish","server.json",str(OUT/"server.json")],check=True)
print("PUBLIC_QUIC_TARGET_MAPPING="+json.dumps(obj,sort_keys=True),flush=True)
