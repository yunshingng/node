#!/usr/bin/env python3
"""Observe exact peer-tuple marker and exploit datagrams at the QUIC client host."""
import json, os, pathlib, socket, struct, subprocess, sys, time
peer_ip=sys.argv[1]; peer_port=int(sys.argv[2]); local_ip=sys.argv[3]; local_port=int(sys.argv[4])
out=pathlib.Path("msquic-internet-results/client"); out.mkdir(parents=True,exist_ok=True)
expected=bytes.fromhex("806b3343cf0000")
s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_UDP); s.settimeout(600)
deadline=time.time()+600
while time.time()<deadline:
    packet,_=s.recvfrom(65535)
    if len(packet)<28: continue
    ihl=(packet[0]&15)*4
    if packet[9]!=17 or len(packet)<ihl+8: continue
    src=socket.inet_ntoa(packet[12:16]); dst=socket.inet_ntoa(packet[16:20])
    sport,dport,length,checksum=struct.unpack("!HHHH",packet[ihl:ihl+8])
    if src!=peer_ip or sport!=peer_port or dport!=local_port: continue
    payload=packet[ihl+8:ihl+length]
    row={"source":f"{src}:{sport}","destination":f"{dst}:{dport}","payload_hex":payload.hex(),"length":len(payload)}
    print("MATCHED_PEER_PACKET="+json.dumps(row,sort_keys=True),flush=True)
    if payload==b"OFFPATH-MARKER":
        (out/"marker-received.json").write_text(json.dumps(row,indent=2)+"\n")
        subprocess.run(["python3","security-research/msquic-v2-retry-null-deref/nettest-coord.py","publish","marker-received.json",str(out/"marker-received.json")],check=True)
    elif payload==expected:
        (out/"spoof-received.txt").write_text("RECEIVED_OFFPATH "+json.dumps(row,sort_keys=True)+"\n")
        subprocess.run(["python3","security-research/msquic-v2-retry-null-deref/nettest-coord.py","publish","spoof-received.json",str(out/"spoof-received.txt")],check=True)
        print("EXACT_SPOOF_RECEIVED",flush=True)
s.close()
