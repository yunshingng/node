#!/usr/bin/env python3
import json,pathlib,socket,struct,subprocess,sys,time
peer_ip=sys.argv[1];peer_port=int(sys.argv[2]);local_port=int(sys.argv[3])
out=pathlib.Path("msquic-punch-results/client");out.mkdir(parents=True,exist_ok=True)
print(f"SNIFFER_STARTED peer={peer_ip}:{peer_port} local={local_port}",flush=True)
s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_UDP);s.settimeout(180);end=time.time()+180
while time.time()<end:
 try:p,_=s.recvfrom(65535)
 except socket.timeout:continue
 if len(p)<28:continue
 ihl=(p[0]&15)*4
 if p[9]!=17 or len(p)<ihl+8:continue
 src=socket.inet_ntoa(p[12:16]);dst=socket.inet_ntoa(p[16:20]);sport,dport,length,ck=struct.unpack("!HHHH",p[ihl:ihl+8])
 if dport!=local_port or src!=peer_ip or sport!=peer_port:continue
 data=p[ihl+8:ihl+length];rec={"source":f"{src}:{sport}","destination":f"{dst}:{dport}","payload_hex":data.hex(),"length":len(data)}
 print("MATCHED_PEER_PACKET="+json.dumps(rec,sort_keys=True),flush=True)
 if data==b"OFFPATH-MARKER":
  (out/"marker-received.json").write_text(json.dumps(rec,indent=2)+"\n")
  subprocess.run(["python3","security-research/msquic-v2-retry-null-deref/nettest-coord.py","publish","marker-received.json",str(out/"marker-received.json")],check=True)
 elif data==bytes.fromhex("806b3343cf0000"):
  (out/"spoof-received.json").write_text(json.dumps(rec,indent=2)+"\n")
  subprocess.run(["python3","security-research/msquic-v2-retry-null-deref/nettest-coord.py","publish","spoof-received.json",str(out/"spoof-received.json")],check=True)
  print("EXACT_EXPLOIT_DATAGRAM_RECEIVED",flush=True)
s.close()
