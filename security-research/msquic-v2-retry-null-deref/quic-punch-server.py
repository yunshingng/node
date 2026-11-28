#!/usr/bin/env python3
import json,os,pathlib,secrets,socket,struct,subprocess,time
COOKIE=0x2112A442
STUNS=[("google","74.125.250.129",19302),("sonetel","195.201.132.113",3478),("aws","52.26.251.34",3478),("oracle","129.153.212.128",3478),("hetzner","136.243.59.79",3478),("eutelia","83.211.9.232",3478)]
def parse(data,tx):
 if len(data)<20:return None
 typ,n,c,g=struct.unpack("!HHI12s",data[:20])
 if typ!=0x0101 or c!=COOKIE or g!=tx:return None
 off,end=20,min(len(data),20+n)
 while off+4<=end:
  attr,alen=struct.unpack("!HH",data[off:off+4]);off+=4;v=data[off:off+alen];off+=(alen+3)&~3
  if attr==0x0020 and alen>=8 and v[1]==1:
   port=struct.unpack("!H",v[2:4])[0]^0x2112;mask=struct.pack("!I",COOKIE);ip=bytes(v[4+i]^mask[i] for i in range(4));return socket.inet_ntoa(ip),port
 return None
def publish(name,path):subprocess.run(["python3","security-research/msquic-v2-retry-null-deref/nettest-coord.py","publish",name,str(path)],check=True)
def wait(name,path,secs="240"):subprocess.run(["python3","security-research/msquic-v2-retry-null-deref/nettest-coord.py","wait",name,str(path),secs],check=True)
def stun(sock,port,side,out):
 rows=[]
 for name,ip,sp in STUNS:
  tx=secrets.token_bytes(12);sock.sendto(struct.pack("!HHI12s",1,0,COOKIE,tx),(ip,sp));end=time.time()+1.5;found=None
  while time.time()<end:
   try:d,a=sock.recvfrom(2048)
   except socket.timeout:continue
   m=parse(d,tx)
   if m:found={"name":name,"ip":m[0],"port":m[1]};break
  if found:rows.append(found);print(side+"_STUN="+json.dumps(found),flush=True)
 if not rows:raise SystemExit("FAIL: no STUN mappings")
 unique={(x["ip"],x["port"]) for x in rows}
 if len(unique)!=1:raise SystemExit("FAIL: endpoint-dependent STUN mappings "+str(unique))
 ip,p=next(iter(unique));obj={"local_port":port,"public_ip":ip,"public_port":p,"stun_rows":rows};pathlib.Path(out).write_text(json.dumps(obj,indent=2)+"\n");return obj

PORT=4568;OUT=pathlib.Path("msquic-punch-results/server");OUT.mkdir(parents=True,exist_ok=True)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("0.0.0.0",PORT));s.settimeout(.1)
mine=stun(s,PORT,"SERVER",OUT/"server-stun.json");publish("server-stun.json",OUT/"server-stun.json");pathlib.Path("msquic-punch-results").mkdir(exist_ok=True);wait("client-stun.json","msquic-punch-results/client-stun.json")
other=json.loads(pathlib.Path("msquic-punch-results/client-stun.json").read_text());dest=(other["public_ip"],int(other["public_port"]))
remote=None;acked=False;sent=0;deadline=time.time()+75
while time.time()<deadline and not(remote and acked):
 try:
  s.sendto(b"PUNCH-SERVER",dest);sent+=1;data,addr=s.recvfrom(2048)
  if data==b"PUNCH-CLIENT":remote=addr;s.sendto(b"ACK-SERVER",addr);print("SERVER_SEES_CLIENT="+f"{addr[0]}:{addr[1]}",flush=True)
  elif data==b"ACK-CLIENT":remote=remote or addr;acked=True
 except socket.timeout:pass
if remote:
 end=time.time()+4
 while time.time()<end:
  try:
   s.sendto(b"PUNCH-SERVER",dest);data,addr=s.recvfrom(2048)
   if data==b"PUNCH-CLIENT":remote=addr;s.sendto(b"ACK-SERVER",addr)
   elif data==b"ACK-CLIENT":acked=True
  except socket.timeout:pass
obj={"server_public_stun":f'{mine["public_ip"]}:{mine["public_port"]}',"client_observed":f"{remote[0]}:{remote[1]}" if remote else None,"acked":acked,"sent":sent,"local_port":PORT}
(OUT/"server-punch.json").write_text(json.dumps(obj,indent=2)+"\n")
if not remote or not acked:raise SystemExit("FAIL: bidirectional UDP hole-punch failed")
publish("server-punch.json",OUT/"server-punch.json");wait("client-punch.json","msquic-punch-results/client-punch.json","60");s.close();print("SERVER_PUNCH_READY",flush=True)
