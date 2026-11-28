#!/usr/bin/env python3
"""Loopback-only regression PoC for PowerShell HTTPS-to-HTTP redirects."""
import http.server, json, os, shutil, socket, ssl, subprocess, sys, tempfile, threading
from pathlib import Path

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

class Handler(http.server.BaseHTTPRequestHandler):
    def handle_request(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        rec = {"method": self.command, "path": self.path.split("?",1)[0],
               "authorization": self.headers.get("Authorization"),
               "key": self.headers.get("X-Api-Key"), "body": body}
        with self.server.lock: self.server.hits.append(rec)
        if rec["path"] == "/start":
            self.send_response(302); self.send_header("Location", self.server.redirect_to)
            self.send_header("Content-Length", "0"); self.end_headers()
        else:
            data=b"ok"; self.send_response(200); self.send_header("Content-Length",str(len(data)))
            self.end_headers(); self.wfile.write(data)
    do_GET = handle_request
    do_POST = handle_request
    def log_message(self,*a): pass

def serve(p, redirect, ctx=None):
    s=http.server.ThreadingHTTPServer(("127.0.0.1",p),Handler)
    s.redirect_to=redirect; s.hits=[]; s.lock=threading.Lock()
    if ctx: s.socket=ctx.wrap_socket(s.socket,server_side=True)
    threading.Thread(target=s.serve_forever,daemon=True).start()
    return s

def call(pwsh, uri, token, key, switch):
    ps = "$ErrorActionPreference='Stop'; $h=@{Authorization=$env:TOKEN;'X-Api-Key'=$env:APIKEY}; try { $r=Invoke-WebRequest -Uri $env:URI -Method POST -Body 'safe-test-body' -ContentType 'text/plain' -Headers $h -SkipCertificateCheck " + switch + "; 'RESULT status='+[int]$r.StatusCode } catch { 'RESULT error='+$_.FullyQualifiedErrorId }"
    e=os.environ.copy(); e.update(URI=uri,TOKEN=token,APIKEY=key)
    return subprocess.run([pwsh,"-NoProfile","-NonInteractive","-Command",ps],env=e,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=45).stdout.strip()

def main():
    pwsh=sys.argv[1] if len(sys.argv)>1 else shutil.which("pwsh")
    if not pwsh: raise SystemExit("pwsh not found")
    ver=subprocess.check_output([pwsh,"-NoProfile","-Command","$PSVersionTable.PSVersion.ToString()"],text=True).strip()
    nums=tuple(map(int,ver.split(".")[:3]))
    hp,ip=port(),port(); target=f"http://127.0.0.1:{ip}/sink"; uri=f"https://127.0.0.1:{hp}/start"
    with tempfile.TemporaryDirectory() as d:
        cert,key=Path(d)/"cert.pem",Path(d)/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-keyout",str(key),"-out",str(cert),"-days","1","-nodes","-subj","/CN=127.0.0.1"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
        origin=serve(hp,target,ctx); sink=serve(ip,None); failures=[]
        cases=[("default","","DEFAULT-TOKEN","DEFAULT-KEY"),("preserve-method","-PreserveHttpMethodOnRedirect","METHOD-TOKEN","METHOD-KEY"),("preserve-authorization","-PreserveAuthorizationOnRedirect","AUTH-TOKEN","AUTH-KEY")]
        try:
            for name,sw,tok,k in cases:
                output=call(pwsh,uri,"Bearer "+tok,k,sw)
                hits=[h for h in sink.hits if h["authorization"]=="Bearer "+tok or h["key"]==k]
                print(name,output,json.dumps(hits,sort_keys=True))
                if name=="default" and hits: failures.append("default unexpectedly reached HTTP")
                if name=="preserve-method":
                    if not any(h["key"]==k for h in hits): failures.append("custom API key not observed at HTTP sink")
                    if not any(h["method"]=="POST" for h in hits): failures.append("POST method was not preserved")
                    auth=any(h["authorization"]=="Bearer "+tok for h in hits)
                    if auth != (nums < (7,7,0)): failures.append("unexpected Authorization behavior for preserve-method")
                if name=="preserve-authorization":
                    if not any(h["authorization"]=="Bearer "+tok for h in hits): failures.append("Authorization not observed at HTTP sink")
                    if not any(h["key"]==k for h in hits): failures.append("custom key not observed at HTTP sink")
            if failures: print("FAIL",json.dumps(failures)); raise SystemExit(1)
            print("PASS PowerShell",ver)
        finally: origin.shutdown(); sink.shutdown()
if __name__=="__main__": main()
