#!/usr/bin/env python3
import json, pathlib, socket, subprocess, time
from playwright.sync_api import sync_playwright

OUT = pathlib.Path("public-quic-discovery")
OUT.mkdir(exist_ok=True)
host = "echo.semantic-ui.com"
ips = sorted({x[4][0] for x in socket.getaddrinfo(host, 443, type=socket.SOCK_DGRAM)})
(OUT / "resolved.json").write_text(json.dumps({"host":host,"ips":ips}, indent=2)+"\n")

# Try STUN on the exact public QUIC peer IP and its HTTP/3 diagnostic UDP ports.
# If the peer multiplexes STUN and QUIC, this yields the real NAT mapping for
# the exact peer tuple (unlike querying unrelated STUN servers).
import secrets, struct
COOKIE = 0x2112A442
stun_rows = []
if ips:
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", 45680))
    udp.settimeout(0.4)
    for remote_port in (443, 4436, 4438, 4440):
        txid = secrets.token_bytes(12)
        req = struct.pack("!HHI12s", 0x0001, 0, COOKIE, txid)
        udp.sendto(req, (ips[0], remote_port))
        deadline = time.time() + 1.0
        found = None
        while time.time() < deadline:
            try:
                data, peer = udp.recvfrom(2048)
            except socket.timeout:
                break
            if len(data) < 20:
                continue
            typ, n, cookie, got = struct.unpack("!HHI12s", data[:20])
            if typ != 0x0101 or cookie != COOKIE or got != txid:
                continue
            off, end = 20, min(len(data), 20+n)
            while off + 4 <= end:
                attr, alen = struct.unpack("!HH", data[off:off+4]); off += 4
                value = data[off:off+alen]; off += (alen+3)&~3
                if attr == 0x0020 and alen >= 8 and value[1] == 1:
                    port = struct.unpack("!H", value[2:4])[0] ^ 0x2112
                    mask = struct.pack("!I", COOKIE)
                    ip = bytes(value[4+i]^mask[i] for i in range(4))
                    found = {"peer": f"{peer[0]}:{peer[1]}", "mapped": f"{socket.inet_ntoa(ip)}:{port}"}
                    break
            if found:
                break
        if found:
            stun_rows.append(found)
            print("EXACT_QUIC_PEER_STUN=" + json.dumps(found), flush=True)
        else:
            print(f"NO_STUN_ON_EXACT_QUIC_PEER={ips[0]}:{remote_port}", flush=True)
    (OUT / "exact-peer-stun.json").write_text(json.dumps({"local_port":45680,"rows":stun_rows},indent=2)+"\\n")
    udp.close()

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--ignore-certificate-errors"])
    context = browser.new_context(ignore_https_errors=True)
    page = context.new_page()
    page.goto("https://echo.semantic-ui.com/", wait_until="domcontentloaded", timeout=60000)
    page.wait_for_timeout(4000)
    before = page.locator("body").inner_text(timeout=10000)
    buttons = page.get_by_role("button", name="Connect")
    if buttons.count() == 0:
        raise SystemExit("No Connect button found; saved initial page text")
    buttons.first.click()
    page.wait_for_timeout(15000)
    after = page.locator("body").inner_text(timeout=10000)
    (OUT / "diagnostics-before.txt").write_text(before)
    (OUT / "diagnostics-after.txt").write_text(after)
    ss = subprocess.run(["bash","-lc","ss -uapn"], capture_output=True, text=True).stdout
    (OUT / "ss-udp.txt").write_text(ss)
    proc = subprocess.run(["bash","-lc","ps -eo pid,args | grep -E '[c]hrom(e|ium)'"], capture_output=True, text=True)
    (OUT / "processes.txt").write_text(proc.stdout)
    print("WEBTRANSPORT_CONNECTED=" + str("connected" in after.lower()))
    print("SERVER_DIAGNOSTICS_BEGIN")
    print(after[-8000:])
    print("SERVER_DIAGNOSTICS_END")
    print("UDP_SOCKETS_BEGIN")
    rows = [line for line in ss.splitlines() if any(ip in line for ip in ips)]
    print("\n".join(rows))
    print("UDP_SOCKETS_END")
    browser.close()
