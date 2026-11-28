#!/usr/bin/env python3
import json, pathlib, socket, subprocess, time
from playwright.sync_api import sync_playwright

OUT = pathlib.Path("public-quic-discovery")
OUT.mkdir(exist_ok=True)
host = "echo.semantic-ui.com"
ips = sorted({x[4][0] for x in socket.getaddrinfo(host, 443, type=socket.SOCK_DGRAM)})
(OUT / "resolved.json").write_text(json.dumps({"host":host,"ips":ips}, indent=2)+"\n")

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
