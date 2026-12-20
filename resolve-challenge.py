#!/usr/bin/env python3
"""resolve-challenge.py — Resuelve Vercel Security Checkpoint via ofusc-chrome CDP.

Uso (desde el worker):
  env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
      PYTHONPATH=/tmp/pylibs \
      python3 /workspace/resolve-challenge.py https://tryhackme.com/api/...

Uso (desde el host):
  python3 resolve-challenge.py https://tryhackme.com/ --cdp 10.99.99.2:9223

Requiere: websocket-client (pip3 install --target=/tmp/pylibs websocket-client)

Salida: JSON con {url, cookies: [{name, value, domain}]}
  - url: la URL final tras resolver el challenge
  - cookies: solo cookies del dominio del target (para usar con curl/ffuf)
"""
import argparse
import json
import sys
import time
import urllib.request


def main():
    ap = argparse.ArgumentParser(description="Resolve Vercel Security Checkpoint via CDP")
    ap.add_argument("url", help="Target URL to resolve")
    ap.add_argument("--cdp", default="10.99.99.2:9223", help="CDP host:port (default: 10.99.99.2:9223)")
    ap.add_argument("--timeout", type=int, default=30, help="Seconds to wait for challenge (default: 30)")
    ap.add_argument("--all-cookies", action="store_true", help="Include all cookies, not just target domain")
    args = ap.parse_args()

    CDP = f"http://{args.cdp}"
    TARGET = args.url
    TIMEOUT = args.timeout

    import websocket

    # 1. Verify CDP is reachable
    try:
        ver = json.loads(urllib.request.urlopen(CDP + "/json/version", timeout=5).read())
    except Exception as e:
        print(json.dumps({"error": f"CDP not reachable at {CDP}: {e}"}))
        sys.exit(1)

    # 2. Create a new tab
    req = urllib.request.Request(CDP + f"/json/new?{TARGET}", method="PUT")
    tab = json.loads(urllib.request.urlopen(req, timeout=10).read())
    tab_id = tab["id"]
    tab_ws = tab["webSocketDebuggerUrl"]

    # 3. Connect and wait for challenge to resolve
    ws = websocket.WebSocket()
    ws.connect(tab_ws, timeout=10)
    ws.settimeout(TIMEOUT)

    ws.send(json.dumps({"id": 1, "method": "Page.enable"}))
    ws.send(json.dumps({"id": 2, "method": "Network.enable"}))

    final_url = None
    deadline = time.time() + TIMEOUT
    while time.time() < deadline:
        try:
            msg = json.loads(ws.recv())
        except Exception:
            continue
        if msg.get("method") == "Page.frameNavigated":
            url = msg["params"]["frame"].get("url", "")
            if url and url != "about:blank":
                final_url = url

    # 4. Get all cookies
    ws.send(json.dumps({"id": 99, "method": "Network.getAllCookies"}))
    all_cookies = []
    try:
        while True:
            msg = json.loads(ws.recv())
            if msg.get("id") == 99:
                all_cookies = msg.get("result", {}).get("cookies", [])
                break
    except Exception:
        pass
    ws.close()

    # 5. Close the tab
    try:
        urllib.request.urlopen(CDP + f"/json/close/{tab_id}", timeout=5)
    except Exception:
        pass

    # 6. Filter cookies to target domain (or all)
    from urllib.parse import urlparse
    target_host = urlparse(TARGET).hostname or ""
    if args.all_cookies:
        cookies = all_cookies
    else:
        cookies = [
            c for c in all_cookies
            if target_host in c.get("domain", "")
            or c.get("domain", "").endswith("." + target_host)
        ]

    result = {
        "url": final_url or TARGET,
        "challenge_resolved": bool(final_url and "vccr" in (final_url or "")),
        "cookies": [
            {"name": c["name"], "value": c["value"], "domain": c.get("domain", "")}
            for c in cookies
        ],
        "total_cookies": len(all_cookies),
        "target_cookies": len(cookies),
    }

    # Also produce a curl cookie string for convenience
    if cookies:
        cookie_str = "; ".join(f"{c['name']}={c['value']}" for c in cookies)
        result["curl_cookie_header"] = cookie_str

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
