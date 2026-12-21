#!/usr/bin/env python3
"""
CDP Network Interceptor: capture API response bodies from Chrome's traffic.

Strategy:
1. Enable Network + Page domains on the first page tab
2. Navigate to target URL (triggers API calls)
3. Collect all Network.responseReceived events for /api/ URLs
4. After navigation settles, batch-request bodies for all pending requestIds
5. Save all to JSON (bodies + THM cookies + cookie header)

Requires: `websocket-client` on PYTHONPATH. CDP endpoint via $CDP or 10.99.99.2:9223.

Usage:
  cdp-intercept.py [url] [wait_s] [out_path]
  # defaults: https://tryhackme.com/  12s  /workspace/api-captured.json

Example (from inside artex-worker-N):
  env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  -u http_proxy -u https_proxy -u all_proxy \
  PYTHONPATH=/tmp/pylibs python3 /workspace/cdp-intercept.py \
    'https://tryhackme.com/' 15 /workspace/api-captured.json

Output JSON:
  {
    "api_responses": [
      {"url": "...", "status": 200, "body": {...}, "body_len": 750},
      ...
    ],
    "bodies_captured": N,
    "thm_cookies": [...],
    "cookie_header": "a=b; c=d; ..."
  }
"""
import json, sys, time, urllib.request, os, base64

CDP = os.environ.get("CDP", "10.99.99.2:9223")

def cdp_get(path):
    req = urllib.request.Request(f"http://{CDP}{path}")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())

def main():
    url = sys.argv[1] if len(sys.argv) > 1 else "https://tryhackme.com/"
    wait = int(sys.argv[2]) if len(sys.argv) > 2 else 12
    out_path = sys.argv[3] if len(sys.argv) > 3 else "/workspace/api-captured.json"

    tabs = cdp_get("/json")
    tab = None
    for t in tabs:
        if t.get('type') == 'page':
            tab = t
            break
    if not tab:
        print("No page tab found"); sys.exit(1)

    import websocket
    ws = websocket.create_connection(tab['webSocketDebuggerUrl'], timeout=30)
    msg_counter = [0]

    def send(method, params=None):
        msg_counter[0] += 1
        mid = msg_counter[0]
        ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        return mid

    # Enable domains
    send("Network.enable")
    send("Page.enable")
    time.sleep(0.5)

    # Navigate (triggers all API calls)
    send("Page.navigate", {"url": url})

    # Phase 1: Collect responseReceived + loadingFinished events
    api_requests = {}  # requestId -> {url, status}
    finished = set()   # requestIds that have loadedFinished
    start = time.time()

    while time.time() - start < wait:
        try:
            raw = ws.recv()
        except websocket.WebSocketTimeoutException:
            continue
        except Exception:
            break
        try:
            msg = json.loads(raw)
        except:
            continue

        method = msg.get('method')
        params = msg.get('params', {})

        if method == 'Network.responseReceived':
            resp = params.get('response', {})
            req_url = resp.get('url', '')
            status = resp.get('status', 0)
            if '/api/' in req_url and status in (200, 401, 403, 404, 429):
                rid = params.get('requestId')
                api_requests[rid] = {'url': req_url, 'status': status}
                print(f"  [{status}] {req_url}")

        elif method == 'Network.loadingFinished':
            finished.add(params.get('requestId'))

    print(f"\n  Collected {len(api_requests)} API requests, {len(finished)} finished")

    # Phase 2: Batch-request bodies for finished API requests
    bodies = {}
    pending = []
    for rid, info in api_requests.items():
        if rid in finished:
            mid = send("Network.getResponseBody", {"requestId": rid})
            pending.append((mid, rid))

    # Phase 3: Wait for body responses
    deadline = time.time() + 5
    while len(bodies) < len(pending) and time.time() < deadline:
        try:
            raw = ws.recv()
        except websocket.WebSocketTimeoutException:
            continue
        except Exception:
            break
        try:
            msg = json.loads(raw)
        except:
            continue
        mid = msg.get('id')
        for pmid, rid in pending:
            if mid == pmid:
                result = msg.get('result', {})
                body = result.get('body', '')
                if result.get('base64Encoded'):
                    body = base64.b64decode(body).decode('utf-8', errors='replace')
                bodies[rid] = body
                break

    # Phase 4: Collect all cookies
    mid = send("Network.getAllCookies")
    time.sleep(2)
    all_cookies = []
    while True:
        try:
            raw = ws.recv()
        except:
            break
        try:
            msg = json.loads(raw)
        except:
            break
        if msg.get('id') == mid:
            all_cookies = msg.get('result', {}).get('cookies', [])
            break
    ws.close()

    # Build output
    responses = []
    for rid, info in api_requests.items():
        body = bodies.get(rid, '')
        try:
            parsed = json.loads(body) if body else None
        except:
            parsed = body
        responses.append({
            'url': info['url'],
            'status': info['status'],
            'body': parsed,
            'body_len': len(body) if body else 0,
        })

    thm_cookies = [c for c in all_cookies if 'tryhackme' in c.get('domain', '')]
    cookie_header = '; '.join(f"{c['name']}={c['value']}" for c in thm_cookies)

    output = {
        'timestamp': time.time(),
        'source_url': url,
        'api_responses': responses,
        'api_count': len(responses),
        'bodies_captured': len(bodies),
        'thm_cookies': thm_cookies,
        'cookie_header': cookie_header,
    }

    with open(out_path, 'w') as f:
        json.dump(output, f, indent=2, default=str)

    print(f"\n  Captured {len(bodies)}/{len(api_requests)} API bodies")
    print(f"  THM cookies: {len(thm_cookies)}")
    print(f"  Saved to {out_path}")

    for r in responses:
        body_str = str(r['body'])[:60].replace('\n', ' ')
        print(f"  [{r['status']}] {r['url']} ({r['body_len']}b) -> {body_str}")

if __name__ == '__main__':
    main()
