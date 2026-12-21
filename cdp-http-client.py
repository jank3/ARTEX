#!/usr/bin/env python3
"""
CDP-based HTTP client for THM API.
Routes requests through Chrome (which has already solved the Vercel challenge).

Usage:
  cdp-http-client.py <url> [method] [body_json]
  
Examples:
  cdp-http-client.py https://tryhackme.com/api/v2/sales
  cdp-http-client.py https://tryhackme.com/api/v2/sales GET
  cdp-http-client.py https://tryhackme.com/api/some/endpoint POST '{"key":"value"}'
"""
import json, sys, time, urllib.request

CDP = "10.99.99.2:9223"

def cdp_get(path):
    req = urllib.request.Request(f"http://{CDP}{path}")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())

def get_thm_tab():
    tabs = cdp_get("/json")
    for t in tabs:
        if 'tryhackme' in t.get('url','') and t.get('type') == 'page':
            return t
    # Create new tab
    req = urllib.request.Request(f"http://{CDP}/json/new?https://tryhackme.com/", method='PUT')
    with urllib.request.urlopen(req, timeout=10) as r:
        tab = json.loads(r.read())
    time.sleep(5)
    return tab

def cdp_request(url, method="GET", body=None, headers=None):
    tab = get_thm_tab()
    ws_url = tab['webSocketDebuggerUrl']
    
    import websocket
    ws = websocket.create_connection(ws_url, timeout=30)
    
    # Build fetch call
    body_str = json.dumps(body) if body else 'null'
    headers_str = json.dumps(headers) if headers else '{}'
    
    js = f"""
    (async () => {{
        try {{
            const opts = {{
                method: '{method}',
                credentials: 'include',
                headers: {{
                    'Accept': 'application/json',
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                    ...JSON.parse('{json.dumps(headers_str)}')
                }}
            }};
            if ({body_str} !== null) {{
                opts.body = {body_str};
                opts.headers['Content-Type'] = 'application/json';
            }}
            const resp = await fetch('{url}', opts);
            const text = await resp.text();
            let parsed;
            try {{ parsed = JSON.parse(text); }} catch {{ parsed = text; }}
            return JSON.stringify({{status: resp.status, headers: Object.fromEntries(resp.headers), body: parsed}});
        }} catch(e) {{
            return JSON.stringify({{error: e.toString(), status: 0}});
        }}
    }})()
    """
    
    ws.send(json.dumps({"id":1,"method":"Runtime.evaluate","params":{"expression":js,"awaitPromise":True,"returnByValue":True}}))
    time.sleep(5)
    
    result = None
    try:
        while True:
            msg = json.loads(ws.recv())
            if msg.get('id') == 1:
                r = msg.get('result',{}).get('result',{})
                if r.get('type') == 'string':
                    result = json.loads(r['value'])
                break
    except:
        pass
    
    ws.close()
    return result

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    
    url = sys.argv[1]
    method = sys.argv[2] if len(sys.argv) > 2 else "GET"
    body = None
    if len(sys.argv) > 3:
        body = json.loads(sys.argv[3])
    
    result = cdp_request(url, method, body)
    print(json.dumps(result, indent=2))
