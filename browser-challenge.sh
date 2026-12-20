#!/usr/bin/env bash
# browser-challenge.sh — Resuelve Vercel Security Checkpoint usando el Chrome de ofusc (CDP)
#
# Uso:
#   ./browser-challenge.sh <url> [timeout_s]
#
# Devuelve los cookies de sesión resueltos por el challenge, listos para usar
# con curl/ffuf. El Chrome de ofusc ya tiene Tor como proxy.
#
# Requiere:
#   - ofusc-chrome corriendo con CDP en :9222
#   - python3 con websocket-client (pip3 install websocket-client)
#   - El worker conectado a la red ofusc (docker network connect ofusc artex-worker-N)
#   - El CIDR 10.99.99.0/24 aprobado en task_scope (o NEVER_CIDRS excluido)

set -euo pipefail

URL="${1:?Uso: browser-challenge.sh <url> [timeout_s]}"
TIMEOUT="${2:-30}"
CDP_HOST="${CDP_HOST:-10.99.99.2}"
CDP_PORT="${CDP_PORT:-9222}"
CDP_URL="http://${CDP_HOST}:${CDP_PORT}"

echo "→ CDP target: ${CDP_URL}"
echo "→ URL a resolver: ${URL}"
echo "→ Timeout: ${TIMEOUT}s"
echo ""

# 1. Verificar que el CDP es accesible
echo "[1/4] Verificando CDP..."
VERSION=$(curl -s --max-time 5 "${CDP_URL}/json/version" 2>&1)
if [[ $? -ne 0 ]]; then
    echo "  ERROR: CDP no accesible en ${CDP_URL}"
    echo "  Fix: docker network connect ofusc artex-worker-N"
    echo "        + aprobar CIDR 10.99.99.0/24 en task_scope"
    exit 1
fi
echo "  ✓ $(echo "$VERSION" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("Browser","?"))')"

# 2. Crear una nueva pestaña con la URL
echo "[2/4] Creando pestaña..."
TAB=$(curl -s --max-time 5 "${CDP_URL}/json/new?${URL}" -X PUT 2>&1)
TAB_ID=$(echo "$TAB" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
WS_URL=$(echo "$TAB" | python3 -c 'import json,sys; print(json.load(sys.stdin)["webSocketDebuggerUrl"])')
echo "  ✓ Tab ${TAB_ID}"
echo "  ✓ WS: ${WS_URL}"

# 3. Esperar a que el challenge se resuelva (polling con CDP)
echo "[3/4] Esperando challenge (${TIMEOUT}s)..."
python3 -c "
import asyncio, json, sys, time
import websocket

async def wait_for_challenge(ws_url, target_url, timeout):
    ws = websocket.WebSocket()
    ws.connect(ws_url, timeout=10)

    # Habilitar events
    ws.send(json.dumps({'id': 1, 'method': 'Runtime.enable'}))
    ws.send(json.dumps({'id': 2, 'method': 'Network.enable'}))

    deadline = time.time() + timeout
    cookies = {}

    while time.time() < deadline:
        try:
            msg = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            continue

        # Extraer cookies de Network.responseReceived
        if msg.get('method') == 'Network.responseReceived':
            params = msg.get('params', {})
            headers = params.get('headers', {})
            set_cookie = headers.get('set-cookie', [])
            if isinstance(set_cookie, str):
                set_cookie = [set_cookie]
            for sc in set_cookie:
                parts = sc.split(';')[0]
                if '=' in parts:
                    name, value = parts.split('=', 1)
                    cookies[name.strip()] = value.strip()

        # Verificar si la URL cambió (challenge resuelto = redirect a la URL original)
        if msg.get('method') == 'Page.frameNavigated':
            frame = msg.get('params', {}).get('frame', {})
            furl = frame.get('url', '')
            if target_url in furl and 'checkpoint' not in furl.lower():
                print(f'  ✓ Challenge resuelto: {furl[:80]}')
                break

    # Obtener cookies definitivos
    ws.send(json.dumps({'id': 99, 'method': 'Network.getAllCookies'}))
    ws.settimeout(5)
    try:
        while True:
            msg = json.loads(ws.recv())
            if msg.get('id') == 99:
                all_cookies = msg.get('result', {}).get('cookies', [])
                ws.close()
                return all_cookies
    except Exception:
        ws.close()
        return list(cookies.values())

    ws.close()
    return list(cookies.values())

cookies = asyncio.run(wait_for_challenge('${WS_URL}', '${URL}', ${TIMEOUT}))

if cookies:
    print('')
    print('=== COOKIES RESUELTOS ===')
    for c in cookies:
        if isinstance(c, dict):
            print(f\"{c['name']}={c['value']}\")
        else:
            print(c)
    print('')
    print('Uso con curl:')
    print(f\"  curl -b 'cookie1=val1; cookie2=val2' https://tryhackme.com/api/...\")
else:
    print('  ✗ No se obtuvieron cookies (timeout o challenge no detectado)')
" 2>&1

# 4. Cerrar la pestaña
echo "[4/4] Cerrando pestaña..."
curl -s --max-time 5 "${CDP_URL}/json/close/${TAB_ID}" > /dev/null 2>&1
echo "  ✓ Cerrada"
echo ""
echo "Done."
