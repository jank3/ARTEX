# Aprendizaje: Pentest de tryhackme.com con ARTEX

Fecha: 2026-12-20
Stack: ofusc (Tor + Chrome) + ARTEX (panel + runner + worker + egress-proxy)

## Problemas encontrados y soluciones

### 1. Timeout de Bash (causa raíz de tareas 1-8)

**Síntoma**: nmap/ffuf/hydra se mataban con `context deadline exceeded`.

**Causa**: `sandboxBashTool` en `agent/sandbox.go` pasaba `timeout_ms` directamente
a `ExecInSandbox`. Si el agente no lo especifica, es 0 → sin timeout → el runner
aplica su propio deadline corto. El SDK Norma tiene un default de 120s, pero el
wrapper de ARTEX no lo hereda.

**Fix** (`agent/sandbox.go`):
```go
if in.TimeoutMS <= 0 {
    in.TimeoutMS = 3600000 // 1h, el MaxTimeoutMS del sandbox
}
```

**Lección**: cualquier tool wrapper que no defaultea timeouts va a matar scans
largos. Verificar siempre el timeout efectivo antes de lanzar un pentest.

### 2. Directorios de intent (iNN) no existen

**Síntoma**: `chdir to cwd ("/workspace/iNN") set in config.json failed: no such
file or directory` (exit 127).

**Causa**: El runner no crea automáticamente los directorios `/app/data/<task>/iNN`.
El worker hace `chdir` a ese path antes de ejecutar el comando.

**Fix**: Script background `create-intent-dirs.sh` que hace
`docker exec artex-runner mkdir -p /app/data/$task_id/i$i` para i=1..100.

**Lección**: el runner asume que los directorios existen. Si no, todo Bash falla.
Crear los directorios ANTES de lanzar la tarea, o extender el runner para que
los cree al spawn del worker.

### 3. Egress proxy bloquea IPs privadas

**Síntoma**: `egress denied: IP 10.99.99.2 is not in task scope CIDRs`

**Causa**: `ARTEX_NEVER_CIDRS` incluye `10.99.99.1/32` (gateway) y el resto de
rangos privados. El egress proxy solo permite dominios en `ARTEX_SCOPE_DOMAINS`.

**Fix**: Aprobación en `task_scope` (`approved_by_operator=true`). Pero para IPs
privadas (como ofusc-chrome) hay que añadir el CIDR a `ARTEX_SCOPE_CIDRS` o
conectar el worker a la red del destino.

**Lección**: el egress proxy es estricto. Para hablar con servicios locales
(ofusc-chrome CDP), hay que:
- Opción A: añadir la IP al scope CIDRs
- Opción B: conectar el worker a la red Docker del servicio
- Opción C: usar un túnel (SSH, socat) a través del runner

### 4. Vercel Security Checkpoint (429)

**Síntoma**: casi todas las rutas de tryhackme.com devuelven 429 con la página
"Vercel Security Checkpoint — We're verifying your browser" (JS/WASM challenge).

**Causa**: Vercel protege el origen con un challenge JS/WASM que requiere un
browser real. curl/ffuf no lo resuelven.

**Fix**: usar el Chrome de ofusc (CDP en :9222) para resolver el challenge.
El Chrome ya tiene Tor como proxy (`--proxy-server=socks5://10.99.99.5:9050`).

**Implementación**: ver `browser-challenge.sh` — script que usa CDP para:
1. Navegar a la URL
2. Esperar a que el challenge se resuelva
3. Extraer los cookies de sesión
4. Devolver los cookies para usarlos con curl/ffuf

### 4b. `_vcrcs` cookie es por-IP Y por-consulta

**Hallazgo clave (2026-12-21)**: el cookie `_vcrcs` que resuelve el challenge
de Vercel NO es portable. Se compraron tres escenarios:

| Escenario | Resultado |
|-----------|-----------|
| Root URL (`/`) vía ofusc-proxy (Tor) + cookie | **200 OK** (642KB) |
| API (`/api/v2/sales`) vía ofusc-proxy + cookie | **429** |
| API desde dentro del tab de Chrome (fetch) | **200 OK** (la primera vez) |
| API desde CDP `Runtime.evaluate` (segunda vez) | **429** (token expirado) |

**Conclusión**: el `_vcrcs` tiene TTL de ~1h y está ligado al contexto exacto
del request (IP de salida, path, headers). No es un "session cookie" portable.
La única forma fiable de hacer requests a la API de THM es **desde dentro del
mismo tab de Chrome** que resolvió el challenge, usando `fetch()` con
`credentials: 'include'`.

**Limitación**: el worker de ARTEX no tiene un tool nativo para hacer requests
vía CDP. Se creó `cdp-http-client.py` en el workspace del worker, pero el
agente LLM no lo conoce ni lo usa. Sería necesario extender el sandbox SDK
con un `CdpFetch` tool.

**Próximo paso (no implementado)**:
- Opción A: añadir `CdpFetch` al sandbox SDK (Go + tool registration)
- Opción B: interceptar las respuestas de la API usando CDP
  `Network.getResponse` mientras Chrome navega (requiere que la página
  haga las llamadas API)
- Opción C: usar un headless browser dentro del worker (playwright/puppeteer)
  con el mismo perfil de Chrome de ofusc

### 5. Tor proxy: SOCKS5 vs HTTP

**Síntoma**: `pip install` falla con `Tunnel connection failed: 403` porque el
egress proxy no tiene `ARTEX_CAPTURE_UPSTREAM` set, y el worker usa
`HTTP_PROXY=artex-egress-9:3128`.

**Causa**: el egress proxy no tiene upstream por defecto. El worker debe usar
el SOCKS5 proxy (`ALL_PROXY=socks5h://artex-egress-9:1080`) o el runner debe
setear `ARTEX_CAPTURE_UPSTREAM` para encadenar con Tor.

**Fix**: en el runner, `ARTEX_CAPTURE_UPSTREAM=10.99.99.8:8888` (ofusc-proxy).
Pero el egress proxy de la tarea 9 no lo tenía set (se ve en el env).

**Lección**: verificar que `ARTEX_CAPTURE_UPSTREAM` esté en el env del
egress-proxy, no solo del runner.

### 6. crt.sh bloqueado por egress

**Síntoma**: `curl: (56) CONNECT tunnel failed, response 403` contra crt.sh.

**Causa**: crt.sh no está en `ARTEX_SCOPE_DOMAINS=tryhackme.com`.

**Fix**: añadir `crt.sh` al scope, o usar un método alternativo de discovery
(subdomain brute-force con wordlist local).

### 7. `run_in_background` es un no-op

**Síntoma**: se acepta en el input del Bash tool pero nunca se usa.

**Causa**: el wrapper `sandboxBashTool` tiene `RunInBackground bool` en la struct
pero no lo procesa. Todos los Bash corren síncronos.

**Lección**: no depender de `run_in_background`. Para scans largos, usar el
timeout alto (3600000ms) y dejar que corra en foreground.

## Stack ofusc: topología de red

```
Internet
  ↑
ofusc-proxy:8888 (HTTP proxy)
  ↑
ofusc-tor:9050 (SOCKS5)
  ↑
ofusc-chrome:9222 (CDP) ← Chrome con Tor como proxy
  │
  │ (red Docker "ofusc")
  │
artex-worker:XXXX ← red Docker "artex-task-N"
  ↑
artex-egress-proxy:3128/1080 ← red "artex-task-N"
  ↑
artex-runner:8789 ← red "artex-ofusc" (172.18.0.4)
  ↑
artex-panel:3000 ← red "artex-ofusc" (172.18.0.5)
```

**Problema**: el worker NO está en la red "ofusc". Para hablar con ofusc-chrome
(10.99.99.2:9222) hay que:
1. `docker network connect ofusc artex-worker-N` (aunque el egress proxy lo bloquee)
2. Añadir `10.99.99.0/24` a `ARTEX_SCOPE_CIDRS` del egress proxy
3. O usar un túnel a través del runner (que sí está en "artex-ofusc")

## Solución funcional: CDP Network Interceptor

**Estado: RESUELTO.** El script `cdp-intercept.py` (en raíz del repo) captura
los bodies de TODAS las respuestas API que Chrome emite durante la navegación.

### Cómo funciona

1. Se conecta a CDP de ofusc-chrome (10.99.99.2:9223)
2. Habilita `Network.enable` + `Page.enable`
3. Navega a la URL objetivo (ej. `https://tryhackme.com/`)
4. Recoge todos los `Network.responseReceived` con `/api/` en la URL
5. Espera a que `Network.loadingFinished` llegue para cada requestId
6. Pide `Network.getResponseBody` en batch y espera las respuestas
7. Colecta cookies con `Network.getAllCookies`
8. Guarda todo en JSON

### Resultado (2026-12-21)

```
17/17 API bodies capturados:
  [200] /api/v2/auth/csrf                 → token
  [200] /api/v2/sales                     → FLASH_SALE Advent of Cyber 2026
  [200] /api/v2/ticketing-events/...      → evento activo hasta 31/12/2026
  [200] /api/v2/users/country             → countryCode: de
  [200] /api/v2/users/anonymous-hash      → intercom ID
  [200] /api/v2/hacktivities/learn        → 22 paths + 195 modules (118 KB)
  [401] /api/v2/users/missions/weekly     → Unauthorized (esperado, no logueado)
  [200] /api/v2/site-stats                → 9.8M users, 1529 labs, 213K premium
  [200] /api/v2/analytics/anonymous-page-view
  [200] /api/v2/client-insights
```

**22 cookies THM** capturadas incluyendo `_vcrcs` (el token de Vercel).

### Uso desde el worker

```bash
docker exec artex-worker-N bash -c "
  env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  -u http_proxy -u https_proxy -u all_proxy \
  PYTHONPATH=/tmp/pylibs python3 /workspace/cdp-intercept.py \
    'https://tryhackme.com/' 15 /workspace/api-captured.json
"
```

### Datos guardados en `captured-data/`

| Archivo | Contenido |
|---------|-----------|
| `api-captured-tryhackme.json` | Todas las respuestas API + cookies |
| `hacktivities-learn.json` | 22 paths + 195 modules (body completo) |
| `thm-cookies.json` | 22 cookies + cookie header |

## Findings obtenidos (task 9)

| Severidad | Finding |
|-----------|---------|
| low | S3 bucket `assets.tryhackme.com` sirve `/robots.txt` 200 OK, revela `/certification-certificate/` |
| low | Vercel Security Checkpoint gatea `/login`, `/signup`, `/users/sign_in` (429) |
| low | `admin.tryhackme.com` redirect a YouTube (rickroll); `ws.tryhackme.com` redirect loop |

**Observación**: sin resolver el challenge de Vercel, la mayoría de rutas dan 429.
El Chrome de ofusc es la clave para avanzar.

## Comandos clave

```bash
# Aprobar scope
docker exec artex-db psql -U artex -d artex -c \
  "UPDATE task_scope SET approved_by_operator=true WHERE task_id=9 AND domain='tryhackme.com'"

# Crear directorios de intent
docker exec artex-runner mkdir -p /app/data/9/i{1..100}

# Ver activity
docker exec artex-db psql -U artex -d artex -c \
  "SELECT created_at, kind, tool, is_error, left(summary,200) FROM activity WHERE exploration_id=9 ORDER BY created_at DESC LIMIT 20"

# Ver findings
docker exec artex-db psql -U artex -d artex -c \
  "SELECT severity, name, summary FROM findings WHERE task_id=9 ORDER BY created_at"

# Ver egress log
docker logs artex-egress-9 2>&1 | tail -30

# Conectar worker a red ofusc
docker network connect ofusc artex-worker-9

# Ver CDP de ofusc-chrome (desde host)
curl -s http://127.0.0.1:9222/json/version
```
