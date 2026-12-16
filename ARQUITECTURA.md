# ARQUITECTURA — mapa del código

Repositorio: `BaaRai/ARTEX` (community continuation de `Autumn-27/ARTEX`, AGPL-3.0).
Commit de trabajo: `2dc5dde` — "feat(traffic): add producer-consumer BOLA analyzer, blind diff oracle, and duration capture (#1537)".

## 1. Visión general

ARTEX es un sistema de pentesting autónomo LLM-driven, self-hosted. Backend monolítico en Go (con la UI de Next.js embebida vía `go:embed`) + PostgreSQL. Dos grafos enlazados por *anchors*:

- **Asset graph** (global, por empresa): `root_domain → subdomain → service → endpoint`. Deduplicado por el programa.
- **Exploration graph** (por tarea): `goal → intent → fact → finding → hint`, con aristas `spawns / derived_from / yields / proves`.

El ciclo: el **planner** decide si hay direcciones sin cubrir → despacha *intents* → los **workers** reclaman un intent, ejecutan herramientas reales (Bash, HTTP, WebFetch) → escriben facts/assets/findings de vuelta en ambos grafos → el cambio de grafo despierta al planner de nuevo.

## 2. Mapa de paquetes

| Paquete | Responsabilidad | Ficheros clave |
|---|---|---|
| `cmd/artex/` | Punto de entrada, flags (`-addr`, `-data`, `-proxy`), arranque, drain | `main.go`, `main_test.go` |
| `config/` | Resuelve `config.json` + env vars; `PostgresDSN`, `SkillDir`, `KeyDir`, `Redact` | `config.go` |
| `db/` | Persistencia (pgx v5). `DB`, stores independientes de Manager, secrets AES-256-GCM | `schema.sql`, `migrations/*.sql` (38 migraciones), `secrets.go`, `findings.go`, `assets.go`, `exploration.go`, `task_scope.go` |
| `agent/` | Roles LLM + tools. 248 archivos. `planner.go`, `worker.go`, `mainagent.go`, `goals.go`, `retester.go`, `dreamer.go`, `tools.go`, `toolcatalog.go`, `provider.go`, `sandbox.go`, `webfetch.go`, `finding_recorder.go`, `finding_workflow.go`, `finding_fingerprint.go` | — |
| `server/` | HTTP API (`net/http` mux, ~270 rutas), `Manager`, `Engine`, JWT, SSE | `engine.go`, `manager.go`, `traffic_retention.go`, `principal.go` |
| `traffic/` | Proxy MITM de grabación (go-mitmproxy), replay, rewrite rules, body archive | `evidence.go`, `archive.go` |
| `evidence/` | Store de snapshots req/resp ligados a findings | — |
| `intercept/` | Approval gate: Judge, grammar argv, target gate, pins, risk scoring (hook `PreToolUse`) | — |
| `guard/` | Wiring de hooks: liga decisiones de `intercept` al registro de hooks de Norma | `guard.go`, `argv.go` |
| `egress/` + `egress-guard/` | Noise governor: token bucket per-host, jitter, caps de concurrencia, backoff 429/503 | — |
| `llmpool/` | Pool de providers, rotación, health | `pool.go`, `health.go` |
| `llmrec/` | Recorder de llamadas LLM (usage + captura wire) | — |
| `mcphttp/` | Cliente MCP (HTTP/SSE) | — |
| `notify/` | Notificaciones out: email, webhook, Telegram, Slack, Teams, Feishu, DingTalk, WeCom (con SSRF guards) | — |
| `report/` | Render de findings a Markdown/CSV/JSON | — |
| `sidequestion/` | Q&A con operador a mitad de run | — |
| `skills/` | Definiciones de skills (SKILL.md por subdirectorio) | — |
| `sandbox/` | Sandbox por tarea (contenedor `artex-worker`) | — |
| `hardening/`, `landlock/` | Endurecimiento, Landlock (Linux) | — |
| `web/` | Frontend Next.js 16, React 19 (embebido con `-tags embedui`) | — |

## 3. Flujo goal → finding con evidencia

1. **Creación de tarea** — `server.createTask` → `Manager.CreateTaskWithOptions` (en `server/manager.go` / `db/tasks.go`).
2. **Arranque del loop** — `Engine.Run` (`server/engine.go`): arranca 1 `plannerLoop` + N goroutines de worker bajo un contexto por tarea.
3. **Descomposición** — el rol `goals` escribe goals + constraints vía tools `set_goals` / `set_constraints` (`agent/toolcatalog.go`, `agent/tools.go`).
4. **Planificación** — `Planner.Plan` (`agent/planner.go`) lee la ruta, consulta el asset graph, juzga goals, emite intents vía `addOneIntent`. Cada intent es un nodo en el exploration graph.
5. **Ejecución** — `Worker.Execute` (`agent/worker.go`) reclama un intent, ejecuta tools con hooks de guard, escribe facts de vuelta.
6. **Tools y tráfico** — Bash/WebFetch/HTTP pasan por el proxy de grabación y el egress governor. Los clientes HTTP "platform-owned" usan `intercept.PinnedDialer` + `intercept.RedirectCheck`: la decisión de scope se re-hace contra una nueva resolución DNS en el momento del dial.
7. **Findings** — `addFinding` (`agent/tools.go`) registra severidad, clase, confianza y referencias a assets; `db/findings.go` deduplica y mantiene el workflow de estado. La evidencia se liga al tráfico capturado (`traffic/evidence.go`, `db/finding_traffic.go`).
8. **Cierre** — `prove_goal` marca el goal como cumplido; el último goal cumplido completa la tarea.

## 4. Llamada al modelo

- **Provider** — `agent/provider.go` (con `provider_openai_compatible_test.go`, `provider_capture_e2e_test.go`, etc.). Soporta Anthropic, OpenAI, OpenAI-compatible, Ollama, Bedrock gateway.
- **Pool** — `llmpool/pool.go` (rotación A/B, health checks, failover).
- **Recorder** — `llmrec/` captura el wire de cada llamada.
- **Base URL configurable** — `ARTEX_LLM_BASE_URL` (documentado en README §Configuration). Para formato Anthropic, la base **no** lleva `/v1`; ARTEX añade `/v1/messages`. Para OpenAI-compatible, la base **sí** lleva `/v1` (p. ej. `https://api.openai.com/v1`) y ARTEX añade `/chat/completions`.
- **Modelo local (llama.cpp)** — el formato OpenAI-compatible cubre llama.cpp en `http://localhost:8080/v1`. Ver `docs/local-models.md` para las 4 configuraciones que deciden si una tarea puede terminar por proof.

## 5. Guardado de hallazgos y pruebas

- **Creación** — `addFinding` en `agent/tools.go`; el workflow está en `agent/finding_workflow.go` y `agent/finding_recorder.go`.
- **Fingerprint / dedup** — `agent/finding_fingerprint.go` (con tests `finding_fingerprint_test.go`, `finding_dedup_seed_test.go`).
- **Persistencia** — `db/findings.go` (dedup + estado workflow) + `db/finding_traffic.go` (liga finding ↔ tráfico) + `db/finding_assets.go` (liga finding ↔ assets).
- **Evidencia** — `evidence/` (store de snapshots) + `traffic/evidence.go` (captura req/resp) + `traffic/archive.go` (archivo).
- **Verificación** — un finding es `verified` solo cuando tiene un proof/response ligado y citas verbales de evidencia que lo respaldan (README §"Verified findings").

## 6. Ficheros de referencia rápida

| Tema | Dónde |
|---|---|
| Schema inicial | `db/schema.sql` |
| 38 migraciones | `db/migrations/0001_…sql` … `0038_app_scope_kind.sql` |
| Planner | `agent/planner.go` |
| Worker | `agent/worker.go` |
| Main agent (HITL) | `agent/mainagent.go` |
| Goals | `agent/goals.go` |
| Provider LLM | `agent/provider.go` |
| Tools catalog | `agent/toolcatalog.go` |
| Tools (incl. `addFinding`) | `agent/tools.go` |
| Finding workflow | `agent/finding_workflow.go` |
| Finding recorder | `agent/finding_recorder.go` |
| Finding fingerprint | `agent/finding_fingerprint.go` |
| Sandbox | `agent/sandbox.go`, `agent/sandbox_shell.go` |
| WebFetch | `agent/webfetch.go` |
| Intercept/approval | `intercept/` (todo el paquete) |
| Guard hooks | `guard/guard.go`, `guard/argv.go` |
| Engine loop | `server/engine.go` |
| Manager | `server/manager.go` |
| Traffic proxy | `traffic/` (todo el paquete) |
| Evidence store | `evidence/` |
| LLM pool | `llmpool/pool.go`, `llmpool/health.go` |
| LLM recorder | `llmrec/` |
| Noise governor | `egress/` |
| Frontend | `web/` (Next.js 16) |
| UI embedded | `server/webui_embed.go` (con `-tags embedui`) |
| Config | `config/config.go` |
| Scripts de build | `build.sh`, `install.sh`, `update.sh`, `scripts/verify.sh` |
| Docs | `docs/ARCHITECTURE.md`, `docs/OPS.md`, `docs/SANDBOX.md`, `docs/local-models.md`, etc. (30 ficheros) |
| README | `README.md` |

## 7. Trust boundaries (resumen)

| Frontera | Implementación |
|---|---|
| Salida de tool → modelo | Norma's untrusted-output boundary: marcadores nonce-tagged. `agent/untrusted_boundary.go` |
| Comando → host | Allow rules match 1 comando simple Bash con prefijo exacto. Pipes, redirecciones, wrappers (`env`, `sudo`, `xargs`, `find -exec`, `sh -c`), sustituciones no heredan el allow. |
| URL → red | Target gate + `PinnedDialer` + `RedirectCheck`: la decisión se re-hace contra una nueva DNS lookup en el dial. |
| Secrets → disco | AES-256-GCM con nonce por valor, AAD `tabla.columna` (`db/secrets.go`). |
| Approval → auditoría | Toda decisión registra quien aprobó, origen y decisión. Queryable vía `/api/intercept/history`. |

## 8. Cómo compila

```bash
# Backend solo (sin UI embebida):
CGO_ENABLED=0 go build -o artex ./cmd/artex

# Con UI embebida:
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex

# Tests:
go test ./...

# Verificación CI local:
./scripts/verify.sh
```

`go.mod` declara `go 1.26.11`.

## 9. Notas de seguridad (del análisis inicial)

- 68 dependencias Go (ver `go.mod`): AWS SDK, pgx, go-mitmproxy, dnsx, sqlite (modernc), etc. Todas de proveedores conocidos.
- Scripts: `install.sh` usa `curl -fsSL https://get.docker.com | sh` (línea 142) — estándar, pero ejecuta código remoto. `build.sh` y `update.sh` son locales.
- Sin `selfupdate/` en BaaRai (sí la tenía Hinln). La actualización es vía `./update.sh` + `git pull`.
- `SECURITY.md` existe; `RSI.md` (Root Security Issues) también.
