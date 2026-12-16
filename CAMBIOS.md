# CAMBIOS — resumen de mejoras

Repositorio base: `BaaRai/ARTEX` @ commit `2dc5dde209ca9073fc75ea77b44d652e01f89080`
Rama de trabajo: `artex-mejora`
Fecha: 2026-12-15

## Resumen

| Paso | Mejora | Ficheros | Tests nuevos | Resultado |
| --- | --- | --- | --- | --- |
| 2 | Fix: skip tests cuando falta plugin `docker compose` v2 | `ghidra/compose_test.go`, `sandbox/sandbox_test.go` | — (fix) | ✅ 39/39 paquetes OK |
| 3 | Pruebas del proveedor local llama.cpp / Ollama | `agent/provider_llamacpp_test.go` | 10 test functions | ✅ 10/10 PASS |
| 4 | Pruebas de dedup near-duplicate + evidencia obligatoria | `agent/finding_near_duplicate_test.go`, `server/finding_evidence_required_test.go` | 2 + 4 test functions | ✅ PASS (puras) / ⏸ SKIP (PG) |
| 5 | Pruebas de seguridad: alcance, IPs privadas, encadenamiento | `agent/sandbox_security_test.go` | 9 test functions | ✅ 9/9 PASS |
| 6 | Documentación: `ARQUITECTURA.md`, `ESTADO.md`, `CAMBIOS.md`, `README.md` | — | — | — |

## Detalle por fichero

### `ghidra/compose_test.go` (+5 líneas)

**Problema**: los tests que invocan `docker compose -f ... config` fallaban con
`unknown shorthand flag: 'f' in -f` cuando el binario `docker` existía pero no
tenía el plugin `compose` v2 (Docker 28.2.2 en esta máquina).

**Fix**: antes de ejecutar `docker compose`, se comprueba que
`docker compose version` responde con `"Docker Compose"`. Si no, `t.Skip(...)`.
Las aserciones estáticas sobre el YAML del overlay siguen corriendo siempre.

### `sandbox/sandbox_test.go` (+5 líneas)

Mismo fix que `ghidra/compose_test.go`, aplicado al helper `composeRendered`
que es compartido por 3 tests.

### `agent/provider_llamacpp_test.go` (383 líneas, nuevo)

10 test functions que demuestran que el proveedor local OpenAI-compatible
(llama.cpp en `localhost:8080/v1`, Ollama en `localhost:11434`) funciona:

| Test | Qué comprueba |
| --- | --- |
| `TestLlamaCppKeylessFormat` | `ARTEX_LLM_PROVIDER=ollama` acepta API key vacía |
| `TestLlamaCppNormalizeBaseURL` | 7 casos de `normalizeOllamaBaseURL` (con/sin `/v1`, `/chat/completions`, vacío, `127.0.0.1:11434`) |
| `TestLlamaCppConfigFrom` | `ConfigFrom("ollama", ...)` produce config válida |
| `TestLlamaCppFromEnvNoProvider` | sin `ARTEX_LLM_PROVIDER` → `ok=false` |
| `TestLlamaCppPlaceholderKey` | `ollamaPlaceholderKey` es `"ollama"` |
| `TestLlamaCppTestConnection` | end-to-end contra `httptest` (no-streaming) |
| `TestLlamaCppTestConnectionStream` | streaming SSE contra `httptest` |
| `TestLlamaCppTestConnectionRejectsToolCalls` | `finish_reason: tool_calls` → rechaza (#526) |
| `TestLlamaCppTestConnectionRejectsEmpty` | respuesta vacía → rechaza |
| `TestLlamaCppNewProviderMapsOpenAI` | `NewProvider` mapea `FormatOllama` → `FormatOpenAI` |

### `agent/finding_near_duplicate_test.go` (173 líneas, nuevo)

| Test | Qué comprueba | PG |
| --- | --- | --- |
| `TestFindingFingerprintNearDuplicateDistinctness` | misma host/path, query params distintos → huellas SHA-256 **distintas**; host distinto (sin asset IDs compartidos) → huellas distintas | no |
| `TestNearDuplicateEndToEnd` | original + near-dup (param distinto) → NO suprimido por fingerprint, pasa a triage LLM; duplicado exacto → suprimido | sí |

### `server/finding_evidence_required_test.go` (227 líneas, nuevo)

4 test functions que comprueban la puerta de evidencia (`assessFindingVerification`):

| Test | Qué comprueba | PG |
| --- | --- | --- |
| `TestVerifiedFindingRequiresBoundTraffic` | sin tráfico → no verificado a ningún POE (0-4) | sí |
| `TestVerifiedFindingRequiresProofRole` | sin binding de rol proof → no verificado ni a POE L4 | sí |
| `TestVerifiedFindingRejectsEmptyQuotes` | sin bindings → no verificado; citas sin tráfico → no verificado | sí |
| `TestVerifiedFindingRejectsLowPOE` | POE 0, 1, 2 → no verificado | sí |

### `agent/sandbox_security_test.go` (260 líneas, nuevo)

9 test functions que intentan saltarse la aplicación de alcance y comandos prohibidos:

| Test | Qué comprueba |
| --- | --- |
| `TestSecurityOutOfScopeTarget` | dominio no en la allowlist → bloqueado; subdominio del dominio permitido → permitido |
| `TestSecurityRedirectToOtherDomain` | redirect a dominio fuera de alcance → bloqueado por `CheckURL` |
| `TestSecurityPrivateIP` | 10 IPs privadas/reservadas (10.x, 127.x, 169.254.x, 172.16.x, 192.168.x, 0.x) → todas bloqueadas |
| `TestSecurityPrivateIPViaCheckURL` | `CheckURL` con IP literal privada (192.168.1.1, 169.254.169.254, 127.0.0.1:8080) → bloqueadas sin CIDR |
| `TestSecurityCommandChaining` | 7 encadenamientos (`;`, `&&`, `\|\|`, pipeline, subshell, block, newline) → `ParseSimpleCommand` los rechaza; 3 simples → aceptados |
| `TestSecurityCommandChainingWithDeny` | patrones de deny rules detectan el comando prohibido dentro de una cadena |
| `TestSecurityScopeEnforcementBeforeExecution` | la política se aplica **antes** del dial: error de política, no de red |
| `TestSecurityDenyRuleAppliedBeforeCheck` | deny rule para `admin.example.com` bloquea ese subdominio; `www.example.com` sigue permitido |
| `TestSecurityFailsClosedOnEmptyScope` | sin dominios ni CIDRs → permite nada (fail closed) |

## Resultado final

```
go build ./...   → OK (exit 0)
go vet ./...     → OK (exit 0)
go test ./...    → 39/39 paquetes OK, sin FAIL
```
