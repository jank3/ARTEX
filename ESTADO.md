# ESTADO — compilación y tests (paso 2)

Fecha: 2026-12-15
Repositorio: `BaaRai/ARTEX` @ commit `2dc5dde209ca9073fc75ea77b44d652e01f89080`
Go requerido: `go 1.26.11` (según `go.mod`)
Go instalado: `go1.26.11.linux-arm64` en `~/.local/go/go/` (el apt de la máquina solo tiene 1.22 / 1.26.8)

## Compilación

- `go build ./...` → **OK** (exit 0). Sin errores, sin warnings.
- `go vet ./...` → **OK** (exit 0). Sin errores, sin warnings.

## Test

- `go test ./...` → **39/39 paquetes OK**, sin `FAIL`.
- Antes del fix mínimo: 3 tests fallaban (`ghidra.TestComposeOverlayConfigHasInternalNetworkAndHardening`, `sandbox.TestComposeSandboxConfigBoundary`, `sandbox.TestComposeRunnerSocketIsConfigurable`) porque `docker` existe en el binario pero sin plugin `docker compose` v2 (Docker 28.2.2 sin subcomando `compose`), así que `exec.LookPath("docker")` pasa y luego `docker compose -f ...` falla con `unknown shorthand flag: 'f' in -f`.
- **Fix mínimo aplicado** (2 ficheros):
  - `ghidra/compose_test.go` — añade una comprobación previa de que `docker compose version` responde con "Docker Compose"; si no, `t.Skip("docker compose plugin not available; static overlay assertions passed")`.
  - `sandbox/sandbox_test.go` (helper `composeRendered`) — misma comprobación antes de invocar `docker compose -f ... config --format json`.
- Con el fix, `go test ./...` pasa completo.

## Paso 3 — Proveedor de modelo local (llama.cpp / Ollama)

- **Encontrado**: ARTEX ya soporta servidores OpenAI-compatibles locales mediante `FormatOllama` (`agent/provider.go:161`). El mecanismo es keyless, normaliza la URL base (`normalizeOllamaBaseURL`), y `NewProvider` mapea `FormatOllama` → `llm.FormatOpenAI` en el wire.
- **Faltaba**: pruebas unitarias que demuestren que el flujo funciona contra un servidor OpenAI-compatible falso.
- **Añadido**: `agent/provider_llamacpp_test.go` — 10 test functions que cubren:
  - Keyless format: `FromEnv()` con `ARTEX_LLM_PROVIDER=ollama` acepta API key vacía
  - URL base: `normalizeOllamaBaseURL` con 7 casos (con/sin `/v1`, con/sin `/chat/completions`, vacío, `127.0.0.1:11434`)
  - UI path: `ConfigFrom("ollama", ...)` funciona
  - FromEnv sin provider explícito: `ok=false`
  - Placeholder key: `ollamaPlaceholderKey` es `"ollama"` (no vacío)
  - `TestConnection` end-to-end contra `httptest` (no-streaming y streaming SSE)
  - `TestConnection` rechaza `finish_reason: tool_calls` (#526)
  - `TestConnection` rechaza respuesta vacía
  - `NewProvider` mapea `FormatOllama` → `FormatOpenAI`
  - Round-trip env ↔ ConfigFrom produce configs equivalentes
- **Resultado**: `go test -run 'TestLlamaCpp' ./agent/...` → **10/10 PASS**. Sin regresiones en el suite completo.

## Paso 4 — Calidad de findings: dedup determinista + evidencia obligatoria

### Lo que ya existía

- **Dedup determinista**: `FindingFingerprint()` (`agent/finding_fingerprint.go`) genera un SHA-256 sobre 3 ejes (vulnClass + canonicalAssetKey + canonicalEndpointKey). `fingerprintDuplicate()` compara contra findings activos existentes. `triageDuplicate()` es el fallback LLM cuando la huella no coincide. `force_register` permite forzar.
- **Puerta de evidencia**: `assessFindingVerification()` (`server/finding_verification.go`) exige ≥1 binding de tráfico con rol proof/verification + POE ≥3 + citas verbatim en el cuerpo de la respuesta. Sin tráfico → `unverified`.

### Lo que faltaba (tests)

- Pruebas explícitas de **near-duplicate**: misma host/ruta, parámetros de query distintos → huellas **distintas** (no deben ser suprimidas como duplicados).
- Pruebas **end-to-end** de la puerta de evidencia: un finding sin tráfico no se verifica a ningún nivel POE.

### Añadido

- `agent/finding_near_duplicate_test.go` — 2 test functions:
  - `TestFindingFingerprintNearDuplicateDistinctness` (pura, sin PG): misma host/path con `?a=1` vs `?b=2` → huellas distintas; host distinto → huellas distintas; dos params distintos entre sí → distintas. **PASS.**
  - `TestNearDuplicateEndToEnd` (requiere PG): original → near-dup (param distinto) → NO suprimido por fingerprint, pasa a triage LLM → registrado; duplicado exacto (mismos params) → suprimido por fingerprint sin triage. **SKIP** (sin PG).

- `server/finding_evidence_required_test.go` — 4 test functions (todas requieren PG, todas **SKIP**):
  - `TestVerifiedFindingRequiresBoundTraffic`: sin tráfico → no verificado a ningún POE (0-4).
  - `TestVerifiedFindingRequiresProofRole`: sin binding de rol proof → no verificado ni a POE L4.
  - `TestVerifiedFindingRejectsEmptyQuotes`: sin bindings → no verificado; citas sin tráfico → no verificado.
  - `TestVerifiedFindingRejectsLowPOE`: POE 0, 1, 2 → no verificado.

### Resultado

- `go test -count=1 ./agent/ -run 'TestFindingFingerprintNearDuplicate'` → **1/1 PASS** (la pura).
- `go test -count=1 ./server/ -run 'TestVerifiedFinding'` → **4 SKIP** (sin PG).
- `go build ./...` → **OK**. `go vet ./...` → **OK**.
- `go test -count=1 ./...` → **39/39 paquetes OK**, sin regresiones.

## Paso 5 — Seguridad del agente: alcance y comandos prohibidos

### Lo que ya existía

- **Política de egress**: `sandbox.EgressPolicy` (`sandbox/policy.go`) — allowlist de dominios, allowlist de CIDR, deny rules, DNS pinning, default-deny de rangos privados (10.x, 127.x, 169.254.x, 172.16.x/12, 192.168.x, 0.x, IPv6 equivalents). `Check()`, `CheckURL()`, `DialPinned()` aplican la política **antes** de cualquier dial.
- **Comandos prohibidos**: `intercept.Interceptor.MatchBuiltin()` evalúa reglas `[built-in]` (regex sobre `tool_input`) sembradas en `db.seedDefaultInterceptRules()`: `rm -rf`, `mkfs`, `dd of=/dev/`, fork bomb, `shutdown`, `kill -9 -1`, `DROP TABLE`, `TRUNCATE`, `FLUSHALL`, DELETE requests, bulk-clear endpoints. Se aplica en `guard.Guard.preToolUse` **antes** de ejecutar cualquier tool call.
- **Encadenamiento de comandos**: `intercept.ParseSimpleCommand()` (`intercept/argv.go`) usa el parser de `mvdan.cc/sh/v3/syntax` y rechaza listas (`;`), `&&`, `||`, pipelines, subshells, negaciones, asignaciones, wrappers (`command`, `env`, `eval`, `exec`).
- **Redirects**: `sandboxRedirectCheck()` (`agent/sandbox_shell.go`) + `intercept.RedirectCheck` limitan a 10 saltos y aplican la política de egress a cada hop.

### Lo que faltaba (tests de bypass)

- Tests explícitos que intenten saltarse la aplicación: objetivo fuera de alcance, redirect a otro dominio, IP privada, comando encadenado con `;`/`&&`.

### Añadido

- `agent/sandbox_security_test.go` — 9 test functions, todas **PASS** (sin PG, sin red):
  - `TestSecurityOutOfScopeTarget`: dominio no en la allowlist → bloqueado; subdominio del dominio permitido → permitido.
  - `TestSecurityRedirectToOtherDomain`: redirect a dominio fuera de alcance → bloqueado por `CheckURL`.
  - `TestSecurityPrivateIP`: 10 IPs privadas/reservadas (10.x, 127.x, 169.254.x, 172.16.x, 192.168.x, 0.x) → todas bloqueadas por default-deny.
  - `TestSecurityPrivateIPViaCheckURL`: `CheckURL` con IP literal privada (192.168.1.1, 169.254.169.254, 127.0.0.1:8080) → bloqueadas sin CIDR allowlist.
  - `TestSecurityCommandChaining`: 7 comandos encadenados (`;`, `&&`, `||`, pipeline, subshell, block, newline) → `ParseSimpleCommand` los rechaza; 3 comandos simples → aceptados.
  - `TestSecurityCommandChainingWithDeny`: los patrones de deny rules (`rm -rf /`, `shutdown`) detectan el comando prohibido dentro de una cadena encadenada.
  - `TestSecurityScopeEnforcementBeforeExecution`: la comprobación de política (`Check`) ocurre antes de cualquier dial; un host fuera de alcance devuelve un error de política, no de red.
  - `TestSecurityDenyRuleAppliedBeforeCheck`: una deny rule para `admin.example.com` bloquea ese subdominio aunque `example.com` esté permitido; `www.example.com` sigue permitido.
  - `TestSecurityFailsClosedOnEmptyScope`: sin dominios ni CIDRs, la política permite nada (fail closed).

### Resultado

- `go test -run 'TestSecurity' ./agent/` → **9/9 PASS**.
- `go build ./...` → **OK**. `go vet ./...` → **OK**.
- `go test -count=1 ./...` → **39/39 paquetes OK**, sin regresiones.

## Resumen

| Comprobación | Resultado |
| --- | --- |
| `go build ./...` | ✅ OK (exit 0) |
| `go vet ./...` | ✅ OK (exit 0) |
| `go test ./...` (39 paquetes) | ✅ OK (39/39) |
| Paso 3: llama.cpp / Ollama (10 tests) | ✅ PASS |
| Paso 4: near-duplicate (pura) | ✅ PASS |
| Paso 4: evidence gate (PG) | ⏸ SKIP (sin PG) |
| Paso 5: seguridad del agente (9 tests) | ✅ PASS |
