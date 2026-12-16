# ARTEX — mejoras (artex-mejora)

Trabajo de mejora sobre `BaaRai/ARTEX` @ commit `2dc5dde209ca9073fc75ea77b44d652e01f89080`.
Cada afirmación de `ESTADO.md` y `CAMBIOS.md` se repite con las órdenes de abajo.

## Requisitos

- Go ≥ 1.26.11 (el `go.mod` exige `go 1.26.11`)
- PostgreSQL 15+ (opcional; sin él los tests que lo requieren hacen `t.Skip`)
- Docker con plugin `compose` v2 (opcional; sin él los tests de compose hacen `t.Skip`)

## Órdenes reproducibles

### Compilar

```bash
export PATH="$HOME/.local/go/go/bin:$PATH"   # o el go ≥ 1.26 de tu sistema
cd artex-mejora
go build ./...
```

### Verificar (vet)

```bash
go vet ./...
```

### Test completo

```bash
go test -count=1 ./...
```

Esperado: **39/39 paquetes OK**, sin `FAIL`.
Los tests que requieren PostgreSQL (sin `ARTEX_PG_DSN`) hacen `t.Skip`.
Los tests que requieren `docker compose` (sin plugin v2) hacen `t.Skip`.

### Tests específicos por paso

```bash
# Paso 3: proveedor llama.cpp / Ollama (10 tests)
go test -count=1 -run 'TestLlamaCpp' -v ./agent/

# Paso 4: near-duplicate (pura, sin PG)
go test -count=1 -run 'TestFindingFingerprintNearDuplicateDistinctness' -v ./agent/

# Paso 4: evidence gate (requiere PG; sin él → SKIP)
ARTEX_PG_DSN='postgres://user:pass@localhost:5432/artex' \
  go test -count=1 -run 'TestVerifiedFinding' -v ./server/

# Paso 5: seguridad del agente (9 tests, sin PG, sin red)
go test -count=1 -run 'TestSecurity' -v ./agent/
```

### Generar el patch

```bash
# Cambios en ficheros existentes
git diff HEAD > patch-docker-compose-skip.patch

# Ficheros nuevos (untracked)
git diff --stat HEAD
git status --short
```

## Ficheros de entrega

| Fichero | Descripción |
| --- | --- |
| `ARQUITECTURA.md` | Mapa del código: paquetes, roles, herramientas, flujo de un finding |
| `ESTADO.md` | Estado de compilación y tests por paso, con resultados |
| `CAMBIOS.md` | Resumen de cada mejora, fichero y test |
| `README-ARTIX-MEJORA.md` | Este fichero: órdenes reproducibles |
