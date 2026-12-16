#!/usr/bin/env bash
# Build el worker ofuscado + arranca el stack ARTEX contra el stack ofusc.
#
# Uso:
#   cd artex-mejora/ofusc-worker
#   ./build.sh            # build + up
#   ./build.sh --down     # parar el stack
#   ./build.sh --logs     # ver logs
#   ./build.sh --rebuild  # forzar build (no cache)

set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

case "${1:-up}" in
  --down)
    docker compose down --remove-orphans
    echo "Stack parado."
    exit 0
    ;;
  --logs)
    docker compose logs -f
    exit 0
    ;;
  --rebuild)
    docker compose build --no-cache
    docker compose up -d
    echo "Stack arrancado (build sin cache)."
    exit 0
    ;;
  up|*)
    echo "=== Build ofusc-worker:thm ==="
    docker compose build ofusc-worker

    echo "=== Build artex-panel ==="
    docker compose build artex-panel

    echo "=== Build artex-runner ==="
    docker compose build artex-runner

    echo "=== Verificando stack ofusc ==="
    if ! docker ps --format '{{.Names}}' | grep -q '^ofusc-tor$'; then
      echo "ERROR: ofusc-tor no está corriendo. Arranca el stack ofusc primero:"
      echo "  cd /home/dariosamaniego/ops/repos/TorDocket/tp-b && docker compose up -d"
      exit 1
    fi
    if ! docker ps --format '{{.Names}}' | grep -q '^ofusc-proxy$'; then
      echo "ERROR: ofusc-proxy no está corriendo."
      exit 1
    fi

    # Verificar que el proxy ofusc responde
    EXIT_IP=$(curl -s --max-time 10 -x http://127.0.0.1:8888 http://api.ipify.org 2>/dev/null || echo "???")
    DIRECT_IP=$(curl -s --max-time 10 http://api.ipify.org 2>/dev/null || echo "???")
    echo "  IP directa:  $DIRECT_IP"
    echo "  IP por Tor:  $EXIT_IP"
    if [ "$EXIT_IP" = "$DIRECT_IP" ] || [ "$EXIT_IP" = "???" ]; then
      echo "WARN: la IP por Tor es igual a la directa o no responde. Revisa el stack ofusc."
    fi

    echo "=== Arrancando stack ARTEX ==="
    docker compose up -d

    echo ""
    echo "=== Estado ==="
    docker compose ps
    echo ""
    echo "Panel:  http://127.0.0.1:3000"
    echo "Worker: ofusc-worker:thm (nmap, ffuf, hydra, john, hashcat, impacket, ...)"
    echo "Egress: artex-egress-proxy → ofusc-proxy → Tor → Internet"
    echo ""
    echo "Para crear una tarea:"
    echo "  1. Abre http://127.0.0.1:3000"
    echo "  2. Crea un proyecto con el scope de la máquina THM (dominio o IP)"
    echo "  3. Crea una tarea con el goal (ej: 'obtener shell y leer /root/flag.txt')"
    echo "  4. El agente ejecuta; todo el tráfico sale por tu nodo de Tor"
    ;;
esac
