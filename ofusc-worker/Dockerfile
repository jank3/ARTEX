# ofusc-worker:thm — ARTEX worker con herramientas de pentest,
# hereda de ofusc-sandbox:py312 (Python 3.12 + curl + ca-certificates).
#
# El tráfico del agente sale por ARTEX egress proxy → ofusc-proxy → Tor → Internet.
# No necesita Tor instalado: solo HTTP_PROXY apunta al proxy del host.
#
# Build (desde la carpeta artex-mejora/):
#   docker build -f ofusc-worker/Dockerfile -t ofusc-worker:thm .
#
# ARTEX expects (Dockerfile.worker):
#   uid/gid 10001 (user "exec")
#   /workspace  (RW, mounted by runner)
#   /home/exec  (HOME)
#   /mnt/extra  (read-only extra binds)
#   /usr/local/bin/artex-exec-wrap  (init + exec wrapper)
#   /usr/local/bin/nmap             (artex-nmap: task-proxy connect scan)
#   /usr/local/bin/ffuf             (fuzzing)
#   /opt/wordlists/                 (ffuf wordlists)
#   /app/skills/                    (agent skills)
#   /usr/local/lib/artex-pycache/   (PYTHONPYCACHEPREFIX)

# ---- build stage: artex-exec-wrap + artex-nmap + ffuf ----
FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm AS wrap-build
WORKDIR /src
ARG TARGETOS=linux
ARG TARGETARCH
ARG FFUF_VERSION=v2.3.0
ARG FFUF_SHA256_AMD64=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
ARG FFUF_SHA256_ARM64=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8

RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) FFUF_ARCH=amd64; FFUF_SUM="$FFUF_SHA256_AMD64" ;; \
      arm64) FFUF_ARCH=arm64; FFUF_SUM="$FFUF_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out /tmp/ffuf/x; \
    asset="ffuf_${FFUF_VERSION#v}_linux_${FFUF_ARCH}.tar.gz"; \
    curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 \
      "https://github.com/ffuf/ffuf/releases/download/${FFUF_VERSION}/${asset}" \
      -o "/tmp/ffuf/${asset}"; \
    got="$(sha256sum "/tmp/ffuf/${asset}" | cut -d' ' -f1)"; \
    if [ "$FFUF_SUM" != "$got" ]; then \
      echo "checksum mismatch for ffuf: want ${FFUF_SUM} got ${got}" >&2; exit 1; \
    fi; \
    tar -xzf "/tmp/ffuf/${asset}" -C /tmp/ffuf/x; \
    find /tmp/ffuf/x -type f -name ffuf -exec install -m 0755 {} /out/ffuf \; ; \
    rm -rf /tmp/ffuf

COPY go.mod go.sum ./
COPY sandbox/ ./sandbox/
COPY internal/managementnet/ ./internal/managementnet/
COPY android/ ./android/
COPY cmd/artex-exec-wrap/ ./cmd/artex-exec-wrap/
COPY cmd/artex-nmap/ ./cmd/artex-nmap/

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
      go build -trimpath -ldflags="-s -w" -o /out/artex-exec-wrap ./cmd/artex-exec-wrap \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
      go build -trimpath -ldflags="-s -w" -o /out/artex-nmap ./cmd/artex-nmap

# ---- runtime stage: hereda de ofusc-sandbox:py312 ----
FROM ofusc-sandbox:py312

ARG TARGETARCH

# Herramientas de pentest para TryHackMe.
# ofusc-sandbox:py312 es python:3.12-slim (Debian trixie), sin gcc.
# Instalo build-essential temporalmente para los paquetes que necesitan C,
# luego lo limpio.
RUN set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential \
      bash nmap ca-certificates wget dnsutils netcat-openbsd \
      iputils-ping inetutils-telnet whois jq unzip xz-utils \
      openssh-client sshpass ssh-audit \
      hydra hashcat john ncrack \
      python3-dev \
      git perl vim ripgrep \
      procps tmux; \
    rm -rf /var/lib/apt/lists/*

# Python pentest packages via pip (más fiable que python3-* en trixie)
RUN pip install --no-cache-dir \
      impacket \
      paramiko \
      scapy \
      requests \
      beautifulsoup4 \
      lxml \
      pyyaml \
      python-dateutil \
      pycurl

# Limpiamos build-essential (dejamos libgcc-13-dev para runtime)
RUN apt-get purge -y --auto-remove build-essential python3-dev \
 && rm -rf /var/lib/apt/lists/* /usr/share/man

# Usuario exec (uid/gid 10001) — ARTEX lo requiere
RUN groupadd -g 10001 exec \
 && useradd -u 10001 -g 10001 -d /home/exec -m -s /bin/bash exec \
 && mkdir -p /workspace /mnt/extra \
 && chown -R 10001:10001 /workspace /home/exec \
 && chown 0:0 /mnt/extra && chmod 0755 /mnt/extra

# PYTHONPYCACHEPREFIX — ARTEX lo setea en el env del contenedor;
# el directorio debe existir para que Python no falle al import.
RUN mkdir -p /usr/local/lib/artex-pycache

# Binarios de ARTEX (build cross-compilado desde wrap-build)
COPY --from=wrap-build /out/artex-exec-wrap /usr/local/bin/artex-exec-wrap
COPY --from=wrap-build /out/artex-nmap /usr/local/bin/nmap
COPY --from=wrap-build /out/ffuf /usr/local/bin/ffuf
RUN chmod 0755 /usr/local/bin/artex-exec-wrap /usr/local/bin/nmap /usr/local/bin/ffuf

# Wordlists de ffuf (curated, offline-first)
COPY wordlists/ /opt/wordlists/
RUN chmod -R a+rX /opt/wordlists

# Skills del agente (resueltas por ${SKILL_DIR})
COPY skills/ /app/skills/
RUN chmod -R a+rX /app/skills

USER 10001:10001
WORKDIR /workspace
ENV HOME=/home/exec \
    LANG=C.UTF-8 \
    TERM=xterm \
    WORDLISTS_DIR=/opt/wordlists \
    FFUF_WORDLISTS_DIR=/opt/wordlists

CMD ["sleep", "infinity"]
