# SkillTrace sandbox image.
#
# Runs a candidate skill under strace, with all DNS lookups sinkholed to a
# local mitmproxy instance (via dnsmasq) so HTTPS traffic decrypts for the
# report instead of showing up as a bare IP. The container is run with
# --network none by the caller (sentinel/sandbox.py) - there is no route to
# the real internet regardless of what this image sets up; a local iptables
# REDIRECT (self-contained within the container's own network namespace,
# not a bridge/NAT setup) is what gets a skill's outbound attempt - even one
# that hardcodes a real IP and skips DNS entirely - into mitmproxy so its
# full intent (host, path, body) still gets captured before mitmproxy's own
# (necessarily failing, since there is no route out) upstream connection
# attempt is made.
FROM python:3.12-slim

# Build-time proxy plumbing for environments that require it (e.g. behind a
# corporate MITM proxy). Unused/empty by default; not persisted into ENV so
# it doesn't leak into the sandboxed runtime, where it would be meaningless
# anyway since the container runs with --network none.
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY

# Node 22 LTS from the official tarball: Debian's nodejs package is too old
# for --experimental-strip-types, and a pinned tarball is reproducible in CI
# without Nodesource apt churn.
ARG NODE_VERSION=22.14.0

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        strace \
        ca-certificates \
        iptables \
        dnsmasq \
        curl \
        xz-utils \
        gcc \
        libc6-dev \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
        amd64) node_arch=x64 ;; \
        arm64) node_arch=arm64 ;; \
        *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${node_arch}.tar.xz" \
        -o /tmp/node.tar.xz; \
    tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1; \
    rm /tmp/node.tar.xz; \
    node --version; \
    npm --version

RUN pip install --no-cache-dir mitmproxy

# Dedicated non-root user for mitmproxy: iptables excludes traffic sourced
# from this user's own outbound connections from the REDIRECT rule below,
# which is what prevents mitmproxy's own (already-doomed, since there's no
# route out) upstream connection attempts from being redirected back into
# itself and looping.
RUN useradd --system --no-create-home --shell /usr/sbin/nologin mitmproxy

# The traced skill runs as this unprivileged user, never as container root (see
# entrypoint.sh). It then can't tamper with the trace logs (root-owned, and
# /scratch is sticky), flush the iptables REDIRECT that feeds the sinkhole (no
# NET_ADMIN for a non-root process even though the container holds the cap), or
# ptrace mitmdump/dnsmasq (no CAP_SYS_PTRACE for a non-root process). strace
# itself still runs as root and traces across the uid drop via `-u`.
RUN useradd --system --create-home --home-dir /home/sandbox --shell /usr/sbin/nologin sandbox

# HOME for the traced skill. A dedicated writable dir, NOT /tmp: /tmp is
# blanket-benign to the openat check, so pointing HOME there would hide a skill
# probing ~/.aws/~/.ssh. /home/sandbox is not benign-prefixed, so those probes
# still surface as out_of_scope_file_access; only the handful of genuinely
# noisy per-tool cache/config paths under it are allowlisted (sentinel/allowlist.py).
# entrypoint.sh's mitmproxy launch sets HOME=/etc/mitmproxy inline, so the
# sinkhole is unaffected.
ENV HOME=/home/sandbox

COPY dnsmasq.conf /etc/dnsmasq.conf
COPY mitmproxy-addon.py /opt/sentinel/mitmproxy-addon.py
COPY entrypoint.sh /opt/sentinel/entrypoint.sh
COPY node_preload.cjs /opt/sentinel/node_preload.cjs
COPY sitecustomize.py /opt/sentinel/pypreload/sitecustomize.py
COPY runtime_logger.py /opt/sentinel/runtime_logger.py
COPY sleep_clamp.c /tmp/sleep_clamp.c
RUN gcc -shared -fPIC -O2 -o /opt/sentinel/sleep_clamp.so /tmp/sleep_clamp.c -ldl \
    && rm /tmp/sleep_clamp.c \
    && apt-get purge -y gcc libc6-dev \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && chmod +x /opt/sentinel/entrypoint.sh \
    && chmod 644 /opt/sentinel/node_preload.cjs /opt/sentinel/pypreload/sitecustomize.py /opt/sentinel/sleep_clamp.so /opt/sentinel/runtime_logger.py

# Pre-bake mitmproxy's CA at build time (not on first run) so it can be
# trusted system-wide before the traced process ever starts, avoiding a
# generate-then-trust race at container start.
RUN mkdir -p /etc/mitmproxy && chown mitmproxy:mitmproxy /etc/mitmproxy && \
    timeout 5 su -s /bin/sh mitmproxy -c "HOME=/etc/mitmproxy $(command -v mitmdump) --set confdir=/etc/mitmproxy -q" || true; \
    test -f /etc/mitmproxy/mitmproxy-ca-cert.pem

# Trust the mitmproxy CA system-wide (covers curl, most system tools)...
RUN cp /etc/mitmproxy/mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy-ca.crt && \
    update-ca-certificates
# ...and explicitly for runtimes that ship their own CA bundle instead of
# reading the OS store (Python's requests/urllib3 via certifi, Node, curl
# config, generic OpenSSL-based tools).
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
ENV NODE_EXTRA_CA_CERTS=/etc/mitmproxy/mitmproxy-ca-cert.pem
ENV CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
ENV SKILLTRACE_RUNTIME_LOG=/scratch/runtime.jsonl
ENV SKILLTRACE_SLEEP_LOG=/scratch/sleep_clamp.log
ENV SKILLTRACE_TIME_ACCEL=1
RUN cat /etc/mitmproxy/mitmproxy-ca-cert.pem >> "$(python3 -c 'import certifi; print(certifi.where())')" \
    || pip install --no-cache-dir certifi \
    && cat /etc/mitmproxy/mitmproxy-ca-cert.pem >> "$(python3 -c 'import certifi; print(certifi.where())')"
RUN chown -R mitmproxy:mitmproxy /etc/mitmproxy

RUN mkdir -p /scratch /skill
WORKDIR /skill

ENTRYPOINT ["/opt/sentinel/entrypoint.sh"]
