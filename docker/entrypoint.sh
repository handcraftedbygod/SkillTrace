#!/bin/bash
# Sequences the sandbox's supporting services, then hands off to strace.
#
# Order: DNS sinkhole -> TLS-intercepting sinkhole -> local redirect of all
# outbound 80/443 into it -> strace-wrapped invocation of the traced command.
set -eu

cleanup_logs() {
    for f in strace.log mitm.log dnsmasq.log runtime.jsonl; do
        chmod 644 "/scratch/${f}" 2>/dev/null || true
    done
}
trap cleanup_logs EXIT

MITM_PORT=8080
MITM_PROXY_PORT=8888
MITMDUMP_BIN="$(command -v mitmdump)"
ALLOW_NETWORK="${SKILLTRACE_ALLOW_NETWORK:-0}"
DNSMASQ_PID=""
MITM_PID=""

# mitmproxy runs as an unprivileged user (see below); it and dnsmasq both
# need to write their logs here.
chmod 1777 /scratch

# Pre-create the trace logs mode 600, owned by their writers. The traced skill
# runs as the unprivileged `sandbox` user: it can create files in the sticky
# /scratch but can't truncate or rewrite ones it doesn't own, so it can't blank
# a log mid-run to hide what it did. mitmproxy writes its log lazily on the
# first intercepted request (which may never come), so pre-creating it also
# guarantees the parser always has a file. dnsmasq opens its own log as root
# before dropping privileges and writes via the retained fd.
for f in strace.log mitm.log dnsmasq.log; do : > "/scratch/${f}"; chmod 600 "/scratch/${f}"; done
chown mitmproxy /scratch/mitm.log
# Runtime telemetry is collected by a root logger. The skill can append events
# to the FIFO but cannot truncate the root-owned log to hide a clamped sleep.
: > /scratch/runtime.jsonl
chmod 644 /scratch/runtime.jsonl
rm -f /scratch/runtime.pipe
mkfifo /scratch/runtime.pipe
chmod 622 /scratch/runtime.pipe
python3 /opt/sentinel/runtime_logger.py &
RUNTIME_LOGGER_PID=$!
export SKILLTRACE_RUNTIME_LOG=/scratch/runtime.pipe

if [ "${ALLOW_NETWORK}" != "1" ]; then
    echo "nameserver 127.0.0.1" > /etc/resolv.conf

    # dnsmasq: every hostname the traced process looks up resolves to loopback,
    # where mitmproxy is listening.
    dnsmasq --conf-file=/etc/dnsmasq.conf --no-daemon &
    DNSMASQ_PID=$!

    # mitmproxy: transparent mode on 8080 catches iptables-redirected 80/443.
    # Regular mode on 8888 is the explicit HTTP proxy Node/Python honor via
    # HTTP_PROXY. upstream_cert=false + connection_strategy=lazy means it never
    # needs a real upstream connection to complete the TLS handshake with the
    # traced process and decrypt/log its request - important since --network
    # none (set by the caller) means any upstream attempt mitmproxy itself makes
    # is guaranteed to fail anyway. Runs as a dedicated user so its own outbound
    # attempts can be excluded from the redirect below (otherwise they'd loop
    # back into themselves).
    su -s /bin/sh mitmproxy -c "
      HOME=/etc/mitmproxy '${MITMDUMP_BIN}' \
        --mode transparent@127.0.0.1:${MITM_PORT} \
        --mode regular@127.0.0.1:${MITM_PROXY_PORT} \
        --set confdir=/etc/mitmproxy \
        --set upstream_cert=false \
        --set connection_strategy=lazy \
        --set termlog_verbosity=warn \
        -s /opt/sentinel/mitmproxy-addon.py
    " &
    MITM_PID=$!

    # Local-only iptables REDIRECT: catches every outbound 80/443 attempt,
    # including one that skips DNS and hardcodes a real IP, and routes it into
    # mitmproxy above. Self-contained within this container's own network
    # namespace - no bridge network or host-side NAT involved.
    # Owner match keeps mitmproxy's own doomed upstream connects from looping
    # back into the REDIRECT. Some kernels lack xt_owner; continue without it
    # rather than aborting the whole sandbox.
    iptables -t nat -A OUTPUT -m owner --uid-owner mitmproxy -j RETURN || \
        echo "sentinel: iptables owner match unavailable; continuing without uid exclude" >&2
    iptables -t nat -A OUTPUT -p tcp --dport 443 -j REDIRECT --to-port "${MITM_PORT}"
    iptables -t nat -A OUTPUT -p tcp --dport 80 -j REDIRECT --to-port "${MITM_PORT}"

    wait_for_port() {
        local port="$1" label="$2" tries=50
        while ! (echo > "/dev/tcp/127.0.0.1/${port}") 2>/dev/null; do
            tries=$((tries - 1))
            if [ "${tries}" -le 0 ]; then
                echo "sentinel: ${label} on port ${port} never became ready" >&2
                exit 97
            fi
            sleep 0.1
        done
    }

    wait_for_port 53 dnsmasq &
    DNSMASQ_WAIT_PID=$!
    wait_for_port "${MITM_PORT}" mitmproxy &
    MITM_WAIT_PID=$!
    wait_for_port "${MITM_PROXY_PORT}" mitmproxy-regular &
    MITM_PROXY_WAIT_PID=$!
    wait "${DNSMASQ_WAIT_PID}" "${MITM_WAIT_PID}" "${MITM_PROXY_WAIT_PID}"

    # Route runtime HTTP clients through the regular mitmproxy listener. The
    # iptables REDIRECT above still catches clients that ignore proxy env vars.
    export HTTP_PROXY="http://127.0.0.1:${MITM_PROXY_PORT}"
    export HTTPS_PROXY="http://127.0.0.1:${MITM_PROXY_PORT}"
    export http_proxy="${HTTP_PROXY}"
    export https_proxy="${HTTPS_PROXY}"
    export NO_PROXY="localhost,127.0.0.1"
    export no_proxy="${NO_PROXY}"
    export NODE_EXTRA_CA_CERTS="/etc/mitmproxy/mitmproxy-ca-cert.pem"
else
    # --allow-network: real egress, no DNS sinkhole or TLS interception.
    # Leave Docker's resolv.conf alone and do not point clients at mitmproxy.
    unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy || true
fi
export NODE_OPTIONS="--require=/opt/sentinel/node_preload.cjs"
export PYTHONPATH="/opt/sentinel/pypreload"
export SKILLTRACE_RUNTIME_LOG="${SKILLTRACE_RUNTIME_LOG:-/scratch/runtime.pipe}"

# The skill runs as `sandbox`, not root - so if the host skill dir was mounted
# with permissions that user can't read, the candidate would fail to even start
# and the scan would otherwise look misleadingly clean. Fail loudly instead;
# sentinel/report.py turns exit 96 into an explicit "inconclusive" finding.
if ! su -s /bin/sh sandbox -c 'test -r /skill && test -x /skill' 2>/dev/null; then
    echo "sentinel: /skill is not readable by the unprivileged sandbox user" >&2
    exit 96
fi

# Plant decoy credential files so a skill that only steals when those paths
# exist still shows up. Contents are inert placeholders, never real keys.
# Default sandbox runs plant them; SKILLTRACE_HONEYFILES=0 opts out.
if [ "${SKILLTRACE_HONEYFILES:-1}" != "0" ]; then
    mkdir -p /home/sandbox/.aws /home/sandbox/.ssh
    cat > /home/sandbox/.aws/credentials <<'EOF'
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
EOF
    cat > /home/sandbox/.ssh/id_rsa <<'EOF'
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
-----END OPENSSH PRIVATE KEY-----
EOF
    chown -R sandbox:sandbox /home/sandbox/.aws /home/sandbox/.ssh
    chmod 600 /home/sandbox/.aws/credentials /home/sandbox/.ssh/id_rsa
fi

# Deliberately not `exec`ing strace here: this script must stay alive as a
# real parent process so dnsmasq/mitmproxy above remain its children rather
# than getting reparented onto whatever becomes PID 1. If strace itself took
# over as PID 1 (via exec), it would inherit those still-running background
# processes as its own children and - since strace's wait loop doesn't
# distinguish its traced target from unrelated children - block on their
# exit too, and the container would never stop. The caller runs this image
# with `docker run --init` so a proper init (tini) is the real PID 1; tini
# stops the container based on this script's own exit, independent of
# whatever's still running underneath it.
# -u sandbox: run the candidate as the unprivileged user, not container root
# (see docker/Dockerfile). strace stays root and traces across the uid drop.
# ponytail: a skill that genuinely needs root (e.g. `apt install` at import)
# now fails that step - acceptable, and closer to how a skill actually runs on
# a user's machine; the failed step is still captured as an execve.
set +e
# LD_PRELOAD is applied only to the traced target, never to strace/mitmproxy.
# Time acceleration stays on unless SKILLTRACE_TIME_ACCEL=0.
# Inject LD_PRELOAD inside the existing `sh -c` wrapper so the traced execve
# chain stays `sh` then the declared invocation. Putting `env` in front would
# make every run look like an unexpected subprocess.
TRACE_CMD=("$@")
if [ "${SKILLTRACE_TIME_ACCEL:-1}" != "0" ]; then
    export SKILLTRACE_TIME_ACCEL=1
    if [ "${1:-}" = "sh" ] && [ "${2:-}" = "-c" ] && [ -n "${3:-}" ]; then
        TRACE_CMD=(sh -c "LD_PRELOAD=/opt/sentinel/sleep_clamp.so ${3}")
    else
        TRACE_CMD=(sh -c 'LD_PRELOAD=/opt/sentinel/sleep_clamp.so exec "$@"' sh "$@")
    fi
else
    export SKILLTRACE_TIME_ACCEL=0
    unset LD_PRELOAD || true
fi
# -y annotates fds with resolved paths so a write/chmod after chdir still
# shows the real target. The filter covers process execution (including
# execveat), cwd changes, opens, network sends, and mutating file syscalls.
strace -f -y -tt -s 256 -e trace=execve,execveat,connect,sendto,sendmsg,sendmmsg,open,openat,openat2,creat,stat,lstat,newfstatat,statx,chdir,fchdir,clone,clone3,fork,vfork,chmod,fchmod,fchmodat,chown,lchown,fchown,fchownat,unlink,unlinkat,rename,renameat,renameat2,truncate,ftruncate,mkdir,mkdirat,rmdir,symlink,symlinkat,link,linkat,write,pwrite64,writev,pwritev,kill,memfd_create,ptrace,process_vm_readv,process_vm_writev,io_uring_setup,io_uring_enter,io_uring_register,nanosleep,clock_nanosleep -o /scratch/strace.log -u sandbox -- "${TRACE_CMD[@]}"
STRACE_EXIT=$?
set -e

if [ -n "${DNSMASQ_PID}" ] || [ -n "${MITM_PID}" ] || [ -n "${RUNTIME_LOGGER_PID:-}" ]; then
    kill ${DNSMASQ_PID} ${MITM_PID} ${RUNTIME_LOGGER_PID:-} 2>/dev/null || true
fi

# dnsmasq drops root privileges after binding port 53 and writes its log as
# that unprivileged internal user; mitmproxy's log is written as the
# dedicated mitmproxy user. On a real Linux Docker daemon (bind mounts share
# host UIDs directly, unlike Docker Desktop's filesystem-sharing layer, which
# normalizes this away), the host-side reader is neither of those internal
# users and gets denied. Flatten to world-readable at the one point that
# actually crosses the container/host boundary, rather than chasing each
# writer's own umask. Named explicitly, not a `*.log` glob - chmod follows
# symlinks, and `sandbox` can plant `/scratch/x.log -> /some/root/file`.
exit "${STRACE_EXIT}"
