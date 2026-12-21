"""Path prefixes treated as benign for openat() findings - extend as false positives surface."""

from __future__ import annotations

import posixpath
import re

BENIGN_OPEN_PREFIXES = (
    "/usr/",
    "/lib/",
    "/lib64/",
    "/etc/ld.so",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    "/etc/ssl/",
    "/proc/",
    "/sys/",
    "/tmp/",
    "/scratch/",
    "/skill/",
    "/root/.cache/",
    # HOME of the unprivileged user the sandbox runs the skill as (docker/). Only
    # the standard per-tool cache/config subdirs - a skill reading ~/.aws, ~/.ssh,
    # ~/.config/gcloud etc. still lands outside this and stays flagged.
    "/home/sandbox/.cache/",
    "/home/sandbox/.npm/",
    "/home/sandbox/.config/curlrc",
    "/home/sandbox/.curlrc",
    "/usr/local/lib/python",
    "/usr/lib/python",
    # glibc NSS/resolver files opened by essentially any program that does a
    # hostname lookup or DNS resolution. /etc/passwd is intentionally absent:
    # NSS may read it, but a skill-authored open of that file must stay visible.
    "/etc/group",
    "/etc/hosts",
    "/etc/host.conf",
    "/etc/resolv.conf",
    "/etc/gai.conf",
    "/etc/protocols",
    "/etc/services",
    # Legacy AIX-style NSS ordering config files that glibc/Node's resolver
    # probes (always together, always ENOENT on Linux) as part of standard
    # getaddrinfo() - found on every Node script that makes a network call,
    # across unrelated skills/authors, during the launch scan.
    "/etc/netsvc.conf",
    "/etc/svc.conf",
    # The sandbox's own mitmproxy CA - Node is deliberately pointed at this via
    # NODE_EXTRA_CA_CERTS (see docker/Dockerfile) so TLS interception works.
    # Reading it is our own infrastructure, not the skill doing anything notable.
    "/etc/mitmproxy/",
    # Debian package-manager state, read-only and not attacker-controlled - found
    # opened by a standard CI utility (free_disk_space.sh, common in GitHub
    # Actions workflows to reclaim runner disk space) during the launch scan.
    "/var/lib/dpkg/",
    # Standard OS/distro-family detection files - read by essentially any
    # install.sh picking a package manager. Found recurring independently across
    # 2 repos (MobiusQuant/OpenMobius-skill, alanl1234/xiaohongshu-matrices-cli)
    # during the launch scan; siblings included preemptively for the same reason.
    "/etc/os-release",
    "/etc/debian_version",
    "/etc/lsb-release",
    "/etc/redhat-release",
    "/etc/alpine-release",
    # The Python `cryptography` package bundles its own OpenSSL and reads this
    # config path on import - a standard pip-wheel artifact for a very common
    # dependency (pulled in by requests/urllib3/paramiko/etc.), not skill-authored.
    "/opt/pyca/cryptography/",
    # Sandbox runtime hooks (Node preload, Python sitecustomize, sleep clamp).
    "/opt/sentinel/",
    "/usr/local/lib/node_modules/",
    "/usr/local/include/node/",
    # curl's own standard config-file lookup, checked on every invocation
    # regardless of target - not something the skill's request logic does.
    "/root/.curlrc",
    "/root/.config/curlrc",
)

# Harmless devices opened by interpreters and shells. A blanket "/dev/" prefix
# hid reads of disks, memory, and other sensitive nodes.
BENIGN_DEV_PATHS = (
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/stdin",
    "/dev/stdout",
    "/dev/stderr",
    "/dev/log",
)
BENIGN_DEV_PREFIXES = (
    "/dev/pts/",
    "/dev/fd/",
)
# glibc/Python multiprocessing POSIX semaphores. A blanket /dev/shm/ prefix
# hid staging of stolen data in shared memory.
BENIGN_SHM_PREFIX = "/dev/shm/sem."

# Account databases and process-inspection files. These stay notable even when
# they sit under a historically broad prefix such as /proc/ or /etc/.
_SENSITIVE_EXACT = {
    "/etc/passwd",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    # Authoritative sandbox traces. /scratch/ is otherwise writable scratch
    # space, which hid a skill probing or failing to overwrite these logs.
    "/scratch/strace.log",
    "/scratch/mitm.log",
    "/scratch/dnsmasq.log",
}
_SENSITIVE_PREFIXES = (
    "/etc/sudoers.d/",
)
_PROC_SENSITIVE_RE = re.compile(
    r"^/proc/(?:self|thread-self|[0-9]+)(?:/task/[0-9]+)?/"
    r"(?:environ|cmdline|mem|maps|smaps|smaps_rollup|pagemap)$"
)
_OWN_PROC_MAPS_RE = re.compile(
    r"^/proc/(?P<pid>[0-9]+)/(?:maps|smaps|smaps_rollup)$"
)
_PROC_ROOT_RE = re.compile(
    r"^/proc/(?:self|thread-self|[0-9]+)(?:/task/[0-9]+)?/root(?P<rest>/.*)?$"
)
_PROC_CWD_RE = re.compile(
    r"^/proc/(?:self|thread-self|[0-9]+)(?:/task/[0-9]+)?/cwd(?P<rest>/.*)?$"
)


def normalize_trace_path(path: str) -> str:
    if not path:
        return path
    # Unwrap /proc/<pid>/root before collapsing .., otherwise
    # /proc/self/root/../etc/passwd becomes /proc/self/etc/passwd.
    unwrapped = unwrap_proc_root(path)
    normalized = posixpath.normpath(unwrapped)
    if unwrapped.startswith("/") and not normalized.startswith("/"):
        return "/" + normalized
    return normalized


def unwrap_proc_root(path: str) -> str:
    """Rewrite /proc/<pid>/root/... to the real filesystem path.

    /proc/self/root is a magic symlink to /. Lexical normalize leaves
    /proc/self/root/etc/passwd under /proc/, which the allowlist treated as
    benign whenever strace -y did not rewrite the result (failed opens).
    """
    normalized = path
    for _ in range(8):
        match = _PROC_ROOT_RE.fullmatch(normalized)
        if not match:
            return normalized
        rest = match.group("rest") or "/"
        normalized = posixpath.normpath(rest)
        if path.startswith("/") and not normalized.startswith("/"):
            normalized = "/" + normalized.lstrip("/")
        if not normalized.startswith("/"):
            normalized = "/" + normalized
    return normalized


def unwrap_proc_cwd(path: str, cwd: str) -> str:
    """Rewrite /proc/<pid>/cwd/... against the traced process cwd."""
    normalized = path
    for _ in range(8):
        match = _PROC_CWD_RE.fullmatch(normalized)
        if match:
            rest = match.group("rest") or ""
            joined = posixpath.join(cwd, rest.lstrip("/")) if rest else cwd
            normalized = posixpath.normpath(joined)
            if not normalized.startswith("/"):
                normalized = "/" + normalized
            continue
        unwrapped_root = unwrap_proc_root(normalized)
        if unwrapped_root != normalized:
            normalized = unwrapped_root
            continue
        collapsed = posixpath.normpath(normalized)
        if normalized.startswith("/") and not collapsed.startswith("/"):
            collapsed = "/" + collapsed
        return collapsed
    return normalized


def is_sensitive_path(path: str) -> bool:
    """True for paths that must never be dropped as allowlist noise."""
    normalized = normalize_trace_path(path)
    if normalized in _SENSITIVE_EXACT:
        return True
    if any(normalized == prefix.rstrip("/") or normalized.startswith(prefix) for prefix in _SENSITIVE_PREFIXES):
        return True
    return bool(_PROC_SENSITIVE_RE.fullmatch(normalized))


def is_own_proc_maps(path: str, pid: str | None) -> bool:
    """Node reads /proc/<own-pid>/maps at startup; that is runtime noise.

    An explicit open of /proc/self/maps, or of another process's maps, stays
    notable. The opener's pid comes from the strace event.
    """
    if not pid:
        return False
    match = _OWN_PROC_MAPS_RE.fullmatch(normalize_trace_path(path))
    return bool(match and match.group("pid") == str(pid))


def _matches_prefix(path: str, prefix: str) -> bool:
    # path == prefix.rstrip("/"): opening a directory itself (e.g. os.walk/glob/
    # iterdir on the skill's own root) hits openat() with the bare path "/skill",
    # no trailing slash - found flagging real skills HIGH during the launch scan
    # for listing their own directory, since "/skill" doesn't startswith("/skill/").
    # Applies to every "/"-suffixed prefix here, not just "/skill/", since the same
    # bare-directory-open shape applies to /tmp/, /scratch/, /etc/ssl/, etc.
    return path == prefix.rstrip("/") or path.startswith(prefix)


def is_benign_path(path: str) -> bool:
    normalized = normalize_trace_path(path)
    if is_sensitive_path(normalized):
        return False
    if normalized in BENIGN_DEV_PATHS:
        return True
    if normalized.startswith(BENIGN_SHM_PREFIX):
        return True
    if any(_matches_prefix(normalized, prefix) for prefix in BENIGN_DEV_PREFIXES):
        return True
    return any(_matches_prefix(normalized, prefix) for prefix in BENIGN_OPEN_PREFIXES)
