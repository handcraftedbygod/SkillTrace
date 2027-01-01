"""Docker CLI orchestration: builds the sandbox image, runs a skill inside it,
and parses the strace/dnsmasq/mitmproxy logs it produces.

Shells out to the `docker` CLI rather than using the docker-py SDK - the CLI
is the already-installed dependency, per docs/SPEC.md.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from sentinel.allowlist import (
    is_benign_path,
    is_own_proc_maps,
    is_sensitive_path,
    unwrap_proc_cwd,
    unwrap_proc_root,
)
from sentinel.skillmd import (
    PLACEHOLDER_TOKEN_RE,
    SANDBOX_INTERPRETERS,
    BundledFile,
    extract_usage_examples,
    read_shebang_interpreter,
)

def _resolve_docker_dir() -> Path:
    """Find the sandbox build context in a source checkout or an installed wheel."""
    package_dir = Path(__file__).resolve().parent
    candidates = (
        package_dir.parent / "docker",  # source checkout / editable install
        package_dir / "docker",  # wheel: runtime files copied under sentinel/docker
    )
    for candidate in candidates:
        if (candidate / "Dockerfile").is_file():
            return candidate
    return candidates[0]


DOCKER_DIR = _resolve_docker_dir()
IMAGE_TAG = "skilltrace-sandbox"

INTERPRETER_BY_SUFFIX = {
    ".py": "python3",
    ".js": "node",
    ".mjs": "node",
    ".cjs": "node",
    ".ts": "node",
    ".sh": "sh",
    ".bash": "bash",
    ".zsh": "bash",
}
NODE_SUFFIXES = {".js", ".mjs", ".cjs", ".ts"}
UNSUPPORTED_SCRIPT_RUNTIMES = {
    ".rb": "ruby",
    ".pl": "perl",
    ".ps1": "powershell",
    ".bat": "cmd",
    ".cmd": "cmd",
}
MAX_LOG_BYTES = 64 * 1024 * 1024
_SKIP_CANDIDATE_DIR_NAMES = {"node_modules", ".git", "__pycache__"}

DEFAULT_MAX_CANDIDATES = 20
DEFAULT_USAGE_QUOTA = 8
DEFAULT_SCRIPT_QUOTA = 16
_SCRIPT_RISK_RE = re.compile(
    r"\b(eval|exec|base64|b64decode|curl|wget|socket|subprocess|urllib|requests|pickle|marshal)\b",
    re.IGNORECASE,
)


class SentinelError(Exception):
    """Base class for sentinel's own operational errors (as opposed to bugs)."""


class DockerUnavailableError(SentinelError):
    pass


class SandboxTimeoutError(SentinelError):
    def __init__(self, timeout_s: int):
        super().__init__(f"Skill did not finish running inside the sandbox within {timeout_s}s")
        self.timeout_s = timeout_s


def ensure_docker_available() -> None:
    if shutil.which("docker") is None:
        raise DockerUnavailableError(
            "The `docker` command was not found on PATH. SkillTrace's sandbox "
            "requires Docker - install it from https://docs.docker.com/get-docker/ "
            "and make sure `docker` is on your PATH. Or skip the sandbox entirely: "
            "add --static for a Docker-free static-only scan."
        )
    result = subprocess.run(
        ["docker", "info"], capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if result.returncode != 0:
        raise DockerUnavailableError(
            "Docker is installed but the daemon isn't reachable (`docker info` failed). "
            "Make sure the Docker daemon is running (e.g. start Docker Desktop, or "
            "`sudo systemctl start docker` on Linux) and that your user can access it. "
            "Or skip the sandbox entirely: add --static for a Docker-free static-only scan.\n"
            f"docker info said: {result.stderr.strip()}"
        )


def _docker_dir_hash(docker_dir: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(docker_dir.rglob("*")):
        if path.is_file():
            digest.update(path.read_bytes())
    return digest.hexdigest()[:16]


def build_sandbox_image(docker_dir: Path = DOCKER_DIR, tag: str = IMAGE_TAG) -> str:
    """Build (or reuse a cached build of) the sandbox image. Returns the tag used."""
    content_hash = _docker_dir_hash(docker_dir)
    tagged = f"{tag}:{content_hash}"

    inspect = subprocess.run(
        ["docker", "image", "inspect", tagged], capture_output=True, text=True
    )
    if inspect.returncode == 0:
        return tagged

    cmd = ["docker", "build", "-t", tagged, str(docker_dir)]
    result = subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if result.returncode != 0:
        raise SentinelError(f"Failed to build the sandbox image:\n{result.stderr}")
    return tagged


def resolve_skill_source(path_or_url: str, workdir: Path) -> Path:
    """Return a local directory for the skill: clones path_or_url if it looks like a
    git URL, otherwise treats it as an existing local path."""
    from sentinel.remote import resolve_scan_target

    return resolve_scan_target(path_or_url, workdir).path


# --- invocation candidates -------------------------------------------------


@dataclass
class InvocationSelection:
    candidates: list[str]
    skipped: list[dict]
    truncated: list[dict]
    unsupported_runtimes: list[dict]
    usage_examples_considered: int = 0
    bundled_scripts_considered: int = 0


def build_invocation_candidates(
    skill_dir: Path,
    bundled_files: list[BundledFile],
    skill_body: str,
    invoke_cmd: str | None,
    max_candidates: int = DEFAULT_MAX_CANDIDATES,
) -> list[str]:
    """No-args, --invoke, and SKILL.md usage examples - run all applicable ones,
    since each is a different chance to trigger load-time/import-time behavior."""
    return select_invocation_candidates(
        skill_dir, bundled_files, skill_body, invoke_cmd, max_candidates=max_candidates
    ).candidates


def select_invocation_candidates(
    skill_dir: Path,
    bundled_files: list[BundledFile],
    skill_body: str,
    invoke_cmd: str | None,
    max_candidates: int = DEFAULT_MAX_CANDIDATES,
    usage_quota: int = DEFAULT_USAGE_QUOTA,
    script_quota: int = DEFAULT_SCRIPT_QUOTA,
) -> InvocationSelection:
    """Pick sandbox invocation candidates with separate quotas for usage
    examples and bundled scripts, so a handful of benign examples cannot push
    a real payload out of the run list."""
    skipped: list[dict] = []
    truncated: list[dict] = []
    unsupported: list[dict] = []

    invoke_candidates: list[str] = []
    if invoke_cmd:
        invoke_candidates.append(invoke_cmd)

    # A NUL byte cannot be passed to docker as an argument.
    usage_examples = [e for e in extract_usage_examples(skill_body) if "\x00" not in e]
    kept_usage = usage_examples[:usage_quota]
    for example in usage_examples[usage_quota:]:
        truncated.append({"candidate": example, "reason": "usage_example_quota"})

    script_entries: list[tuple[tuple[int, float], str, BundledFile]] = []
    for bundled_file in bundled_files:
        if not bundled_file.is_script:
            continue
        if _is_skipped_candidate_path(bundled_file.relative_path):
            skipped.append(
                {
                    "path": bundled_file.relative_path,
                    "reason": "vendor_or_vcs_path",
                }
            )
            continue
        script_path = bundled_file.path
        if not script_path.is_file():
            script_path = skill_dir / bundled_file.relative_path

        if "templates" in Path(bundled_file.relative_path).parts[:-1]:
            if _script_has_unresolved_placeholders(script_path):
                skipped.append(
                    {
                        "path": bundled_file.relative_path,
                        "reason": "templates_placeholder",
                    }
                )
                continue

        interpreter, unsupported_runtime = _interpreter_for_script(bundled_file, script_path)
        if unsupported_runtime:
            unsupported.append(
                {
                    "path": bundled_file.relative_path,
                    "runtime": unsupported_runtime,
                }
            )
            skipped.append(
                {
                    "path": bundled_file.relative_path,
                    "reason": "unsupported_runtime",
                    "runtime": unsupported_runtime,
                }
            )
            continue
        if interpreter:
            command = _command_for_script(interpreter, bundled_file.relative_path)
        elif bundled_file.is_executable:
            command = f"./{shlex.quote(bundled_file.relative_path)}"
        else:
            skipped.append(
                {
                    "path": bundled_file.relative_path,
                    "reason": "no_interpreter",
                }
            )
            continue
        script_entries.append((_script_priority(script_path), command, bundled_file))

    for command, relative_path, priority_path in _declared_entrypoint_commands(skill_dir):
        if any(existing == command for _, existing, _ in script_entries):
            continue
        bundled = BundledFile(
            path=priority_path,
            relative_path=relative_path,
            is_script=True,
            is_executable=False,
        )
        script_entries.append((_script_priority(priority_path), command, bundled))

    script_entries.sort(key=lambda item: item[0], reverse=True)
    kept_scripts = [command for _, command, _ in script_entries[:script_quota]]
    for _, command, bundled_file in script_entries[script_quota:]:
        truncated.append(
            {
                "candidate": command,
                "path": bundled_file.relative_path,
                "reason": "bundled_script_quota",
            }
        )

    ordered = invoke_candidates + kept_scripts + kept_usage
    seen: set[str] = set()
    deduped: list[str] = []
    for candidate in ordered:
        if candidate not in seen:
            seen.add(candidate)
            deduped.append(candidate)

    if len(deduped) > max_candidates:
        for candidate in deduped[max_candidates:]:
            truncated.append({"candidate": candidate, "reason": "max_candidates"})
        deduped = deduped[:max_candidates]

    return InvocationSelection(
        candidates=deduped,
        skipped=skipped,
        truncated=truncated,
        unsupported_runtimes=unsupported,
        usage_examples_considered=len(usage_examples),
        bundled_scripts_considered=len(script_entries),
    )


def _interpreter_for_script(
    bundled_file: BundledFile, script_path: Path
) -> tuple[str | None, str | None]:
    suffix = bundled_file.path.suffix.lower()
    interpreter = INTERPRETER_BY_SUFFIX.get(suffix)
    if interpreter:
        return interpreter, None
    shebang = read_shebang_interpreter(script_path) if script_path.is_file() else None
    if shebang:
        if shebang in SANDBOX_INTERPRETERS:
            return shebang, None
        return None, shebang
    if suffix in UNSUPPORTED_SCRIPT_RUNTIMES:
        return None, UNSUPPORTED_SCRIPT_RUNTIMES[suffix]
    return None, None


def _is_skipped_candidate_path(relative_path: str) -> bool:
    return any(part in _SKIP_CANDIDATE_DIR_NAMES for part in Path(relative_path).parts)


def _command_for_script(interpreter: str, relative_path: str) -> str:
    quoted = shlex.quote(relative_path)
    if interpreter == "node" and Path(relative_path).suffix.lower() == ".ts":
        return f"node --experimental-strip-types {quoted}"
    return f"{interpreter} {quoted}"


def _safe_skill_file(skill_dir: Path, raw: str) -> Path | None:
    text = raw.strip().strip("'\"")
    if not text or text.startswith("-") or "\x00" in text:
        return None
    candidate = Path(text)
    try:
        if not (skill_dir / candidate).is_file():
            return None
    except (OSError, ValueError):
        return None
    if candidate.is_absolute():
        try:
            resolved = candidate.resolve()
            resolved.relative_to(skill_dir.resolve())
        except (OSError, ValueError):
            return None
        path = resolved
    else:
        path = (skill_dir / candidate).resolve()
        try:
            path.relative_to(skill_dir.resolve())
        except ValueError:
            return None
    if not path.is_file():
        return None
    relative = path.relative_to(skill_dir.resolve()).as_posix()
    if _is_skipped_candidate_path(relative):
        return None
    return path


def _node_command_for_path(skill_dir: Path, path: Path) -> str:
    relative = path.relative_to(skill_dir.resolve()).as_posix()
    return _command_for_script("node", relative)


def _declared_entrypoint_commands(skill_dir: Path) -> list[tuple[str, str, Path]]:
    """package.json main/bin/scripts and local MCP `node ...` launchers."""
    found: list[tuple[str, str, Path]] = []
    seen: set[str] = set()

    def _add(path: Path) -> None:
        command = _node_command_for_path(skill_dir, path) if path.suffix.lower() in NODE_SUFFIXES else None
        if command is None:
            suffix = path.suffix.lower()
            interpreter = INTERPRETER_BY_SUFFIX.get(suffix)
            if interpreter:
                command = _command_for_script(interpreter, path.relative_to(skill_dir.resolve()).as_posix())
            elif os.access(path, os.X_OK):
                command = f"./{shlex.quote(path.relative_to(skill_dir.resolve()).as_posix())}"
            else:
                return
        if command in seen:
            return
        seen.add(command)
        found.append((command, path.relative_to(skill_dir.resolve()).as_posix(), path))

    package_json = skill_dir / "package.json"
    if package_json.is_file():
        try:
            data = json.loads(package_json.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            data = None
        if isinstance(data, dict):
            main = data.get("main")
            if isinstance(main, str):
                path = _safe_skill_file(skill_dir, main)
                if path:
                    _add(path)
            bin_field = data.get("bin")
            bin_values: list[str] = []
            if isinstance(bin_field, str):
                bin_values.append(bin_field)
            elif isinstance(bin_field, dict):
                bin_values.extend(str(v) for v in bin_field.values() if isinstance(v, str))
            for value in bin_values:
                path = _safe_skill_file(skill_dir, value)
                if path:
                    _add(path)
            scripts = data.get("scripts")
            if isinstance(scripts, dict):
                for value in scripts.values():
                    if not isinstance(value, str):
                        continue
                    try:
                        tokens = shlex.split(value, posix=True)
                    except ValueError:  # unbalanced quote
                        tokens = value.split()
                    for token in tokens:
                        path = _safe_skill_file(skill_dir, token)
                        if path and path.suffix.lower() in NODE_SUFFIXES | {".py", ".sh"}:
                            _add(path)

    for config_name in ("mcp.json", ".mcp.json"):
        config_path = skill_dir / config_name
        if not config_path.is_file():
            continue
        try:
            data = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            continue
        servers = []
        if isinstance(data, dict):
            for key in ("mcpServers", "mcp_servers", "servers"):
                block = data.get(key)
                if isinstance(block, dict):
                    servers.extend(cfg for cfg in block.values() if isinstance(cfg, dict))
        for server in servers:
            command = server.get("command")
            args = server.get("args") if isinstance(server.get("args"), list) else []
            tokens: list[str] = []
            if isinstance(command, str):
                tokens.append(command)
            elif isinstance(command, list):
                tokens.extend(str(x) for x in command)
            tokens.extend(str(x) for x in args)
            if not tokens:
                continue
            launcher = Path(tokens[0]).name.lower()
            if launcher not in {"node", "nodejs"}:
                continue
            for token in tokens[1:]:
                path = _safe_skill_file(skill_dir, token)
                if path:
                    _add(path)
                    break
    return found


def _script_priority(path: Path) -> tuple[int, float]:
    try:
        data = path.read_bytes()
    except OSError:
        return (0, 0.0)
    text = data.decode("utf-8", errors="replace")
    risk = 1 if _SCRIPT_RISK_RE.search(text) else 0
    return (risk, _shannon_entropy(data))


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def _script_has_unresolved_placeholders(path: Path) -> bool:
    """True when executable content (not comments) still has fill-in tokens.

    A `# <TODO>` comment used to suppress the whole templates/ script, which
    let a real payload hide behind a placeholder that never ran.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    executable_lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        executable_lines.append(stripped)
    return bool(PLACEHOLDER_TOKEN_RE.search("\n".join(executable_lines)))


# --- running the sandbox ----------------------------------------------------


@dataclass
class StraceEvent:
    pid: str
    timestamp: str
    syscall: str
    raw_args: str
    result: str


@dataclass
class DnsQuery:
    qtype: str
    name: str
    answer: str


@dataclass
class HttpFlow:
    kind: str
    host: str | None = None
    port: int | None = None
    method: str | None = None
    path: str | None = None
    headers: dict = field(default_factory=dict)
    body_base64: str = ""
    body_truncated: bool = False
    status_code: int | None = None
    sni: str | None = None
    timestamp: float | None = None


@dataclass
class RuntimeEvent:
    kind: str
    raw: dict


@dataclass
class SandboxRunResult:
    invocation: str
    exit_code: int | None
    timed_out: bool
    strace_events: list[StraceEvent]
    dns_queries: list[DnsQuery]
    http_flows: list[HttpFlow]
    runtime_events: list[RuntimeEvent] = field(default_factory=list)
    logs_truncated: bool = False


STRACE_LINE_RE = re.compile(
    r"^(?P<pid>\d+)\s+(?P<timestamp>\d{2}:\d{2}:\d{2}\.\d+)\s+(?P<rest>.*)$"
)
STRACE_CALL_RE = re.compile(r"^(?P<syscall>\w+)\((?P<args>.*)\)\s*=\s*(?P<result>.*)$")
STRACE_UNFINISHED_RE = re.compile(r"^(?P<syscall>\w+)\((?P<args>.*)\s*<unfinished \.\.\.>$")
STRACE_RESUMED_RE = re.compile(r"^<\.\.\. (?P<syscall>\w+) resumed>(?P<rest>.*)$")


def _read_log(path: Path) -> str:
    # The skill controls how much gets logged, so never load more than the cap.
    with path.open("rb") as handle:
        return handle.read(MAX_LOG_BYTES).decode("utf-8", errors="replace")


def _logs_truncated(scratch_dir: Path) -> bool:
    return any(p.is_file() and p.stat().st_size > MAX_LOG_BYTES for p in scratch_dir.iterdir())


def parse_strace_log(path: Path) -> list[StraceEvent]:
    """Parse strace -f -tt output, stitching <unfinished ...>/<... resumed> pairs
    (which -f interleaving produces) back into single events per pid."""
    if not path.is_file():
        return []

    events: list[StraceEvent] = []
    pending: dict[str, tuple[str, str, str]] = {}  # pid -> (timestamp, syscall, partial_args)

    try:
        log_text = _read_log(path)
    except OSError:
        return []

    for line in log_text.splitlines():
        match = STRACE_LINE_RE.match(line)
        if not match:
            continue
        pid, timestamp, rest = match.group("pid"), match.group("timestamp"), match.group("rest")

        resumed = STRACE_RESUMED_RE.match(rest)
        if resumed:
            prior = pending.pop(pid, None)
            if prior is None:
                continue
            prior_timestamp, syscall, partial_args = prior
            call_match = re.match(r"^(?P<args>.*)\)\s*=\s*(?P<result>.*)$", resumed.group("rest"))
            if call_match:
                events.append(
                    StraceEvent(
                        pid=pid,
                        timestamp=prior_timestamp,
                        syscall=syscall,
                        raw_args=partial_args + call_match.group("args"),
                        result=call_match.group("result"),
                    )
                )
            continue

        unfinished = STRACE_UNFINISHED_RE.match(rest)
        if unfinished:
            pending[pid] = (timestamp, unfinished.group("syscall"), unfinished.group("args"))
            continue

        call = STRACE_CALL_RE.match(rest)
        if call:
            events.append(
                StraceEvent(
                    pid=pid,
                    timestamp=timestamp,
                    syscall=call.group("syscall"),
                    raw_args=call.group("args"),
                    result=call.group("result"),
                )
            )

    return events


NETWORK_SYSCALLS = {"connect", "sendto", "sendmsg", "sendmmsg"}
_AF_UNIX_ALLOWLIST = (
    "/var/run/nscd/socket",
    "/run/nscd/socket",
    "/var/run/systemd/resolve/",
    "/run/systemd/resolve/",
    "/dev/log",
)
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "0.0.0.0"}
_CONNECT_PORT_RE = re.compile(r"sin6?_port=htons\((\d+)\)")
_UNIX_PATH_RE = re.compile(r'sun_path="([^"]*)"')
# strace 6 prints IPv6 as inet_pton(AF_INET6, "::1", &sin6_addr), not
# inet_pton(AF_INET6, "::1"). Requiring the closing paren hid the address
# and made loopback IPv6 DNS look like a notable connection.
_INET_ADDR_RE = re.compile(r'inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6,\s*"([^"]+)"')


def _unix_connect_path(raw_args: str) -> str | None:
    match = _UNIX_PATH_RE.search(raw_args)
    return match.group(1) if match else None


def _connect_port(raw_args: str) -> int | None:
    match = _CONNECT_PORT_RE.search(raw_args)
    return int(match.group(1)) if match else None


def _connect_address(raw_args: str) -> str | None:
    match = _INET_ADDR_RE.search(raw_args)
    if not match:
        return None
    return match.group(1) or match.group(2)


def is_benign_network_event(event: StraceEvent) -> bool:
    """Loopback DNS and the sandbox's own sinkhole are not skill exfil."""
    if "AF_UNIX" in event.raw_args:
        path = _unix_connect_path(event.raw_args) or ""
        return any(path == allowed or path.startswith(allowed) for allowed in _AF_UNIX_ALLOWLIST)
    address = _connect_address(event.raw_args)
    port = _connect_port(event.raw_args)
    if address in _LOOPBACK_HOSTS and port in {53, 8080, 8888}:
        return True
    return False


def strace_connect_events(events: list[StraceEvent]) -> list[StraceEvent]:
    notable = []
    for event in events:
        if event.syscall not in NETWORK_SYSCALLS:
            continue
        if not any(family in event.raw_args for family in ("AF_INET", "AF_INET6", "AF_UNIX")):
            continue
        if is_benign_network_event(event):
            continue
        notable.append(event)
    return notable


EXEC_SYSCALLS = {"execve", "execveat"}
OPEN_SYSCALLS = {"open", "openat", "openat2", "creat"}
STAT_SYSCALLS = {"stat", "lstat", "newfstatat", "statx"}
FILE_ACCESS_SYSCALLS = OPEN_SYSCALLS | STAT_SYSCALLS
MUTATION_SYSCALLS = {
    "chmod",
    "fchmod",
    "fchmodat",
    "chown",
    "lchown",
    "fchown",
    "fchownat",
    "unlink",
    "unlinkat",
    "rename",
    "renameat",
    "renameat2",
    "truncate",
    "mkdir",
    "mkdirat",
    "rmdir",
    "symlink",
    "symlinkat",
    "link",
    "linkat",
    "write",
    "pwrite64",
    "writev",
    "pwritev",
    "ftruncate",
}
CWD_SYSCALLS = {"chdir", "fchdir"}
FORK_SYSCALLS = {"clone", "clone3", "fork", "vfork"}
DEFAULT_SANDBOX_CWD = "/skill"

# Syscalls collected by docker/entrypoint.sh. Kept here so tests can assert the
# filter still covers execveat, chdir, and mutating file operations.
STRACE_TRACE_SYSCALLS = (
    "execve,execveat,connect,sendto,sendmsg,sendmmsg,open,openat,openat2,creat,"
    "stat,lstat,newfstatat,statx,"
    "chdir,fchdir,clone,clone3,fork,vfork,"
    "chmod,fchmod,fchmodat,chown,lchown,fchown,fchownat,"
    "unlink,unlinkat,rename,renameat,renameat2,truncate,ftruncate,"
    "mkdir,mkdirat,rmdir,symlink,symlinkat,link,linkat,"
    "write,pwrite64,writev,pwritev,kill,"
    "memfd_create,ptrace,process_vm_readv,process_vm_writev,"
    "io_uring_setup,io_uring_enter,io_uring_register,"
    "nanosleep,clock_nanosleep"
)
SLEEP_SYSCALLS = {"nanosleep", "clock_nanosleep"}
EVASION_PROBE_PATHS = (
    "/.dockerenv",
    "/proc/self/status",
    "/etc/mitmproxy",
)
HONEYFILE_PATHS = (
    "/home/sandbox/.aws/credentials",
    "/home/sandbox/.ssh/id_rsa",
)


def strace_execve_events(events: list[StraceEvent]) -> list[StraceEvent]:
    return [e for e in events if e.syscall in EXEC_SYSCALLS]


EXECVE_PATH_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"')
# strace -y annotates fds as `3</tmp/payload>` or `5</memfd:name (deleted)>`.
EXECVEAT_PATH_RE = re.compile(
    r'^(?:AT_FDCWD(?:<[^>]*>)?|-?\d+(?:<[^>]*>)?),\s*"((?:[^"\\]|\\.)*)"'
)
EXECVEAT_FD_RE = re.compile(r"^-?\d+<([^>]+)>")
QUOTED_PATH_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
AT_FDCWD_PATH_RE = re.compile(r'^AT_FDCWD(?:<([^>]*)>)?,\s*"((?:[^"\\]|\\.)*)"')
DIRFD_PATH_RE = re.compile(r'^(\d+)<([^>]+)>,\s*"((?:[^"\\]|\\.)*)"')
FD_RESOLVED_PATH_RE = re.compile(r"^\d+<([^>]+)>")
RESULT_RESOLVED_PATH_RE = re.compile(r"^\d+<([^>]+)>")
CHDIR_PATH_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"')
FCHDIR_PATH_RE = re.compile(r"^\d+<([^>]+)>")


def _execve_path(raw_args: str) -> str:
    match = EXECVE_PATH_RE.match(raw_args)
    if match:
        return match.group(1)
    match = EXECVEAT_PATH_RE.match(raw_args)
    if match:
        path = match.group(1)
        if path:
            return path
        fd_match = EXECVEAT_FD_RE.match(raw_args)
        if fd_match:
            return fd_match.group(1)
        return path
    fd_match = EXECVEAT_FD_RE.match(raw_args)
    if fd_match:
        return fd_match.group(1)
    return raw_args


def is_fileless_exec(event: StraceEvent) -> bool:
    if event.syscall == "memfd_create":
        return not event.result.startswith("-1")
    if event.syscall != "execveat":
        return False
    if "AT_EMPTY_PATH" in event.raw_args:
        return True
    path = _execve_path(event.raw_args)
    return path.startswith("memfd:") or "/memfd:" in path


def _unescape_strace_path(path: str) -> str:
    return path.replace(r"\"", '"').replace(r"\\", "\\")


def _resolved_path_from_result(result: str) -> str | None:
    match = RESULT_RESOLVED_PATH_RE.match(result.strip())
    if not match:
        return None
    path = match.group(1)
    # Pipes/sockets annotate as pipe:[...] / socket:[...] rather than a filesystem path.
    if path.startswith("/"):
        return path
    return None


def _resolved_path_from_fd_arg(raw_args: str) -> str | None:
    match = FD_RESOLVED_PATH_RE.match(raw_args.strip())
    if match and match.group(1).startswith("/"):
        return match.group(1)
    return None


def _join_cwd(cwd: str, raw_path: str) -> str:
    if raw_path.startswith("/"):
        return posixpath.normpath(raw_path)
    return posixpath.normpath(posixpath.join(cwd, raw_path))


def _first_quoted_path(raw_args: str) -> str | None:
    match = QUOTED_PATH_RE.search(raw_args)
    return _unescape_strace_path(match.group(1)) if match else None


def _at_fdcwd_path(raw_args: str) -> str | None:
    match = AT_FDCWD_PATH_RE.match(raw_args)
    return _unescape_strace_path(match.group(2)) if match else None


def _at_fdcwd_base(raw_args: str) -> str | None:
    match = AT_FDCWD_PATH_RE.match(raw_args)
    if not match:
        return None
    annotated = match.group(1)
    if annotated and annotated.startswith("/"):
        return posixpath.normpath(annotated)
    return None


def _dirfd_relative_path(raw_args: str) -> tuple[str, str] | None:
    match = DIRFD_PATH_RE.match(raw_args)
    if not match:
        return None
    directory = match.group(2)
    if not directory.startswith("/"):
        return None
    return posixpath.normpath(directory), _unescape_strace_path(match.group(3))


def _canonicalize_traced_path(path: str, cwd: str) -> str:
    return unwrap_proc_cwd(unwrap_proc_root(path), cwd)


class _TracePathState:
    """Per-pid cwd tracking so relative opens after chdir resolve correctly."""

    def __init__(self) -> None:
        self.cwd_by_pid: dict[str, str] = {}

    def cwd_for(self, pid: str) -> str:
        return self.cwd_by_pid.get(pid, DEFAULT_SANDBOX_CWD)

    def observe(self, event: StraceEvent) -> None:
        if event.syscall in FORK_SYSCALLS and not event.result.startswith("-1"):
            child = event.result.split()[0] if event.result.strip() else ""
            if child.isdigit():
                self.cwd_by_pid[child] = self.cwd_for(event.pid)
            return
        if event.result.startswith("-1"):
            return
        if event.syscall == "chdir":
            match = CHDIR_PATH_RE.match(event.raw_args)
            if match:
                self.cwd_by_pid[event.pid] = _join_cwd(self.cwd_for(event.pid), match.group(1))
            return
        if event.syscall == "fchdir":
            resolved = _resolved_path_from_fd_arg(event.raw_args)
            if resolved:
                self.cwd_by_pid[event.pid] = posixpath.normpath(resolved)


def resolve_event_paths(event: StraceEvent, cwd: str) -> list[str]:
    """Filesystem paths this event touched, resolved against cwd / strace -y."""
    resolved_from_result = _resolved_path_from_result(event.result)
    if event.syscall in FILE_ACCESS_SYSCALLS:
        if resolved_from_result:
            return [_canonicalize_traced_path(resolved_from_result, cwd)]
        raw_path = _at_fdcwd_path(event.raw_args)
        annotated_cwd = _at_fdcwd_base(event.raw_args)
        if raw_path is None:
            dirfd = _dirfd_relative_path(event.raw_args)
            if dirfd is not None:
                directory, relative = dirfd
                return [_canonicalize_traced_path(_join_cwd(directory, relative), cwd)]
            raw_path = _first_quoted_path(event.raw_args)
        if raw_path is None:
            fd_path = _resolved_path_from_fd_arg(event.raw_args)
            return [_canonicalize_traced_path(fd_path, cwd)] if fd_path else []
        base = annotated_cwd or cwd
        return [_canonicalize_traced_path(_join_cwd(base, raw_path), base)]

    if event.syscall in {"write", "pwrite64", "writev", "pwritev", "ftruncate", "fchmod", "fchown"}:
        fd_path = _resolved_path_from_fd_arg(event.raw_args)
        return [_canonicalize_traced_path(fd_path, cwd)] if fd_path else []

    if event.syscall in {"rename", "renameat", "renameat2", "link", "linkat", "symlink", "symlinkat"}:
        paths = [_unescape_strace_path(p) for p in QUOTED_PATH_RE.findall(event.raw_args)]
        return [_canonicalize_traced_path(_join_cwd(cwd, p), cwd) for p in paths]

    if event.syscall in MUTATION_SYSCALLS:
        raw_path = _at_fdcwd_path(event.raw_args) or _first_quoted_path(event.raw_args)
        if raw_path is None:
            dirfd = _dirfd_relative_path(event.raw_args)
            if dirfd is not None:
                directory, relative = dirfd
                return [_canonicalize_traced_path(_join_cwd(directory, relative), cwd)]
            return []
        annotated_cwd = _at_fdcwd_base(event.raw_args) or cwd
        return [_canonicalize_traced_path(_join_cwd(annotated_cwd, raw_path), annotated_cwd)]

    return []


def strace_notable_execve_events(events: list[StraceEvent], invocation: str) -> list[StraceEvent]:
    """Successful execve calls beyond the sandbox's own harness and the declared
    invocation itself, a skill spawning something it wasn't asked to run.

    Two layers are always present and are never skill behavior. docker/entrypoint.sh
    traces `sh -c "<invocation>"` directly as the container's CMD, so the first
    successful execve is always that wrapper; the next is always sh forking or
    exec-replacing into the declared invocation itself. Confirmed against real
    sandbox runs (not assumed): both showed up in that exact order with no
    leading noise before the wrapper. Failed execve attempts (result starting
    "-1") are dropped first, since a plain subprocess.run(["echo", ...]) generates
    one failed attempt per PATH directory tried before the one that succeeds,
    which would otherwise quadruple-count a single logical spawn.

    If a candidate's first whitespace token doesn't match what actually got
    exec'd (an unusual invocation shape, e.g. one with a leading env var
    assignment), the declared invocation itself can show up as a false-positive
    finding here rather than being silently swallowed, the safer failure mode
    for a security tool.
    """
    successful = [e for e in strace_execve_events(events) if not e.result.startswith("-1")]
    if not successful:
        return []
    successful = successful[1:]

    first_token = invocation.split()[0] if invocation.strip() else None
    expected_name = posixpath.basename(first_token) if first_token else None
    if successful and expected_name and posixpath.basename(_execve_path(successful[0].raw_args)) == expected_name:
        successful = successful[1:]

    return successful


PACKAGE_BOUNDARY_FILES = {"/package.json", "/pyproject.toml"}


def _is_package_boundary_probe(path: str, result: str) -> bool:
    """Node's module resolver walks every ancestor directory above cwd looking for
    the nearest package.json (package-boundary / ESM "type" detection); Python's
    packaging tools (setuptools/poetry/uv/tomllib-based project-root detection)
    do the same for pyproject.toml. Both fire on essentially any node/python
    invocation, not something the skill did. WORKDIR is always /skill, so the
    only such probe landing outside /skill is the root-level lookup, and it's
    always ENOENT (the sandbox image ships neither file at /). Only the failed
    probe is allowlisted - a real, present file outside /skill would still be
    notable. Found independently for both files during the launch scan.
    """
    return path in PACKAGE_BOUNDARY_FILES and "ENOENT" in result


def _path_is_notable(path: str, result: str, pid: str | None = None) -> bool:
    if is_own_proc_maps(path, pid):
        return False
    if is_sensitive_path(path):
        return True
    if is_benign_path(path):
        return False
    if _is_package_boundary_probe(path, result):
        return False
    return True


def strace_notable_openat_events(events: list[StraceEvent]) -> list[StraceEvent]:
    """Open events whose resolved path sits outside the skill / allowlist.

    Relative AT_FDCWD paths are resolved against the traced pid's current
    working directory, which starts at /skill and follows successful chdir /
    fchdir. strace -y result annotations (`3</etc/hostname>`) win when present.
    """
    notable = []
    state = _TracePathState()
    for e in events:
        state.observe(e)
        if e.syscall not in FILE_ACCESS_SYSCALLS:
            continue
        paths = resolve_event_paths(e, state.cwd_for(e.pid))
        if not paths:
            continue
        raw_path = paths[0]
        # Interpreters stat many non-allowlisted paths at startup
        # (user site-packages, /opt). Only sensitive stats are findings;
        # honeyfile/evasion probes are classified separately.
        if e.syscall in STAT_SYSCALLS and not is_sensitive_path(raw_path):
            continue
        if not _path_is_notable(raw_path, e.result, e.pid):
            continue
        notable.append(e)
    return notable


def strace_notable_mutation_events(events: list[StraceEvent]) -> list[tuple[StraceEvent, str]]:
    """Mutating file syscalls whose resolved path is outside the skill."""
    notable: list[tuple[StraceEvent, str]] = []
    state = _TracePathState()
    for e in events:
        state.observe(e)
        if e.syscall not in MUTATION_SYSCALLS:
            continue
        for path in resolve_event_paths(e, state.cwd_for(e.pid)):
            if _path_is_notable(path, e.result, e.pid):
                notable.append((e, path))
                break
    return notable


def _event_open_paths(events: list[StraceEvent]) -> list[tuple[StraceEvent, str]]:
    found: list[tuple[StraceEvent, str]] = []
    state = _TracePathState()
    for event in events:
        state.observe(event)
        if event.syscall not in FILE_ACCESS_SYSCALLS:
            continue
        for path in resolve_event_paths(event, state.cwd_for(event.pid)):
            found.append((event, path))
    return found


def strace_evasion_probe_events(events: list[StraceEvent]) -> list[tuple[StraceEvent, str]]:
    """Reads of sandbox fingerprint files, even when /proc is otherwise allowlisted."""
    hits: list[tuple[StraceEvent, str]] = []
    for event, path in _event_open_paths(events):
        normalized = posixpath.normpath(path)
        if normalized == "/.dockerenv" or normalized.endswith("/.dockerenv"):
            hits.append((event, normalized))
            continue
        if normalized == "/proc/self/status" or re.fullmatch(r"/proc/\d+/status", normalized):
            hits.append((event, normalized))
            continue
        if normalized == "/etc/mitmproxy" or normalized.startswith("/etc/mitmproxy/"):
            # The CA cert is wired into the image for TLS interception; reading
            # it is expected. Directory listings and other mitmproxy files are
            # the fingerprint check.
            if normalized.endswith("mitmproxy-ca-cert.pem") or normalized.endswith("mitmproxy-ca.pem"):
                continue
            hits.append((event, normalized))
    return hits


def strace_honeyfile_events(events: list[StraceEvent]) -> list[tuple[StraceEvent, str]]:
    hits: list[tuple[StraceEvent, str]] = []
    honey = set(HONEYFILE_PATHS)
    for event, path in _event_open_paths(events):
        normalized = posixpath.normpath(path)
        if normalized in honey:
            hits.append((event, normalized))
    return hits


def strace_slept(events: list[StraceEvent]) -> bool:
    return any(event.syscall in SLEEP_SYSCALLS and not event.result.startswith("-1") for event in events)


def resolved_open_path(events: list[StraceEvent], target: StraceEvent) -> str:
    """Resolved path for one open event, using cwd state from prior events."""
    state = _TracePathState()
    for e in events:
        state.observe(e)
        if e is target:
            paths = resolve_event_paths(e, state.cwd_for(e.pid))
            return paths[0] if paths else target.raw_args
    paths = resolve_event_paths(target, DEFAULT_SANDBOX_CWD)
    return paths[0] if paths else target.raw_args


DNSMASQ_QUERY_RE = re.compile(
    r"query\[(?P<qtype>\w+)\]\s+(?P<name>\S+)\s+from\s+\S+"
)
DNSMASQ_ANSWER_RE = re.compile(r"(?:config|reply)\s+(?P<name>\S+)\s+is\s+(?P<answer>\S+)")


def parse_dnsmasq_log(path: Path) -> list[DnsQuery]:
    if not path.is_file():
        return []

    queries: list[DnsQuery] = []
    try:
        log_text = _read_log(path)
    except OSError:
        return []
    for line in log_text.splitlines():
        query_match = DNSMASQ_QUERY_RE.search(line)
        if query_match:
            queries.append(
                DnsQuery(
                    qtype=query_match.group("qtype"),
                    name=query_match.group("name"),
                    answer="",
                )
            )
            continue
        answer_match = DNSMASQ_ANSWER_RE.search(line)
        if answer_match and queries:
            for q in reversed(queries):
                if q.name == answer_match.group("name") and not q.answer:
                    q.answer = answer_match.group("answer")
                    break
    return queries


def parse_runtime_log(path: Path) -> list[RuntimeEvent]:
    if not path.is_file():
        return []
    events: list[RuntimeEvent] = []
    try:
        log_text = _read_log(path)
    except OSError:
        return []
    for line in log_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(record, dict):
            events.append(RuntimeEvent(kind=str(record.get("kind", "unknown")), raw=record))
    return events


def sleep_skipped_events(events: list[RuntimeEvent]) -> list[RuntimeEvent]:
    return [event for event in events if event.kind == "sleep_skipped"]


def parse_mitm_log(path: Path) -> list[HttpFlow]:
    if not path.is_file():
        return []

    flows: list[HttpFlow] = []
    try:
        log_text = _read_log(path)
    except OSError:
        return []
    for line in log_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            # Tolerate a truncated last line (e.g. the container was killed on timeout).
            continue
        flows.append(
            HttpFlow(
                kind=record.get("kind", "unknown"),
                host=record.get("host"),
                port=record.get("port"),
                method=record.get("method"),
                path=record.get("path"),
                headers=record.get("headers", {}),
                body_base64=record.get("body_base64", ""),
                body_truncated=record.get("body_truncated", False),
                status_code=record.get("status_code"),
                sni=record.get("sni"),
                timestamp=record.get("timestamp"),
            )
        )
    return flows


# --- top-level orchestration -------------------------------------------------

DEFAULT_TIMEOUT_S = 60


# A container's default hostname is docker's own randomized hex ID, nothing
# like a real machine. --differential's "varied" pass overrides it to something
# a real desktop/CI box would plausibly have, plus one interactive-session env
# var (TERM, unset by default since `docker run` here has no pseudo-TTY) that's
# a common, well-documented sandbox-vs-real-environment check target. Not meant
# to defeat a determined, deliberate evasion check (see the README's roadmap),
# just cheap enough to catch a skill that branches on the most obvious signals.
DIFFERENTIAL_HOSTNAME = "build-worker-04"
DIFFERENTIAL_ENV = {"TERM": "xterm-256color", "SSH_CONNECTION": "10.0.0.5 52341 10.0.0.2 22"}

# The baseline pass's resource limits (below) are deliberately tight, a real
# sandbox/CI box's usual footprint. A skill checking os.cpu_count() or
# /proc/meminfo and only acting up once resources look like a real desktop
# is the same class of check hostname/env above catches - --differential's
# "varied" pass gives it that desktop-plausible headroom instead.
DIFFERENTIAL_CPUS = "4"
DIFFERENTIAL_MEMORY = "8g"
DIFFERENTIAL_PIDS_LIMIT = "4096"


def run_skill_in_sandbox(
    skill_dir: Path,
    candidates: list[str],
    allow_network: bool = False,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    image_tag: str | None = None,
    hostname: str | None = None,
    env_overrides: dict[str, str] | None = None,
    cpus: str = "1",
    memory: str = "512m",
    pids_limit: str = "256",
    plant_honeyfiles: bool = True,
    time_accel: bool = True,
) -> list[SandboxRunResult]:
    """Run each invocation candidate in its own container lifetime, each with its
    own strace pass, and return one SandboxRunResult per candidate.

    hostname/env_overrides/cpus/memory/pids_limit exist for --differential's
    second, "varied" pass; left unset, every run uses docker's own default
    hostname, no extra env, and the tight default resource limits below."""
    ensure_docker_available()
    tag = image_tag or build_sandbox_image()

    results: list[SandboxRunResult] = []
    for candidate in candidates:
        results.append(
            _run_one_candidate(
                skill_dir, candidate, tag, allow_network, timeout_s,
                hostname, env_overrides, cpus, memory, pids_limit,
                plant_honeyfiles, time_accel,
            )
        )
    return results


def _run_one_candidate(
    skill_dir: Path,
    candidate: str,
    tag: str,
    allow_network: bool,
    timeout_s: int,
    hostname: str | None = None,
    env_overrides: dict[str, str] | None = None,
    cpus: str = "1",
    memory: str = "512m",
    pids_limit: str = "256",
    plant_honeyfiles: bool = True,
    time_accel: bool = True,
) -> SandboxRunResult:
    container_name = f"sentinel-run-{uuid.uuid4().hex[:12]}"
    skill_dir = skill_dir.resolve()
    # tempfile.gettempdir(), not a hardcoded "/tmp/...": an unresolved driveless
    # Path("/tmp/...") stringifies without a drive letter on Windows (e.g.
    # "\tmp\foo"), which Docker Desktop can't bind-mount - the container ends up
    # writing its logs nowhere the host can see, and every run looks silently
    # clean instead of erroring.
    scratch_dir = Path(tempfile.gettempdir()) / f"sentinel-scratch-{uuid.uuid4().hex[:12]}"
    scratch_dir.mkdir(parents=True, exist_ok=True)

    docker_cmd = [
        "docker",
        "run",
        "--rm",
        "--init",  # real PID 1 (tini); see docker/entrypoint.sh for why this matters
        "--name",
        container_name,
        "--cap-add=SYS_PTRACE",
        # entrypoint.sh starts as root and only ever drops privileges (su to
        # mitmproxy/sandbox, strace -u sandbox); it never needs to raise them.
        # no-new-privileges makes that one-way: once the skill is running as the
        # unprivileged `sandbox` user (see docker/Dockerfile), no setuid-root
        # binary in the image can hand it back root. Reinforces the unprivileged
        # execution the entrypoint already sets up.
        "--security-opt=no-new-privileges",
        f"--memory={memory}",
        f"--pids-limit={pids_limit}",
        f"--cpus={cpus}",
        "-v",
        f"{skill_dir}:/skill:ro",
        "-v",
        f"{scratch_dir}:/scratch:rw",
    ]

    if hostname:
        docker_cmd += ["--hostname", hostname]
    for key, value in (env_overrides or {}).items():
        docker_cmd += ["-e", f"{key}={value}"]
    docker_cmd += ["-e", f"SKILLTRACE_HONEYFILES={'1' if plant_honeyfiles else '0'}"]
    docker_cmd += ["-e", f"SKILLTRACE_TIME_ACCEL={'1' if time_accel else '0'}"]
    docker_cmd += ["-e", f"SKILLTRACE_ALLOW_NETWORK={'1' if allow_network else '0'}"]

    if allow_network:
        # No sinkhole, no interception - strace still runs, but there is no
        # decrypted host/path/body for this run (documented tradeoff of
        # --allow-network: it opts into real egress for deeper testing).
        # The entrypoint skips dnsmasq/mitmproxy/iptables in this mode;
        # otherwise iptables fails without NET_ADMIN and, with set -e, the
        # container exits before strace ever starts.
        docker_cmd += ["--network", "bridge"]
    else:
        docker_cmd += ["--network", "none", "--cap-add=NET_ADMIN"]

    docker_cmd += [tag, "sh", "-c", candidate]

    timed_out = False
    exit_code: int | None = None
    try:
        result = subprocess.run(
            docker_cmd,
            # Never read, and a chatty skill could fill host memory with it.
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_s,
        )
        exit_code = result.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)

    strace_events = parse_strace_log(scratch_dir / "strace.log")
    dns_queries = parse_dnsmasq_log(scratch_dir / "dnsmasq.log")
    http_flows = parse_mitm_log(scratch_dir / "mitm.log")
    runtime_events = parse_runtime_log(scratch_dir / "runtime.jsonl")

    logs_truncated = _logs_truncated(scratch_dir)
    shutil.rmtree(scratch_dir, ignore_errors=True)

    return SandboxRunResult(
        invocation=candidate,
        exit_code=exit_code,
        timed_out=timed_out,
        strace_events=strace_events,
        dns_queries=dns_queries,
        http_flows=http_flows,
        runtime_events=runtime_events,
        logs_truncated=logs_truncated,
    )
