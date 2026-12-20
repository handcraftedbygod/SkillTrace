"""Parse and clone remote git / GitHub scan targets.

SkillTrace clones untrusted repositories, so every git invocation here is
hardened: scheme allowlisting, `--` before URLs and paths, hook/fsmonitor/LFS
filters disabled, no submodule recursion, no credential prompts, a bounded
timeout, and temp-dir cleanup on every exit path.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlparse

from sentinel.sandbox import SentinelError

DEFAULT_CLONE_TIMEOUT_S = 60
TEST_ALLOW_FILE_URLS_ENV = "SKILLTRACE_ALLOW_FILE_URLS"

_FULL_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_GITHUB_SHORTHAND_RE = re.compile(
    r"^github:(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?"
    r"(?:@(?P<ref>[^/]+))?(?:/(?P<subpath>.+))?$"
)
_SSH_SCP_RE = re.compile(r"^git@(?P<host>[A-Za-z0-9_.-]+):(?P<path>.+)$")
_GITHUB_WEB_RE = re.compile(
    r"^/(?P<owner>[^/]+)/(?P<repo>[^/]+?)(?:\.git)?"
    r"(?:/(?P<kind>tree|blob)/(?P<rest>.+))?/?$"
)
_SAFE_SCHEMES = {"https", "http", "ssh"}
_REJECTED_SCHEME_PREFIXES = ("file:", "git:", "ext:", "ftp:", "ftps:")


@dataclass
class RemoteTarget:
    original: str
    clone_url: str
    ref: str | None = None
    subpath: str | None = None
    blob: bool = False
    pending_tree_path: str | None = None
    allow_file_url: bool = False


@dataclass
class ResolvedScanTarget:
    path: Path
    clone_root: Path | None = None
    source: dict | None = None
    original: str = ""


@dataclass
class _GitResult:
    returncode: int
    stdout: str
    stderr: str
    args: list[str] = field(default_factory=list)


def file_urls_allowed() -> bool:
    return os.environ.get(TEST_ALLOW_FILE_URLS_ENV) == "1"


def looks_like_remote_target(value: str) -> bool:
    text = (value or "").strip()
    if not text:
        return False
    lowered = text.lower()
    if text.startswith("-") or "ext::" in lowered or lowered.startswith("ext:"):
        return True
    if lowered.startswith(_REJECTED_SCHEME_PREFIXES):
        return True
    if lowered.startswith("github:"):
        return True
    if text.startswith("git@"):
        return True
    if lowered.startswith(("https://", "http://", "ssh://")):
        return True
    return False


def parse_remote_target(target: str, ref: str | None = None) -> RemoteTarget:
    original = target
    text = (target or "").strip()
    flag_ref = _normalize_ref(ref) if ref else None

    if not text:
        raise SentinelError("Scan target is empty")
    if text.startswith("-") or text.startswith("--"):
        raise SentinelError(f"Refusing scan target that looks like a git option: {target!r}")
    if "ext::" in text.lower() or text.lower().startswith("ext:"):
        raise SentinelError(f"Refusing unsafe git transport in scan target: {target!r}")

    if text.lower().startswith("github:"):
        parsed = _parse_github_shorthand(text)
    elif text.startswith("git@"):
        parsed = _parse_scp_ssh(text)
    else:
        parsed = _parse_url_target(text)

    if flag_ref:
        parsed = _apply_flag_ref(parsed, flag_ref)
    if parsed.subpath:
        _validate_subpath_text(parsed.subpath)
    if parsed.pending_tree_path:
        _validate_subpath_text(parsed.pending_tree_path)
    return parsed


def resolve_scan_target(
    path_or_url: str,
    workdir: Path,
    *,
    ref: str | None = None,
    clone_timeout: int = DEFAULT_CLONE_TIMEOUT_S,
) -> ResolvedScanTarget:
    if looks_like_remote_target(path_or_url) or (ref and not Path(path_or_url).expanduser().exists()):
        if ref and not looks_like_remote_target(path_or_url):
            raise SentinelError("--ref can only be used with a remote git URL or github: shorthand")
        if clone_timeout <= 0:
            raise SentinelError("--clone-timeout must be a positive number of seconds")
        remote = parse_remote_target(path_or_url, ref=ref)
        return clone_remote_target(remote, workdir, timeout_s=clone_timeout)

    if ref:
        raise SentinelError("--ref can only be used with a remote git URL or github: shorthand")

    local_path = Path(path_or_url).expanduser().resolve()
    if not local_path.is_dir():
        raise SentinelError(f"{local_path} is not a directory")
    return ResolvedScanTarget(path=local_path, original=path_or_url)


def clone_remote_target(
    remote: RemoteTarget, workdir: Path, *, timeout_s: int = DEFAULT_CLONE_TIMEOUT_S
) -> ResolvedScanTarget:
    dest = Path(workdir) / "skill-source"
    deadline = time.monotonic() + timeout_s
    try:
        if dest.exists():
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)

        if remote.pending_tree_path and not remote.ref:
            remote = _resolve_pending_tree_path(remote, deadline)

        _clone_with_ref(remote, dest, deadline)
        _neutralize_escaping_symlinks(dest)
        commit = _rev_parse_head(dest, deadline)
        scan_path = _resolve_scan_path(dest, remote)
        source = {
            "target": remote.original,
            "repo_url": remote.clone_url,
            "commit": commit,
        }
        if remote.subpath:
            source["subpath"] = remote.subpath
        if remote.ref:
            source["ref"] = remote.ref
        return ResolvedScanTarget(
            path=scan_path,
            clone_root=dest,
            source=source,
            original=remote.original,
        )
    except BaseException:
        _cleanup_dir(dest)
        raise


def fetch_compare_ref(clone_root: Path, ref: str, *, timeout_s: int = DEFAULT_CLONE_TIMEOUT_S) -> None:
    """Make sure `ref` exists in a shallow clone so --compare-to can archive it."""
    if _looks_unsafe_ref(ref):
        raise SentinelError(f"--compare-to git ref {ref!r} is not a safe ref name")
    deadline = time.monotonic() + timeout_s
    probe = _run_git(
        ["rev-parse", "--verify", ref],
        cwd=clone_root,
        timeout_s=_remaining(deadline),
        allow_file=True,
        check=False,
    )
    if probe.returncode == 0:
        return
    fetch = _run_git(
        ["fetch", "--depth", "1", "--no-recurse-submodules", "origin", "--", ref],
        cwd=clone_root,
        timeout_s=_remaining(deadline),
        allow_file=True,
        check=False,
    )
    if fetch.returncode != 0:
        fetch = _run_git(
            ["fetch", "--no-recurse-submodules", "origin", "--", ref],
            cwd=clone_root,
            timeout_s=_remaining(deadline),
            allow_file=True,
            check=False,
        )
    if fetch.returncode != 0:
        err = (fetch.stderr or fetch.stdout).strip()
        raise SentinelError(
            f"--compare-to git ref {ref!r} could not be fetched into the cloned repository"
            + (f": {err}" if err else "")
        )
    # A --single-branch clone only maps the scanned branch, so a fetched
    # compare-to ref often lands in FETCH_HEAD without a local name.
    probe = _run_git(
        ["rev-parse", "--verify", ref],
        cwd=clone_root,
        timeout_s=_remaining(deadline),
        allow_file=True,
        check=False,
    )
    if probe.returncode == 0:
        return
    for candidate in (f"origin/{ref}", "FETCH_HEAD"):
        candidate_probe = _run_git(
            ["rev-parse", "--verify", candidate],
            cwd=clone_root,
            timeout_s=_remaining(deadline),
            allow_file=True,
            check=False,
        )
        if candidate_probe.returncode != 0:
            continue
        if not _FULL_SHA_RE.match(ref):
            _run_git(
                ["update-ref", f"refs/heads/{ref}", candidate],
                cwd=clone_root,
                timeout_s=_remaining(deadline),
                allow_file=True,
                check=False,
            )
        return
    raise SentinelError(f"--compare-to git ref {ref!r} could not be resolved after fetching it")


def git_safety_args(*, allow_file: bool = False) -> list[str]:
    file_allow = "always" if allow_file else "never"
    hooks_path = "/dev/null" if os.name != "nt" else os.devnull
    return [
        "git",
        "-c",
        f"core.hooksPath={hooks_path}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.symlinks=false",
        "-c",
        "filter.lfs.smudge=",
        "-c",
        "filter.lfs.process=",
        "-c",
        "filter.lfs.required=false",
        "-c",
        f"protocol.file.allow={file_allow}",
        "-c",
        "submodule.recurse=false",
    ]


def split_ref_and_subpath(remainder: str, refs: list[str]) -> tuple[str, str | None]:
    """Split a GitHub tree/blob remainder into (ref, subpath).

    Prefers the longest known ref so branch names that contain slashes still
    resolve when the remote advertises them. Falls back to the first path
    segment when no advertised ref matches.
    """
    remainder = remainder.strip("/")
    if not remainder:
        raise SentinelError("GitHub tree/blob URL is missing a branch, tag, or commit")
    matches = [
        ref
        for ref in refs
        if remainder == ref or remainder.startswith(ref + "/")
    ]
    if matches:
        chosen = max(matches, key=len)
        rest = remainder[len(chosen) :].lstrip("/")
        return chosen, rest or None
    if "/" not in remainder:
        return remainder, None
    ref, _, rest = remainder.partition("/")
    return ref, rest or None


def _parse_github_shorthand(text: str) -> RemoteTarget:
    match = _GITHUB_SHORTHAND_RE.match(text)
    if not match:
        raise SentinelError(
            f"Could not parse GitHub shorthand {text!r}. "
            "Use github:owner/repo, github:owner/repo@ref, or github:owner/repo/subpath"
        )
    owner = match.group("owner")
    repo = match.group("repo")
    clone_url = f"https://github.com/{owner}/{repo}.git"
    return RemoteTarget(
        original=text,
        clone_url=clone_url,
        ref=match.group("ref"),
        subpath=_clean_subpath(match.group("subpath")),
    )


def _parse_scp_ssh(text: str) -> RemoteTarget:
    match = _SSH_SCP_RE.match(text)
    if not match:
        raise SentinelError(f"Could not parse SSH git URL: {text!r}")
    path = match.group("path")
    if path.startswith("-") or ".." in Path(path).parts:
        raise SentinelError(f"Refusing unsafe SSH git URL: {text!r}")
    return RemoteTarget(original=text, clone_url=text)


def _parse_url_target(text: str) -> RemoteTarget:
    parsed = urlparse(text)
    scheme = (parsed.scheme or "").lower()
    if scheme == "file" or text.lower().startswith("file:"):
        if file_urls_allowed() and scheme == "file":
            return RemoteTarget(original=text, clone_url=text, allow_file_url=True)
        raise SentinelError("Refusing file:// scan targets; pass a local directory path instead")
    if scheme not in _SAFE_SCHEMES:
        raise SentinelError(
            f"Unsupported git URL scheme {scheme or '(none)'!r} in {text!r}. "
            "Use https://, http://, ssh://, git@host:path, or github:owner/repo"
        )
    if scheme in {"https", "http"} and parsed.hostname and parsed.hostname.lower() == "github.com":
        github = _parse_github_web_url(text, parsed)
        if github is not None:
            return github
    if not parsed.netloc:
        raise SentinelError(f"Could not parse git URL: {text!r}")
    return RemoteTarget(original=text, clone_url=text.split("#", 1)[0].split("?", 1)[0])


def _parse_github_web_url(text: str, parsed) -> RemoteTarget | None:
    path = unquote(parsed.path or "")
    match = _GITHUB_WEB_RE.match(path)
    if not match:
        return None
    owner = match.group("owner")
    repo = match.group("repo")
    clone_url = f"https://github.com/{owner}/{repo}.git"
    kind = match.group("kind")
    rest = match.group("rest")
    if not kind:
        extra = path.strip("/").split("/")
        if len(extra) > 2:
            # Unknown GitHub web path (issues, pulls, ...): clone the repo root.
            return RemoteTarget(original=text, clone_url=clone_url)
        return RemoteTarget(original=text, clone_url=clone_url)
    rest = (rest or "").strip("/")
    if not rest:
        raise SentinelError(f"GitHub {kind} URL is missing a branch, tag, or commit: {text!r}")
    blob = kind == "blob"
    if "/" not in rest:
        return RemoteTarget(
            original=text,
            clone_url=clone_url,
            ref=rest,
            blob=blob,
        )
    return RemoteTarget(
        original=text,
        clone_url=clone_url,
        pending_tree_path=rest,
        blob=blob,
    )


def _apply_flag_ref(remote: RemoteTarget, flag_ref: str) -> RemoteTarget:
    if remote.pending_tree_path:
        remainder = remote.pending_tree_path
        if remainder == flag_ref or remainder.startswith(flag_ref + "/"):
            rest = remainder[len(flag_ref) :].lstrip("/")
            remote.ref = flag_ref
            remote.subpath = _clean_subpath(rest)
            remote.pending_tree_path = None
            return remote
        simple_ref = remainder.split("/", 1)[0]
        if simple_ref != flag_ref:
            raise SentinelError(
                f"--ref {flag_ref!r} conflicts with the ref in the scan URL ({simple_ref!r})"
            )
        remote.ref = flag_ref
        remote.subpath = _clean_subpath(remainder.split("/", 1)[1] if "/" in remainder else None)
        remote.pending_tree_path = None
        return remote
    if remote.ref and remote.ref != flag_ref:
        raise SentinelError(
            f"--ref {flag_ref!r} conflicts with the ref in the scan URL ({remote.ref!r})"
        )
    remote.ref = flag_ref
    return remote


def _resolve_pending_tree_path(remote: RemoteTarget, deadline: float) -> RemoteTarget:
    remainder = remote.pending_tree_path or ""
    refs = _list_remote_refs(remote, deadline)
    ref, subpath = split_ref_and_subpath(remainder, refs)
    remote.ref = ref
    remote.subpath = _clean_subpath(subpath)
    remote.pending_tree_path = None
    if remote.subpath:
        _validate_subpath_text(remote.subpath)
    return remote


def _list_remote_refs(remote: RemoteTarget, deadline: float) -> list[str]:
    result = _run_git(
        ["ls-remote", "--heads", "--tags", "--", remote.clone_url],
        timeout_s=_remaining(deadline),
        allow_file=remote.allow_file_url,
        check=False,
    )
    if result.returncode != 0:
        return []
    refs: list[str] = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[1]
        if name.endswith("^{}"):
            name = name[:-3]
        if name.startswith("refs/heads/"):
            refs.append(name[len("refs/heads/") :])
        elif name.startswith("refs/tags/"):
            refs.append(name[len("refs/tags/") :])
    return refs


def _clone_with_ref(remote: RemoteTarget, dest: Path, deadline: float) -> None:
    ref = remote.ref
    if ref and _FULL_SHA_RE.match(ref):
        _clone_sha(remote, dest, ref, deadline)
        return

    cmd = [
        "clone",
        "--depth",
        "1",
        "--no-recurse-submodules",
    ]
    if ref:
        cmd.extend(["--single-branch", "--branch", ref])
    cmd.extend(["--", remote.clone_url, str(dest)])
    result = _run_git(
        cmd,
        timeout_s=_remaining(deadline),
        allow_file=remote.allow_file_url,
        check=False,
    )
    if result.returncode != 0:
        if ref and _looks_like_sha(ref):
            _cleanup_dir(dest)
            _clone_sha(remote, dest, ref, deadline)
            return
        err = (result.stderr or result.stdout).strip()
        raise SentinelError(f"Failed to clone {remote.original}:\n{err}")


def _clone_sha(remote: RemoteTarget, dest: Path, sha: str, deadline: float) -> None:
    clone = _run_git(
        [
            "clone",
            "--depth",
            "1",
            "--no-recurse-submodules",
            "--no-checkout",
            "--",
            remote.clone_url,
            str(dest),
        ],
        timeout_s=_remaining(deadline),
        allow_file=remote.allow_file_url,
        check=False,
    )
    if clone.returncode != 0:
        err = (clone.stderr or clone.stdout).strip()
        raise SentinelError(f"Failed to clone {remote.original}:\n{err}")

    fetch = _run_git(
        ["fetch", "--depth", "1", "--no-recurse-submodules", "origin", "--", sha],
        cwd=dest,
        timeout_s=_remaining(deadline),
        allow_file=True,
        check=False,
    )
    if fetch.returncode != 0:
        fetch = _run_git(
            ["fetch", "--no-recurse-submodules", "origin", "--", sha],
            cwd=dest,
            timeout_s=_remaining(deadline),
            allow_file=True,
            check=False,
        )
    if fetch.returncode != 0:
        err = (fetch.stderr or fetch.stdout).strip()
        raise SentinelError(f"Failed to fetch commit {sha} from {remote.original}:\n{err}")

    checkout = _run_git(
        ["checkout", "--detach", "--", sha],
        cwd=dest,
        timeout_s=_remaining(deadline),
        allow_file=True,
        check=False,
    )
    if checkout.returncode != 0:
        err = (checkout.stderr or checkout.stdout).strip()
        raise SentinelError(f"Failed to check out commit {sha} from {remote.original}:\n{err}")


def _rev_parse_head(dest: Path, deadline: float) -> str:
    result = _run_git(
        ["rev-parse", "HEAD"],
        cwd=dest,
        timeout_s=_remaining(deadline),
        allow_file=True,
        check=False,
    )
    if result.returncode != 0:
        raise SentinelError(f"Could not resolve cloned commit SHA in {dest}")
    return result.stdout.strip()


def _resolve_scan_path(clone_root: Path, remote: RemoteTarget) -> Path:
    if not remote.subpath:
        scan_path = clone_root
    else:
        scan_path = _safe_subpath(clone_root, remote.subpath)
    if remote.blob:
        if scan_path.is_file():
            scan_path = scan_path.parent
        elif not scan_path.exists():
            raise SentinelError(f"Requested path {remote.subpath!r} was not found in the cloned repository")
    if not scan_path.exists():
        raise SentinelError(
            f"Requested subpath {remote.subpath!r} was not found in the cloned repository"
        )
    if not scan_path.is_dir():
        scan_path = scan_path.parent
    _assert_inside_root(clone_root, scan_path)
    return scan_path


def _safe_subpath(clone_root: Path, subpath: str) -> Path:
    _validate_subpath_text(subpath)
    root = clone_root.resolve()
    candidate = (clone_root / subpath).resolve()
    _assert_inside_root(root, candidate)
    return candidate


def _validate_subpath_text(subpath: str) -> None:
    text = subpath.replace("\\", "/").strip()
    if not text or text == ".":
        return
    if text.startswith("/") or text.startswith("~"):
        raise SentinelError(f"Requested subpath {subpath!r} must be relative to the repository root")
    parts = Path(text).parts
    if any(part == ".." for part in parts):
        raise SentinelError(f"Requested subpath {subpath!r} escapes the cloned repository")
    if any(part.startswith("-") for part in parts):
        raise SentinelError(f"Requested subpath {subpath!r} is not a safe path")


def _assert_inside_root(root: Path, candidate: Path) -> None:
    root_resolved = root.resolve()
    candidate_resolved = candidate.resolve()
    if candidate_resolved != root_resolved and root_resolved not in candidate_resolved.parents:
        raise SentinelError("Requested subpath resolves outside the cloned repository")


def _neutralize_escaping_symlinks(clone_root: Path) -> None:
    root = clone_root.resolve()
    for dirpath, dirnames, filenames in os.walk(clone_root, followlinks=False):
        current = Path(dirpath)
        for name in list(dirnames) + list(filenames):
            path = current / name
            if not path.is_symlink():
                continue
            try:
                target = path.resolve()
            except OSError:
                path.unlink(missing_ok=True)
                continue
            if target != root and root not in target.parents:
                path.unlink(missing_ok=True)


def _run_git(
    args: list[str],
    *,
    timeout_s: float,
    allow_file: bool,
    cwd: Path | None = None,
    check: bool = True,
) -> _GitResult:
    cmd = git_safety_args(allow_file=allow_file) + args
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = "echo"
    env["GCM_INTERACTIVE"] = "never"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(timeout_s, 0.1),
            cwd=str(cwd) if cwd is not None else None,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise SentinelError(f"Timed out running git after {timeout_s:.0f}s") from exc
    except OSError as exc:
        raise SentinelError(f"Could not run git: {exc}") from exc
    result = _GitResult(
        returncode=completed.returncode,
        stdout=completed.stdout or "",
        stderr=completed.stderr or "",
        args=cmd,
    )
    if check and result.returncode != 0:
        raise SentinelError(result.stderr.strip() or "git command failed")
    return result


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise SentinelError("Timed out cloning the remote repository")
    return remaining


def _cleanup_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)


def _normalize_ref(ref: str) -> str:
    text = (ref or "").strip()
    if not text:
        raise SentinelError("--ref must be a branch, tag, or commit SHA")
    if _looks_unsafe_ref(text):
        raise SentinelError(f"Refusing unsafe --ref value: {ref!r}")
    return text


def _looks_unsafe_ref(ref: str) -> bool:
    return (
        ref.startswith("-")
        or ".." in ref
        or ref.startswith("/")
        or "\\" in ref
        or any(ch in ref for ch in (" ", "~", "^", ":", "?", "*", "["))
    )


def _looks_like_sha(ref: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{7,40}", ref))


def _clean_subpath(subpath: str | None) -> str | None:
    if not subpath:
        return None
    text = unquote(subpath).replace("\\", "/").strip("/")
    return text or None
