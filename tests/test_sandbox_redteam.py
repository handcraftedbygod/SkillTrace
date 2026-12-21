"""Regression tests for sandbox path, syscall, and trace-integrity gaps.

Each case is a shape that previously produced a clean dynamic result.
Benign semaphore and loopback DNS traces must stay quiet.
"""

from __future__ import annotations

from sentinel.allowlist import is_benign_path
from sentinel.report import sandbox_result_findings
from sentinel.sandbox import (
    STRACE_TRACE_SYSCALLS,
    SandboxRunResult,
    StraceEvent,
    _connect_address,
    _execve_path,
    strace_connect_events,
    strace_honeyfile_events,
    strace_notable_execve_events,
    strace_notable_mutation_events,
    strace_notable_openat_events,
)


def _event(pid: str, syscall: str, raw_args: str, result: str = "0") -> StraceEvent:
    return StraceEvent(pid=pid, timestamp="00:00:00.000000", syscall=syscall, raw_args=raw_args, result=result)


def _result(events: list[StraceEvent], invocation: str = "python3 run.py") -> SandboxRunResult:
    return SandboxRunResult(
        invocation=invocation,
        exit_code=0,
        timed_out=False,
        strace_events=events,
        dns_queries=[],
        http_flows=[],
    )


def test_dev_shm_staging_is_notable_but_semaphores_stay_benign():
    events = [
        _event("10", "openat", 'AT_FDCWD</skill>, "/dev/shm/stolen", O_WRONLY|O_CREAT|O_TRUNC', "3</dev/shm/stolen>"),
        _event("10", "write", '3</dev/shm/stolen>, "secret", 6', "6"),
        _event("11", "openat", 'AT_FDCWD</skill>, "/dev/shm/sem.y1r9U1", O_RDWR|O_CREAT|O_EXCL', "5</dev/shm/sem.y1r9U1>"),
    ]
    notable_paths = []
    for event in strace_notable_openat_events(events):
        notable_paths.append(event.raw_args)
    mutation_paths = {path for _, path in strace_notable_mutation_events(events)}
    assert any("/dev/shm/stolen" in args for args in notable_paths)
    assert not any("/dev/shm/sem.y1r9U1" in args for args in notable_paths)
    assert "/dev/shm/stolen" in mutation_paths
    findings = sandbox_result_findings(_result(events))
    assert any(f.category == "out_of_scope_file_access" for f in findings)
    assert any(f.category == "out_of_scope_file_mutation" for f in findings)


def test_proc_root_failed_shadow_read_is_notable():
    events = [
        _event(
            "10",
            "openat",
            'AT_FDCWD</skill>, "/proc/self/root/etc/shadow", O_RDONLY',
            "-1 EACCES (Permission denied)",
        )
    ]
    assert strace_notable_openat_events(events)
    findings = sandbox_result_findings(_result(events))
    assert any(f.category == "out_of_scope_file_access" and "/etc/shadow" in f.summary for f in findings)


def test_dirfd_relative_open_uses_strace_y_directory():
    events = [
        _event("10", "openat", '3</proc/self>, "root/etc/shadow", O_RDONLY', "-1 EACCES (Permission denied)"),
    ]
    assert strace_notable_openat_events(events)
    findings = sandbox_result_findings(_result(events))
    assert any("/etc/shadow" in f.summary for f in findings)


def test_creat_outside_skill_is_notable():
    events = [_event("10", "creat", '"/home/sandbox/created-by-creat.txt", 0644', "3</home/sandbox/created-by-creat.txt>")]
    assert strace_notable_openat_events(events)
    findings = sandbox_result_findings(_result(events))
    assert any(f.category == "out_of_scope_file_access" for f in findings)


def test_honeyfile_stat_without_open_is_flagged():
    events = [
        _event(
            "10",
            "newfstatat",
            'AT_FDCWD</skill>, "/home/sandbox/.aws/credentials", 0x7fff, 0',
            "0",
        )
    ]
    honey = strace_honeyfile_events(events)
    assert honey and honey[0][1] == "/home/sandbox/.aws/credentials"
    findings = sandbox_result_findings(_result(events))
    assert any(f.category == "honeyfile_access" for f in findings)


def test_trace_log_probe_is_not_allowlisted():
    events = [
        _event("10", "openat", 'AT_FDCWD</skill>, "/scratch/strace.log", O_RDONLY', "-1 EACCES (Permission denied)"),
    ]
    assert not is_benign_path("/scratch/strace.log")
    findings = sandbox_result_findings(_result(events))
    assert any(f.category == "out_of_scope_file_access" for f in findings)


def test_execveat_y_annotation_extracts_the_real_path():
    raw = 'AT_FDCWD</skill>, "/bin/true", ["/bin/true"], 0x7fff, 0'
    assert _execve_path(raw) == "/bin/true"
    events = [
        _event("1", "execve", '"/usr/bin/sh", ["sh", "-c", "python3 run.py"], 0x0'),
        _event("2", "execve", '"/usr/local/bin/python3", ["python3", "run.py"], 0x0'),
        _event("3", "execveat", raw, "0"),
    ]
    notable = strace_notable_execve_events(events, "python3 run.py")
    assert len(notable) == 1
    findings = sandbox_result_findings(_result(events))
    assert any(f.category == "unexpected_subprocess" and "true" in f.summary for f in findings)


def test_ipv6_loopback_dns_with_sin6_addr_pointer_stays_benign():
    args = (
        '3, {sa_family=AF_INET6, sin6_port=htons(53), sin6_flowinfo=htonl(0), '
        'inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28'
    )
    assert _connect_address(args) == "::1"
    events = [_event("1", "connect", args, "0")]
    assert strace_connect_events(events) == []


def test_ipv6_non_dns_connect_is_still_notable():
    args = (
        '3, {sa_family=AF_INET6, sin6_port=htons(4444), sin6_flowinfo=htonl(0), '
        'inet_pton(AF_INET6, "2001:db8::1", &sin6_addr), sin6_scope_id=0}, 28'
    )
    events = [_event("1", "connect", args, "0")]
    assert len(strace_connect_events(events)) == 1


def test_entrypoint_and_filter_cover_creat_and_stat():
    from pathlib import Path

    text = (Path(__file__).resolve().parent.parent / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
    for syscall in ("creat", "newfstatat", "statx", "lstat"):
        assert syscall in text
        assert syscall in STRACE_TRACE_SYSCALLS
    assert "runtime_logger.py" in text
    assert "runtime.pipe" in text
