"""Regression coverage for sentinel.allowlist's benign-path matching."""

from sentinel.allowlist import is_benign_path, is_own_proc_maps, is_sensitive_path
from sentinel.sandbox import StraceEvent, strace_notable_openat_events


def test_bare_directory_open_of_allowlisted_prefix_is_benign():
    # os.walk/glob/iterdir on the skill's own root opens "/skill" (no trailing
    # slash) as a directory - must match, not just "/skill/<file>". Found
    # flagging real skills HIGH during the launch scan for listing their own
    # directory.
    assert is_benign_path("/skill")
    assert is_benign_path("/skill/scripts/format.py")


def test_unrelated_path_is_not_benign():
    assert not is_benign_path("/root/.ssh/id_rsa")


def test_etc_passwd_is_not_benign():
    # Issue #29: NSS noise used to hide a skill-authored open of /etc/passwd.
    assert is_sensitive_path("/etc/passwd")
    assert not is_benign_path("/etc/passwd")
    assert not is_benign_path("/etc/shadow")


def test_sensitive_proc_paths_are_not_benign():
    for path in (
        "/proc/self/environ",
        "/proc/1/environ",
        "/proc/self/task/1/environ",
        "/proc/self/cmdline",
        "/proc/42/cmdline",
        "/proc/self/maps",
        "/proc/self/mem",
        "/proc/9/mem",
    ):
        assert is_sensitive_path(path), path
        assert not is_benign_path(path), path


def test_harmless_proc_sys_and_dev_startup_paths_stay_benign():
    for path in (
        "/proc/cpuinfo",
        "/proc/meminfo",
        "/proc/self/cgroup",
        "/proc/66/cgroup",
        "/proc/version_signature",
        "/sys/fs/cgroup/memory.max",
        "/dev/null",
        "/dev/urandom",
        "/dev/pts/0",
        "/tmp/scratch.txt",
        "/scratch/runtime.jsonl",
        "/etc/hosts",
        "/etc/resolv.conf",
    ):
        assert is_benign_path(path), path


def test_sensitive_dev_nodes_are_not_benign():
    assert not is_benign_path("/dev/mem")
    assert not is_benign_path("/dev/sda")
    assert not is_benign_path("/dev/kmsg")
    assert not is_benign_path("/dev/shm/stolen")
    assert is_benign_path("/dev/shm/sem.y1r9U1")


def test_proc_root_aliases_are_classified_as_the_real_path():
    assert not is_benign_path("/proc/self/root/etc/passwd")
    assert is_sensitive_path("/proc/self/root/etc/passwd")
    assert not is_benign_path("/proc/self/root/etc/hostname")
    assert not is_benign_path("/proc/1/root/etc/shadow")
    assert not is_benign_path("/proc/self/root/../etc/passwd")
    assert is_benign_path("/proc/self/root/usr/lib/python3.12/os.py")


def test_sandbox_trace_logs_are_not_benign():
    assert not is_benign_path("/scratch/strace.log")
    assert not is_benign_path("/scratch/mitm.log")
    assert is_benign_path("/scratch/runtime.jsonl")
    assert is_benign_path("/scratch/skill-tmp.txt")


def test_own_pid_maps_is_runtime_noise_but_other_maps_are_not():
    assert is_own_proc_maps("/proc/66/maps", "66")
    assert not is_own_proc_maps("/proc/1/maps", "66")
    assert not is_own_proc_maps("/proc/self/maps", "66")


def _openat(path: str, pid: str = "66") -> StraceEvent:
    return StraceEvent(
        pid=pid,
        timestamp="00:00:00.000000",
        syscall="openat",
        raw_args=f'AT_FDCWD, "{path}", O_RDONLY|O_CLOEXEC',
        result="3",
    )


def test_notable_openat_keeps_passwd_and_environ_and_drops_node_own_maps():
    events = [
        _openat("/etc/passwd"),
        _openat("/proc/self/environ"),
        _openat("/proc/66/maps", pid="66"),
        _openat("/usr/lib/python3.12/os.py"),
        _openat("/dev/null"),
    ]
    notable = {e.raw_args for e in strace_notable_openat_events(events)}
    assert any("/etc/passwd" in args for args in notable)
    assert any("/proc/self/environ" in args for args in notable)
    assert not any("/proc/66/maps" in args for args in notable)
    assert not any("/usr/lib/python3.12/os.py" in args for args in notable)
    assert not any("/dev/null" in args for args in notable)
