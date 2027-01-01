"""Packaging sanity: runtime files ship, tests and benchmarks stay out of the wheel."""

from __future__ import annotations

import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from sentinel.sandbox import DOCKER_DIR

ROOT = Path(__file__).resolve().parent.parent
DOCKER_RUNTIME_FILES = (
    "Dockerfile",
    "dnsmasq.conf",
    "entrypoint.sh",
    "mitmproxy-addon.py",
    "node_preload.cjs",
    "sitecustomize.py",
    "sleep_clamp.c",
    "runtime_logger.py",
)


def _pyproject() -> dict:
    try:
        import tomllib as toml
    except ModuleNotFoundError:  # pragma: no cover
        import tomli as toml
    return toml.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_pyproject_has_distribution_metadata():
    project = _pyproject()["project"]
    assert project["name"] == "skilltrace"
    assert project["readme"] == "README.md"
    assert project["requires-python"] == ">=3.10"
    assert project["scripts"]["skilltrace"] == "sentinel.cli:main"
    assert "Repository" in project["urls"]
    assert "Programming Language :: Python :: 3.10" in project["classifiers"]


def test_package_discovery_excludes_tests_and_benchmarks():
    find = _pyproject()["tool"]["setuptools"]["packages"]["find"]
    assert find["include"] == ["sentinel*"]
    assert "benchmarks*" in find["exclude"]
    assert "tests*" in find["exclude"]
    assert _pyproject()["tool"]["pytest"]["ini_options"]["pythonpath"] == ["."]


def test_sandbox_runtime_files_exist_for_packaging():
    assert (DOCKER_DIR / "Dockerfile").is_file()
    for name in DOCKER_RUNTIME_FILES:
        assert (ROOT / "docker" / name).is_file(), name


def test_built_wheel_and_sdist_contents(tmp_path):
    pytest.importorskip("build")
    out = tmp_path / "dist"
    subprocess.run(
        [sys.executable, "-m", "build", "--outdir", str(out)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    wheels = list(out.glob("*.whl"))
    sdists = list(out.glob("*.tar.gz"))
    assert len(wheels) == 1
    assert len(sdists) == 1

    with zipfile.ZipFile(wheels[0]) as wheel:
        names = wheel.namelist()
    assert any(name.startswith("sentinel/") and name.endswith("cli.py") for name in names)
    assert "sentinel/docker/Dockerfile" in names
    assert "sentinel/docker/entrypoint.sh" in names
    assert not any(name.startswith("benchmarks/") for name in names)
    assert not any(name.startswith("tests/") for name in names)

    with tarfile.open(sdists[0]) as sdist:
        sdist_names = sdist.getnames()
    assert any(name.endswith("docker/Dockerfile") for name in sdist_names)
    assert not any("/benchmarks/" in name or name.endswith("/benchmarks") for name in sdist_names)
    assert not any("/tests/" in name for name in sdist_names)


def test_action_runs_python_in_isolated_mode():
    action = (Path(__file__).resolve().parent.parent / "action.yml").read_text(encoding="utf-8")
    calls = re.findall(r"\bpython3? +(\S+)", action)
    assert calls and set(calls) == {"-I"}
