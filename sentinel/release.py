"""Release helpers: keep a git tag and the packaged version in lockstep."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    import tomllib as _toml
except ModuleNotFoundError:  # pragma: no cover - Python 3.10
    import tomli as _toml

from sentinel import __version__


def normalize_release_tag(tag: str) -> str:
    """Return the version string encoded in a tag such as v1.2.3 or refs/tags/v1.2.3."""
    value = tag.strip()
    if value.startswith("refs/tags/"):
        value = value[len("refs/tags/") :]
    if value.startswith("v"):
        value = value[1:]
    return value


def read_pyproject_version(path: Path | None = None) -> str:
    pyproject = path or Path("pyproject.toml")
    data = _toml.loads(pyproject.read_text(encoding="utf-8"))
    version = data.get("project", {}).get("version")
    if not version:
        raise ValueError(f"{pyproject} is missing project.version")
    return str(version)


def versions_match(tag: str, version: str) -> bool:
    return normalize_release_tag(tag) == version.strip()


def check_tag_matches_package(tag: str, *, pyproject: Path | None = None) -> str:
    """Raise ValueError if tag, pyproject.toml, and the installed package disagree."""
    expected = read_pyproject_version(pyproject)
    normalized = normalize_release_tag(tag)
    if normalized != expected:
        raise ValueError(
            f"tag {tag!r} does not match pyproject.toml version {expected!r}"
        )
    if __version__ not in {expected, "dev"}:
        raise ValueError(
            f"installed skilltrace version {__version__!r} does not match {expected!r}"
        )
    return expected


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check that a release tag matches the package version")
    parser.add_argument("tag", help="Git tag, for example v0.1.1")
    parser.add_argument("--pyproject", type=Path, default=Path("pyproject.toml"))
    args = parser.parse_args(argv)
    try:
        version = check_tag_matches_package(args.tag, pyproject=args.pyproject)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
