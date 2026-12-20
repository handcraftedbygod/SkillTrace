"""Release tag and package version checks."""

from pathlib import Path

import pytest

from sentinel.release import (
    check_tag_matches_package,
    normalize_release_tag,
    read_pyproject_version,
    versions_match,
)

ROOT = Path(__file__).resolve().parent.parent


def test_normalize_release_tag_strips_v_prefix_and_ref():
    assert normalize_release_tag("v1.2.3") == "1.2.3"
    assert normalize_release_tag("refs/tags/v1.2.3") == "1.2.3"
    assert normalize_release_tag("1.2.3") == "1.2.3"


def test_versions_match_accepts_v_prefixed_tag():
    assert versions_match("v0.1.1", "0.1.1")
    assert not versions_match("v0.1.2", "0.1.1")


def test_read_pyproject_version_matches_repo():
    assert read_pyproject_version(ROOT / "pyproject.toml") == "0.1.1"


def test_check_tag_matches_package_accepts_current_version():
    assert check_tag_matches_package("v0.1.1", pyproject=ROOT / "pyproject.toml") == "0.1.1"


def test_check_tag_matches_package_rejects_mismatch():
    with pytest.raises(ValueError, match="does not match"):
        check_tag_matches_package("v9.9.9", pyproject=ROOT / "pyproject.toml")
