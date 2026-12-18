"""SkillTrace checks agent skills for Claude, Cursor, Codex, and Grok."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("skilltrace")
except PackageNotFoundError:  # running from a source tree with no install
    __version__ = "dev"
