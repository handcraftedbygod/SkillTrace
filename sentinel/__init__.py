"""SkillTrace — a behavioral scanner for agent skills (Claude, Cursor, Codex, Grok)."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("skilltrace")
except PackageNotFoundError:  # running from a source tree with no install
    __version__ = "dev"
