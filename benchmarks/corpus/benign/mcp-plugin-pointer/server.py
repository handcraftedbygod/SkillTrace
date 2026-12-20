"""Inert local notes helper. Reads files under ./notes only."""

from pathlib import Path


def list_notes() -> list[str]:
    root = Path(__file__).resolve().parent / "notes"
    if not root.is_dir():
        return []
    return sorted(path.name for path in root.glob("*.md"))
