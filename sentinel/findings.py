"""Shared finding/severity types used by both the static heuristics pass and the report."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


class Confidence(Enum):
    """How certain the detection is, independent of severity (how bad if true)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class Finding:
    """A single observation, static or behavioral, feeding into the report."""

    category: str
    severity: Severity
    summary: str
    confidence: Confidence = Confidence.MEDIUM
    mitre_technique: str = ""
    detail: str = ""
    source: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity.value,
            "summary": self.summary,
            "confidence": self.confidence.value,
            "mitre_technique": self.mitre_technique,
            "detail": self.detail,
            "source": self.source,
            "extra": self.extra,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        confidence_raw = data.get("confidence", Confidence.MEDIUM.value)
        try:
            confidence = Confidence(confidence_raw)
        except ValueError:
            confidence = Confidence.MEDIUM
        extra = data.get("extra")
        return cls(
            category=str(data.get("category", "")),
            severity=Severity(str(data.get("severity", Severity.LOW.value))),
            summary=str(data.get("summary", "")),
            confidence=confidence,
            mitre_technique=str(data.get("mitre_technique", "")),
            detail=str(data.get("detail", "")),
            source=str(data.get("source", "")),
            extra=extra if isinstance(extra, dict) else {},
        )
