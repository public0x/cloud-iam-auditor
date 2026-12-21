"""Shared data models used by audit rules and report renderers."""

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Normalized finding severity."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True, slots=True)
class Finding:
    """A single explainable security finding."""

    rule_id: str
    title: str
    severity: Severity
    resource: str
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""

    def __post_init__(self) -> None:
        if not self.rule_id.strip():
            raise ValueError("rule_id must not be empty")
        if not self.title.strip():
            raise ValueError("title must not be empty")
        if not self.resource.strip():
            raise ValueError("resource must not be empty")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        result = asdict(self)
        result["severity"] = self.severity.value
        return result
