"""Evidence model -- kept wire-compatible with the `deadreckon` family.

All three engines (`deadreckon` core, `deadreckon-extended`, and this one) emit the
same Finding / EvidenceBundle shape so the planned orchestrator can merge their
output into one timeline. (The long-term plan is to extract this into a shared
package; until then the shape is mirrored exactly, field for field.)

This file is a verbatim copy of `deadreckon-extended`'s evidence model. Do not
drift it: the point of the family is that a merger can treat every engine's
findings identically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


_SEVERITY_ORDER = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    step: str
    severity: Severity
    title: str
    detail: str
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
        }


@dataclass
class EvidenceBundle:
    scenario: str
    subject: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    sources: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def add_finding(
        self,
        step: str,
        severity: Severity,
        title: str,
        detail: str,
        evidence: list[dict[str, Any]] | None = None,
    ) -> None:
        self.findings.append(Finding(step, severity, title, detail, evidence or []))

    def record_source(self, kind: str, ref: str, detail: str) -> None:
        """Transparency: every input read is recorded (file path, query, …)."""
        self.sources.append({"kind": kind, "ref": ref, "detail": detail})

    def highest_severity(self) -> str | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: _SEVERITY_ORDER[f.severity]).severity.value

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "subject": self.subject,
            "highest_severity": self.highest_severity(),
            "findings": [f.to_dict() for f in self.findings],
            "sources": self.sources,
            "errors": self.errors,
        }
