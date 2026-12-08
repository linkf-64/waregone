"""Result types for the system (kernel, masquerade, anti-monitoring) checks."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("info", "suspicious", "malicious")


@dataclass
class SystemFinding:
    category: str            # "kernel" | "masquerade" | "anti_monitor"
    severity: str            # "info" | "suspicious" | "malicious"
    title: str
    detail: str = ""
    pid: int | None = None
    path: str | None = None
    score: int = 0
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SystemReport:
    findings: list[SystemFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)       # limits, missing permissions, skipped checks
    checks_run: list[str] = field(default_factory=list)
    elevated: bool = False                               # root / Administrator

    @property
    def flagged(self) -> list[SystemFinding]:
        return [f for f in self.findings if f.severity != "info"]

    def to_dict(self) -> dict:
        return {"elevated": self.elevated, "checks_run": self.checks_run, "notes": self.notes,
                "findings": [f.to_dict() for f in self.findings]}

    @classmethod
    def from_dict(cls, d: dict) -> SystemReport:
        """Rebuild a report from to_dict() output (for example from `waregone system --json`)."""
        known = set(SystemFinding.__dataclass_fields__)
        return cls(findings=[SystemFinding(**{k: v for k, v in f.items() if k in known})
                             for f in d.get("findings", [])],
                   notes=list(d.get("notes", [])), checks_run=list(d.get("checks_run", [])),
                   elevated=bool(d.get("elevated", False)))
