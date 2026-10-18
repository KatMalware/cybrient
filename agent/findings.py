import json
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict
from datetime import datetime, timezone


@dataclass
class Finding:
    title: str
    category: str
    severity: str
    confidence: str
    url: str
    parameter: Optional[str] = None
    description: str = ""
    evidence: list = field(default_factory=list)
    remediation: str = ""
    status: str = "open"
    verification: str = "unverified"
    verification_detail: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    owasp_category: str = ""
    cwe_id: str = ""
    poc: str = ""
    reproduction_steps: list = field(default_factory=list)
    fix_patch: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    request_data: str = ""
    response_data: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


class FindingStore:
    def __init__(self):
        self._findings: List[Finding] = []

    def add(self, finding: Finding):
        # Deduplicate by url + parameter + category
        for existing in self._findings:
            if (
                existing.url == finding.url
                and existing.parameter == finding.parameter
                and existing.category == finding.category
            ):
                return
        self._findings.append(finding)

    def get_all(self) -> List[Finding]:
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        return sorted(self._findings, key=lambda f: sev_order.get(f.severity.lower(), 5))

    def get_by_severity(self, severity: str) -> List[Finding]:
        return [f for f in self._findings if f.severity.lower() == severity.lower()]

    def severity_counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self._findings:
            sev = f.severity.lower()
            if sev in counts:
                counts[sev] += 1
            else:
                counts["info"] += 1
        return counts

    def to_json(self) -> str:
        return json.dumps([f.to_dict() for f in self.get_all()], indent=2)
