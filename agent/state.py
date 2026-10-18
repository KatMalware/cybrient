from datetime import datetime, timezone
from urllib.parse import urlparse
from agent.attack_surface import AttackSurface
from agent.attack_graph import AttackGraph
from agent.findings import Finding


class AgentState:

    @staticmethod
    def _normalize_url_path(url: str) -> str:
        """Normalize a URL to its path component for deduplication.
        Strips query params, trailing slashes, lowercases."""
        if not url:
            return ""
        parsed = urlparse(url)
        return parsed.path.rstrip("/").lower()

    def __init__(self, target: str):
        self.target = target

        # Planner history
        self.actions = []

        # Tool observations
        self.observations = []

        # Real-time ReAct Thoughts stream
        self.thoughts = []

        # Cybrient Hierarchical Attack Graph
        self.graph = AttackGraph(target)

        # Attack surface
        self.attack_surface = AttackSurface(target)

        # Security findings
        self.findings: list[Finding] = []

        # Prioritised exploitation queue (built by agents.reconciler at end of run)
        self.exploitation_queue: list[dict] = []

        # Per-endpoint coverage ledger (built by agents.coverage_ledger at end of run)
        self.coverage_ledger: dict = {}

        # Security test results
        self.security_results = []

        # ── Monotonic progress tracking ──
        # Set of (tool, normalized_path, parameter, method) tuples.
        # An attempted task is progress — regardless of finding outcome.
        self.attempted_tasks: set[tuple[str, str, str, str]] = set()

    def mark_attempted(
        self,
        tool: str,
        url: str = "",
        parameter: str = "-",
        method: str = "GET",
        phase: str = "unknown",
    ):
        """Record a task as attempted so the planner never re-selects it."""
        norm_path = self._normalize_url_path(url)
        key = (tool, norm_path, parameter or "-", method.upper())
        self.attempted_tasks.add(key)
        print(f"📌 [Attempted] {key}")

    def is_attempted(
        self,
        tool: str,
        url: str = "",
        parameter: str = "-",
        method: str = "GET",
    ) -> bool:
        """Check if a task identity has already been attempted."""
        norm_path = self._normalize_url_path(url)
        key = (tool, norm_path, parameter or "-", method.upper())
        return key in self.attempted_tasks

    def add_thought(self, reasoning: str, step: int = 0):
        """Record real-time Cybrient ReAct reasoning step."""
        thought_entry = {
            "step": step,
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S"),
            "thought": reasoning
        }
        self.thoughts.append(thought_entry)
        print(f"💭 [Cybrient ReAct Thought]: {reasoning}")

    def add_action(self, action):
        self.actions.append(action)

    def add_observation(self, observation):
        self.observations.append(observation)
        result = observation.get("result")
        if isinstance(result, dict):
            self.attack_surface.update(result)
            
            # Sync graph endpoints & parameters
            if "endpoints" in result:
                for ep in result["endpoints"]:
                    self.graph.add_endpoint(ep)
            if "parameters" in result:
                for param in result["parameters"]:
                    self.graph.add_parameter(self.target, param)

    def add_security_result(self, result):
        if not isinstance(result, dict):
            return
        self.security_results.append(result)

    def add_finding(self, finding: Finding):
        if not isinstance(finding, Finding):
            raise TypeError("finding must be a Finding instance")

        # Deduplicate
        for f in self.findings:
            if f.title == finding.title and f.url == finding.url and f.parameter == finding.parameter:
                return

        self.findings.append(finding)

        # Sync with attack graph
        self.graph.set_vulnerability(
            category=finding.category,
            endpoint_path=finding.url,
            param_name=finding.parameter,
            severity=finding.severity
        )

    def finding_count(self):
        return len(self.findings)

    def summary(self):
        return {
            "target": self.target,
            "actions": self.actions,
            "observations": len(self.observations),
            "thoughts": self.thoughts[-20:],  # Recent 20 thoughts for real-time feed
            "graph": self.graph.to_dict(),
            "attack_surface": self.attack_surface.summary(),
            "security_results": self.security_results,
            "findings": [
                {
                    "title": finding.title,
                    "category": finding.category,
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "url": finding.url,
                    "parameter": finding.parameter,
                    "description": finding.description,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                    "poc": getattr(finding, "poc", ""),
                    "fix_patch": getattr(finding, "fix_patch", ""),
                    "status": finding.status
                }
                for finding in self.findings
            ],
            "exploitation_queue": getattr(self, "exploitation_queue", []),
            "coverage_ledger": getattr(self, "coverage_ledger", {}),
        }
