"""Hypothesis-driven planning engine (evidence-based, adaptive, offline).

This is the "brain" that turns the normalized endpoint inventory + the
applicability policy into an *adaptive* plan: it forms typed security
hypotheses (each with evidence, a prior confidence, impact and cost), ranks
them by expected value against a request budget, hands the next test to the
executor, interprets the result, updates confidence/status, and re-ranks — so
a negative result lowers that hypothesis's confidence instead of spawning
endless payload variations, and a confirmed injection can raise related ones.

It is pure Python and deterministic: it needs no LLM and no network, so it is
fully unit-testable offline. An LLM can later refine priors/rationale, but the
engine stands on its own (and the policy decides *what is even applicable*).

Status lifecycle:
    proposed → selected → {confirmed | probable | suspected | refuted
                           | inconclusive | not_tested}
    blocked  (preconditions unmet, e.g. BOLA without two identities)
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional

from agent.endpoint_inventory import build_inventory
from agent import applicability as A


# ---- status constants ----
PROPOSED = "proposed"
SELECTED = "selected"
CONFIRMED = "confirmed"
PROBABLE = "probable"
SUSPECTED = "suspected"
REFUTED = "refuted"
INCONCLUSIVE = "inconclusive"
NOT_TESTED = "not_tested"
BLOCKED = "blocked"

_RESOLVED = {CONFIRMED, PROBABLE, SUSPECTED, REFUTED, INCONCLUSIVE, NOT_TESTED, BLOCKED}

# Impact weight per vulnerability class (drives ranking + severity).
_IMPACT = {
    "sqli": 0.9, "blind_sqli": 0.9, "nosqli": 0.85, "cmdi": 1.0, "ssti": 1.0,
    "ssrf": 0.85, "xxe": 0.95, "deserialization": 0.95, "lfi": 0.8,
    "bola": 0.8, "idor": 0.8, "auth": 0.7, "xss": 0.6, "open_redirect": 0.4,
    "csrf": 0.5, "business_logic": 0.7, "graphql": 0.5, "file_upload": 0.8,
    "rate_limit": 0.4, "headers": 0.3, "fingerprint": 0.1, "secrets": 0.9,
}
# Approx request cost per tool (used in expected-value denominator).
_COST = {
    "sqli": 8, "blind_sqli": 8, "nosqli": 6, "cmdi": 10, "ssti": 6, "ssrf": 6,
    "xxe": 4, "deserialization": 4, "lfi": 6, "bola": 3, "xss": 6, "auth": 5,
    "open_redirect": 4, "csrf": 1, "business_logic": 4, "graphql": 2,
    "file_upload": 3, "rate_limit": 5, "headers": 1, "fingerprint": 1,
    "secrets": 1,
}


@dataclass
class Evidence:
    source: str          # inventory | policy | tool_result | baseline
    detail: str
    supports: bool = True  # True = supports the hypothesis, False = weakens it


@dataclass
class Hypothesis:
    id: str
    endpoint_url: str
    method: str
    endpoint_class: str
    vuln_class: str
    rationale: str
    prior: float
    confidence: float
    impact: float
    cost: int
    param: Optional[str] = None
    location: Optional[str] = None
    status: str = PROPOSED
    requires_identities: int = 0
    evidence: list = field(default_factory=list)

    def score(self) -> float:
        """Expected value for selection: high-impact, plausible tests win, with
        request cost as a gentle tiebreaker (NOT a dominating divisor — we must
        not let a trivial cheap check outrank a high-impact one). Resolved or
        blocked hypotheses score 0 (never re-selected)."""
        if self.status != PROPOSED:
            return 0.0
        plausibility = 0.25 + 0.75 * self.confidence
        return (self.impact * plausibility) / (1.0 + 0.1 * self.cost)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["score"] = round(self.score(), 4)
        return d


class RequestBudget:
    """Bounded request budget; the engine stops selecting once it's spent."""
    def __init__(self, max_requests: int = 200):
        self.max_requests = max_requests
        self.spent = 0

    def can_afford(self, cost: int) -> bool:
        return self.max_requests is None or (self.spent + cost) <= self.max_requests

    def charge(self, cost: int):
        self.spent += cost

    @property
    def remaining(self):
        return None if self.max_requests is None else self.max_requests - self.spent


class PlanningEngine:
    """Adaptive, evidence-driven planner over the applicability policy."""

    # Below this expected-value score, remaining tests aren't worth running.
    MIN_SCORE = 0.01

    def __init__(self, target: str, identities: int = 0,
                 max_requests: int = 200, memory=None):
        self.target = target
        self.identities = identities
        self.budget = RequestBudget(max_requests)
        self.hypotheses: dict[str, Hypothesis] = {}
        self.trace: list[dict] = []
        self._seq = 0
        # Optional persistent per-target memory (memory.store.ScanMemory). Used
        # only to NUDGE priors from this target's history — never as proof.
        self.memory = memory

    # ---------------------------------------------------------------- ingest
    def ingest(self, surface: dict) -> int:
        """Build hypotheses from the endpoint inventory + applicability policy.

        Idempotent-ish: only adds hypotheses whose (endpoint, tool, param) key
        is new, so it can be called again as the surface grows (re-planning)."""
        inventory = build_inventory(surface, self.target)
        added = 0
        for ep in inventory:
            ep.classification = A.classify(ep)
            for d in A.plan_for_endpoint(ep, self.identities):
                # policy blocks (e.g. BOLA w/o identities) are recorded, not run
                if d.status not in ("planned", "blocked"):
                    continue
                key = f"{ep.method}:{ep.path}:{d.tool}:{d.param or '-'}"
                if key in self.hypotheses:
                    continue
                impact = _IMPACT.get(d.tool, 0.5)
                cost = _COST.get(d.tool, 4)
                prior = 0.35 + 0.25 * impact  # plausible prior, impact-weighted
                evidence = [Evidence("policy", d.reason, supports=True)]

                # Learned prior from THIS target's history (bounded ±0.15 — it
                # prioritises, it is not proof the target is vulnerable now).
                confidence = prior
                if self.memory is not None:
                    hist = self.memory.prior_for(self.target, ep.classification, d.tool)
                    if hist is not None:
                        confidence = max(0.05, min(0.95, prior + (hist - 0.5) * 0.3))
                        evidence.append(Evidence(
                            "history",
                            f"past outcomes on this target give plausibility "
                            f"{hist:.2f} → prior adjusted to {confidence:.2f}",
                            supports=(hist >= 0.5)))

                hyp = Hypothesis(
                    id=key,
                    endpoint_url=ep.url,
                    method=ep.method,
                    endpoint_class=ep.classification,
                    vuln_class=d.tool,
                    rationale=d.reason,
                    prior=round(prior, 3),
                    confidence=round(confidence, 3),
                    impact=impact,
                    cost=cost,
                    param=d.param,
                    location=d.location,
                    requires_identities=2 if d.tool == "bola" else 0,
                    status=(BLOCKED if d.status == "blocked" else PROPOSED),
                    evidence=evidence,
                )
                self.hypotheses[key] = hyp
                added += 1
        self._log("ingest", f"added {added} hypotheses from {len(inventory)} endpoints")
        return added

    # ------------------------------------------------------------ next action
    def next_action(self) -> Optional[dict]:
        """Return the next test to run, or None with a logged stop reason."""
        candidates = [h for h in self.hypotheses.values() if h.status == PROPOSED]
        if not candidates:
            self._log("stop", "no proposed hypotheses remain — testing complete")
            return None

        ranked = sorted(candidates, key=lambda h: h.score(), reverse=True)

        # All remaining tests below the value floor → stop.
        if ranked[0].score() < self.MIN_SCORE:
            self._log("stop", "remaining hypotheses have low expected value")
            return None

        # Pick the highest-scored hypothesis the budget can still afford. A
        # too-expensive top pick must not stall cheaper, still-valuable tests.
        top = next((h for h in ranked
                    if h.score() >= self.MIN_SCORE and self.budget.can_afford(h.cost)),
                   None)
        if top is None:
            self._log("stop", f"request budget exhausted "
                              f"(spent {self.budget.spent}/{self.budget.max_requests}, "
                              f"cheapest remaining test too expensive)")
            return None

        top.status = SELECTED
        self.budget.charge(top.cost)
        alt = [h.id for h in ranked[1:4]]
        self._log("select", f"{top.vuln_class} on {top.method} {top.endpoint_class}"
                            + (f" param={top.param}" if top.param else ""),
                  hyp=top.id, score=round(top.score() or top.impact, 4),
                  alternatives_deferred=alt, reason=top.rationale)
        return {
            "hypothesis_id": top.id,
            "tool": top.vuln_class,
            "url": top.endpoint_url,
            "parameter": top.param,
            "location": top.location,
            "method": top.method,
            "reason": top.rationale,
        }

    # --------------------------------------------------------- record result
    def record_result(self, hyp_id: str, result: dict):
        """Interpret a tool result and update the hypothesis (adaptive)."""
        hyp = self.hypotheses.get(hyp_id)
        if not hyp:
            return
        verification = (result or {}).get("verification")
        validated = bool((result or {}).get("validated"))
        candidate = bool((result or {}).get("candidate"))
        success = bool((result or {}).get("success", True))

        if validated or verification == "confirmed":
            hyp.status, hyp.confidence = CONFIRMED, 0.97
            hyp.evidence.append(Evidence("tool_result", "validated by tool", True))
            self._adapt_on_confirm(hyp)
        elif verification == "probable":
            hyp.status, hyp.confidence = PROBABLE, 0.75
            hyp.evidence.append(Evidence("tool_result", "probable", True))
        elif verification == "suspected" or (candidate and not validated):
            hyp.status, hyp.confidence = SUSPECTED, 0.6
            hyp.evidence.append(Evidence("tool_result", "suspected / candidate", True))
        elif verification in ("not_tested",):
            hyp.status, hyp.confidence = NOT_TESTED, hyp.confidence
            hyp.evidence.append(Evidence("tool_result", "preconditions unmet", False))
        elif verification == "inconclusive" or not success:
            hyp.status, hyp.confidence = INCONCLUSIVE, max(0.2, hyp.confidence - 0.2)
            hyp.evidence.append(Evidence("tool_result", "inconclusive", False))
        else:
            # Clean negative: the test ran and found nothing. Lower confidence
            # and REFUTE — do NOT spawn endless payload variants.
            hyp.status, hyp.confidence = REFUTED, max(0.05, hyp.confidence - 0.4)
            hyp.evidence.append(Evidence("tool_result", "no vulnerability signal", False))

        self._log("result", f"{hyp.vuln_class} → {hyp.status} (conf {hyp.confidence})",
                  hyp=hyp.id)

    def _adapt_on_confirm(self, hyp: Hypothesis):
        """A confirmed injection on an endpoint makes related classes on the
        SAME endpoint more plausible — raise their priority (re-planning)."""
        related = {
            "sqli": ("blind_sqli", "nosqli"),
            "xss": ("dom_xss",),
            "ssrf": ("open_redirect",),
        }.get(hyp.vuln_class, ())
        for other in self.hypotheses.values():
            if (other.endpoint_url == hyp.endpoint_url
                    and other.vuln_class in related
                    and other.status == PROPOSED):
                other.confidence = min(0.9, other.confidence + 0.2)
                other.evidence.append(Evidence(
                    "baseline",
                    f"{hyp.vuln_class} confirmed on same endpoint → raised prior",
                    True))

    # --------------------------------------------------------------- reports
    def summary(self) -> dict:
        buckets = {CONFIRMED: 0, PROBABLE: 0, SUSPECTED: 0, REFUTED: 0,
                   INCONCLUSIVE: 0, NOT_TESTED: 0, BLOCKED: 0, PROPOSED: 0,
                   SELECTED: 0}
        for h in self.hypotheses.values():
            buckets[h.status] = buckets.get(h.status, 0) + 1
        buckets["total"] = len(self.hypotheses)
        buckets["requests_spent"] = self.budget.spent
        buckets["requests_budget"] = self.budget.max_requests
        return buckets

    def ranked_plan(self) -> list:
        """Hypotheses sorted by expected value (for dry-run display)."""
        return sorted(self.hypotheses.values(),
                      key=lambda h: (h.status != BLOCKED, h.score()),
                      reverse=True)

    def plan_report(self) -> str:
        """Dry-run view: ranked hypotheses + estimated request cost + budget."""
        rows = self.ranked_plan()
        est = sum(h.cost for h in rows if h.status == PROPOSED)
        lines = [
            f"ADAPTIVE PLAN — {len(rows)} hypotheses, ~{est} requests estimated, "
            f"budget {self.budget.max_requests}, {self.identities} identities",
            "=" * 76,
            f"  {'score':>6}  {'impact':>6}  {'cost':>4}  status      test @ endpoint",
            "  " + "-" * 72,
        ]
        for h in rows:
            tgt = f"{h.vuln_class}" + (f"({h.param})" if h.param else "")
            lines.append(
                f"  {h.score():6.3f}  {h.impact:6.2f}  {h.cost:4d}  "
                f"{h.status:10s}  {tgt} @ [{h.method}] {h.endpoint_class}"
            )
        return "\n".join(lines)

    def trace_report(self) -> str:
        lines = [f"PLANNER TRACE — target {self.target}, "
                 f"budget {self.budget.spent}/{self.budget.max_requests} requests, "
                 f"{self.identities} identities", "=" * 72]
        for e in self.trace:
            extra = ""
            if e.get("alternatives_deferred"):
                extra = f"  (deferred: {', '.join(e['alternatives_deferred']) or '—'})"
            lines.append(f"[{e['kind']:7s}] {e['msg']}{extra}")
        return "\n".join(lines)

    def persist(self, memory=None):
        """Write this run's resolved outcomes + findings to persistent memory
        (metadata only — no payloads, bodies, or credentials)."""
        mem = memory or self.memory
        if mem is None or not getattr(mem, "enabled", False):
            return 0
        from urllib.parse import urlparse
        written = 0
        for h in self.hypotheses.values():
            if h.status in (PROPOSED, SELECTED):
                continue
            mem.record_outcome(self.target, h.endpoint_class, h.vuln_class, h.status)
            written += 1
            if h.status in (CONFIRMED, PROBABLE, SUSPECTED):
                path = urlparse(h.endpoint_url).path or "/"
                sev = "high" if h.impact >= 0.8 else ("medium" if h.impact >= 0.5 else "low")
                mem.record_finding(self.target, h.vuln_class, path,
                                   h.param or "-", sev, h.status)
        self._log("persist", f"wrote {written} outcomes to memory")
        return written

    def _log(self, kind, msg, **kw):
        self._seq += 1
        entry = {"seq": self._seq, "kind": kind, "msg": msg}
        entry.update(kw)
        self.trace.append(entry)
