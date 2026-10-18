"""Task-specific LLM dispatch — exercises the model router per task.

Each planning task (classify / hypothesize / plan / analyze / verify / report)
is routed to its configured model via ModelRouter.provider_for(task), so a
cheap model can classify endpoints while a strong model verifies ambiguous
evidence. Every helper degrades to a deterministic fallback when no router /
model is configured, so the system works offline and without API keys.

False-positive safety: `verify_finding` can only KEEP or DOWNGRADE a tool's
verdict — an LLM alone can never upgrade a finding to "confirmed" (that needs
reproducible tool evidence).
"""
from __future__ import annotations

# Endpoint classes the classifier may choose from (kept in sync with policy).
from agent import applicability as _A

_CLASSES = [
    _A.STATIC, _A.LOGIN, _A.LOGOUT, _A.REGISTER, _A.PASSWORD_RESET, _A.MFA,
    _A.PROFILE, _A.SEARCH, _A.OBJECT_LOOKUP, _A.READ_API, _A.FILE_UPLOAD,
    _A.FILE_DOWNLOAD, _A.ADMIN, _A.TRANSACTION, _A.GRAPHQL, _A.REDIRECT,
    _A.WEBHOOK, _A.UNKNOWN,
]
_VERDICTS = ("confirmed", "probable", "suspected", "inconclusive", "refuted", "not_tested")


class TaskLLM:
    def __init__(self, router=None):
        self.router = router

    def _provider(self, task: str):
        if self.router is None:
            return None
        try:
            if not self.router.model_for(task):
                return None
            return self.router.provider_for(task)
        except Exception:
            return None

    def has_distinct_verify(self) -> bool:
        """True only when a verify-specific model differs from the plan model —
        used to avoid doubling LLM calls on single-model setups."""
        if self.router is None:
            return False
        try:
            return (self.router.model_for("verify")
                    and self.router.model_for("verify") != self.router.model_for("plan"))
        except Exception:
            return False

    async def _ask(self, task: str, system: str, user: str):
        prov = self._provider(task)
        if prov is None:
            return None, None
        try:
            resp = await prov.chat(
                messages=[{"role": "system", "content": system},
                          {"role": "user", "content": user}],
                tools=None)
            content = (resp or {}).get("content", "") or ""
            return content, getattr(prov, "model", "?")
        except Exception:
            return None, None

    # ------------------------------------------------------------- classify
    async def classify_endpoint(self, description: str, fallback: str):
        """Refine an endpoint classification. Falls back to the rule-based
        result when no classify model is configured or the reply is unusable."""
        content, model = await self._ask(
            "classify",
            "You are a web endpoint classifier. Reply with EXACTLY one class "
            "from this list and nothing else: " + ", ".join(_CLASSES),
            f"Classify this endpoint:\n{description}\nClass:")
        if not content:
            return fallback, "rule-based"
        low = content.strip().lower()
        for cls in _CLASSES:
            if cls in low:
                return cls, f"llm:{model}"
        return fallback, "rule-based (llm reply unusable)"

    # --------------------------------------------------------------- verify
    async def verify_finding(self, tool_status: str, summary: str):
        """Second-opinion verification. Returns a verdict that NEVER upgrades
        beyond the tool's evidence: an LLM alone cannot produce 'confirmed'."""
        content, model = await self._ask(
            "verify",
            "You verify security findings from request/response evidence. "
            "Reply with EXACTLY one word: " + ", ".join(_VERDICTS),
            f"Tool verdict: {tool_status}\nEvidence summary: {summary}\nYour verdict:")
        if not content:
            return None  # no change
        low = content.strip().lower()
        verdict = next((v for v in _VERDICTS if v in low), None)
        if verdict is None:
            return None
        # FP-safety clamp: LLM may keep or DOWNGRADE, never upgrade to confirmed
        # unless the tool itself already confirmed it.
        rank = {"refuted": 0, "not_tested": 0, "inconclusive": 1,
                "suspected": 2, "probable": 3, "confirmed": 4}
        if rank.get(verdict, 2) > rank.get(tool_status, 2):
            return tool_status  # refuse the upgrade
        return verdict

    # ------------------------------------------- analyze / hypothesize / report
    async def analyze_evidence(self, summary: str):
        content, _ = await self._ask(
            "analyze", "You analyze HTTP response evidence succinctly.",
            f"Summarise the security relevance of:\n{summary}")
        return content  # may be None (optional)

    async def generate_report(self, findings_summary: str):
        content, _ = await self._ask(
            "report", "You write concise, factual security report prose.",
            f"Write an executive summary for these findings:\n{findings_summary}")
        return content

    async def generate_hypotheses(self, context: str):
        content, _ = await self._ask(
            "hypothesize", "You propose security test hypotheses with rationale.",
            f"Given this application context, list candidate tests:\n{context}")
        return content
