"""Two-identity BOLA / IDOR executor (evidence-based authorization testing).

Broken Object Level Authorization can only be demonstrated by *comparing*
access across identities — never from a single 200 response. This tool requests
the same object URL as:

    identity A  (CYBRIENT_ID1_*)
    identity B  (CYBRIENT_ID2_*)
    unauthenticated  (no auth header at all)

and reasons over the three responses:

  * If fewer than two authorized identities are configured  → not_tested.
  * If A cannot read the resource (non-200)                 → inconclusive.
  * If B (a different identity) gets ~the same body as A AND the
    unauthenticated request is denied (401/403/redirect or a different body)
      → SUSPECTED BOLA: an access-controlled resource is readable across
        identities. (Capped at "suspected" — proving the data is private and
        identity-specific needs app knowledge we don't have generically.)
  * If B is denied (401/403)                                → not_vulnerable.
  * If the unauthenticated request also returns the same body → inconclusive
    (the resource is simply public, not a vulnerability).

Credentials are read from the environment via auth.profiles; they are never
logged (evidence stores status codes and short, length-bounded snippets).
"""
from __future__ import annotations

import difflib

from core.safe_http import make_client

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools.http_headers import DEFAULT_HEADERS
from auth.profiles import load_profiles_from_env


class BolaTool:
    name = "bola"

    def __init__(self, scope, identities=None):
        self.scope = scope
        # Identities can be injected (tests) or loaded from env.
        if identities is None:
            _primary, identities = load_profiles_from_env()
        self.identities = identities or []

    @staticmethod
    def _similar(a: str, b: str) -> float:
        a, b = (a or "")[:20000], (b or "")[:20000]
        if not a and not b:
            return 1.0
        return difflib.SequenceMatcher(None, a, b).ratio()

    @staticmethod
    def _snippet(body: str) -> str:
        return (body or "")[:120].replace("\n", " ")

    async def _get(self, client, url, auth_headers):
        headers = dict(DEFAULT_HEADERS)
        headers.update(auth_headers)
        try:
            r = await client.get(url, headers=headers)
            return {"status": r.status_code, "body": r.text,
                    "len": len(r.text or ""),
                    "location": r.headers.get("location", "")}
        except Exception as exc:
            return {"status": None, "body": "", "len": 0, "error": str(exc)}

    async def execute(self, url: str, parameter: str = None):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        if len(self.identities) < 2:
            return {
                "success": True, "candidate": False, "validated": False,
                "category": "idor", "url": url, "parameter": parameter,
                "verification": "not_tested",
                "reason": ("BOLA/IDOR not tested: two authorized identities are "
                           "required (configure CYBRIENT_ID1_* and CYBRIENT_ID2_*)."),
            }

        id_a, id_b = self.identities[0], self.identities[1]
        async with make_client(self.scope, timeout=10, follow_redirects=False) as client:
            resp_a = await self._get(client, url, id_a.headers())
            resp_b = await self._get(client, url, id_b.headers())
            resp_u = await self._get(client, url, {})

        verification, candidate, validated, severity, reason = self._verdict(
            resp_a, resp_b, resp_u
        )

        return {
            "success": True,
            "candidate": candidate,
            "validated": validated,
            "category": "idor",
            "url": url,
            "parameter": parameter,
            "verification": verification,
            "severity": severity,
            "reason": reason,
            "evidence": {
                "request": f"GET {url} as [A={id_a.name}] vs [B={id_b.name}] vs [unauth]",
                "response_snippet": (
                    f"A: HTTP {resp_a['status']} (len {resp_a['len']}) | "
                    f"B: HTTP {resp_b['status']} (len {resp_b['len']}) | "
                    f"unauth: HTTP {resp_u['status']} (len {resp_u['len']}) | "
                    f"sim(A,B)={self._similar(resp_a['body'], resp_b['body']):.2f} "
                    f"sim(A,unauth)={self._similar(resp_a['body'], resp_u['body']):.2f} | "
                    f"A~{self._snippet(resp_a['body'])}"
                ),
            },
        }

    def _verdict(self, a, b, u):
        """Return (verification, candidate, validated, severity, reason)."""
        if a["status"] != 200 or not a["body"]:
            return ("inconclusive", False, False, "info",
                    "Identity A could not read the resource (no 200 baseline) — "
                    "cannot compare cross-identity access.")

        sim_ab = self._similar(a["body"], b["body"])
        sim_au = self._similar(a["body"], u["body"])
        unauth_denied = (u["status"] in (401, 403)
                         or (u["status"] in (301, 302, 303, 307, 308))
                         or sim_au < 0.9)

        if b["status"] in (401, 403):
            return ("not_vulnerable", False, False, "info",
                    "Identity B is denied (HTTP %s) — object-level authorization "
                    "appears enforced." % b["status"])

        if b["status"] == 200 and sim_ab >= 0.95:
            if unauth_denied:
                return ("suspected", True, False, "high",
                        "Identity B reads the same resource as identity A "
                        f"(response similarity {sim_ab:.2f}) while unauthenticated "
                        f"access is blocked (HTTP {u['status']}) — suspected BOLA: "
                        "an access-controlled object is readable across identities. "
                        "Confirm the data is private to A.")
            return ("inconclusive", False, False, "info",
                    "Identities A and B see the same content, but so does an "
                    "unauthenticated request — the resource is likely public, "
                    "not a BOLA.")

        return ("inconclusive", False, False, "info",
                "Cross-identity responses differ (A/B similarity "
                f"{sim_ab:.2f}); no clear BOLA signal.")
