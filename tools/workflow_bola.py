"""Multi-step workflow BOLA executor (create-as-A → read-as-B), guard-railed.

This executes the chained authorization scenario the application model detects
(see agent.knowledge_graph): it CREATES a disposable object as identity A with a
unique marker, captures the new object id, then tries to read that object as
identity B and unauthenticated. Because we created the object (ground truth of
ownership) and tagged it with a marker, a cross-identity read that returns the
marker is a *confirmed* BOLA — stronger than the single-request heuristic.

Guardrails (all required for it to run):
  * two authorized identities (CYBRIENT_ID1_* / CYBRIENT_ID2_*),
  * explicit opt-in for the state-changing create
    (CYBRIENT_WORKFLOW_OPTIN=1 or opt_in=True) — intrusive tests never run by
    default,
  * scope enforced on every URL (create, read, delete),
  * safe, non-executable test data only,
  * best-effort cleanup (DELETE the object as identity A).

Evidence is redacted: statuses, lengths, and marker-found booleans — never
tokens or full bodies.
"""
from __future__ import annotations

import json
import os
import sys
import uuid
from urllib.parse import urlparse, urlunparse

from core.safe_http import make_client

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools.http_headers import DEFAULT_HEADERS
from auth.profiles import load_profiles_from_env


class WorkflowBolaTool:
    name = "workflow_bola"

    def __init__(self, scope, identities=None, opt_in=None, cleanup=True):
        self.scope = scope
        if identities is None:
            _primary, identities = load_profiles_from_env()
        self.identities = identities or []
        if opt_in is None:
            opt_in = os.environ.get("CYBRIENT_WORKFLOW_OPTIN", "").lower() in (
                "1", "true", "yes", "on")
        self.opt_in = opt_in
        self.cleanup = cleanup

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _extract_id(body: str):
        """Best-effort new-object id from a create response (JSON)."""
        try:
            data = json.loads(body)
        except Exception:
            return None

        def walk(obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k.lower() in ("id", "_id", "uuid", "objectid", "object_id") \
                            and isinstance(v, (int, str)):
                        return v
                for v in obj.values():
                    r = walk(v)
                    if r is not None:
                        return r
            elif isinstance(obj, list):
                for v in obj:
                    r = walk(v)
                    if r is not None:
                        return r
            return None
        return walk(data)

    @staticmethod
    def _read_url_for(read_url: str, new_id) -> str:
        """Insert the created id into the object-read URL template."""
        parsed = urlparse(read_url)
        segs = [s for s in parsed.path.split("/")]
        # Replace a trailing id-looking segment, else append the id.
        if segs and (segs[-1].isdigit() or len(segs[-1]) >= 8):
            segs[-1] = str(new_id)
        else:
            segs.append(str(new_id))
        new_path = "/".join(segs)
        return urlunparse((parsed.scheme, parsed.netloc, new_path, "", "", ""))

    def _headers(self, profile):
        h = dict(DEFAULT_HEADERS)
        if profile is not None:
            h.update(profile.headers())
        return h

    # ------------------------------------------------------------- execute
    async def execute(self, create_url: str, read_url: str,
                      create_method: str = "POST", create_fields: dict = None,
                      url: str = None):
        for u in (create_url, read_url):
            if not self.scope.is_allowed(u):
                return {"success": False, "error": "URL outside scope"}

        if len(self.identities) < 2:
            return self._result("not_tested", False, False,
                                "Workflow BOLA needs two authorized identities "
                                "(CYBRIENT_ID1_*/ID2_*).", create_url, read_url)
        if not self.opt_in:
            return self._result("blocked", False, False,
                                "State-changing workflow requires explicit opt-in "
                                "(--workflow-optin or CYBRIENT_WORKFLOW_OPTIN=1).",
                                create_url, read_url)

        id_a, id_b = self.identities[0], self.identities[1]
        marker = f"cybrient_{uuid.uuid4().hex[:12]}"
        body = dict(create_fields or {"name": "cybrient_test"})
        body["cybrient_marker"] = marker  # safe, unique, non-executable

        created_id = None
        cleanup_status = "skipped"
        async with make_client(self.scope, timeout=10, follow_redirects=False) as c:
            # 1) create as identity A
            try:
                if create_method.upper() in ("PUT",):
                    cr = await c.put(create_url, json=body, headers=self._headers(id_a))
                else:
                    cr = await c.post(create_url, json=body, headers=self._headers(id_a))
            except Exception as exc:
                return self._result("inconclusive", False, False,
                                    f"create request failed: {exc}", create_url, read_url)
            if cr.status_code >= 400:
                return self._result("inconclusive", False, False,
                                    f"could not create object as identity A "
                                    f"(HTTP {cr.status_code})", create_url, read_url)
            created_id = self._extract_id(cr.text)
            if created_id is None:
                return self._result("inconclusive", False, False,
                                    "created object but no id found in response — "
                                    "cannot target it for a cross-identity read.",
                                    create_url, read_url)

            obj_url = self._read_url_for(read_url, created_id)
            if not self.scope.is_allowed(obj_url):
                return self._result("inconclusive", False, False,
                                    "computed object URL is out of scope", create_url, obj_url)

            # 2) read as A (owner baseline), B (the test), and unauth
            ra = await self._get(c, obj_url, id_a)
            rb = await self._get(c, obj_url, id_b)
            ru = await self._get(c, obj_url, None)

            # 3) cleanup — delete as A (best effort)
            if self.cleanup:
                try:
                    dr = await c.delete(obj_url, headers=self._headers(id_a))
                    cleanup_status = f"deleted (HTTP {dr.status_code})"
                except Exception as exc:
                    cleanup_status = f"cleanup failed: {exc}"

        verification, candidate, validated, reason = self._verdict(marker, ra, rb, ru)
        return self._result(verification, candidate, validated, reason,
                            create_url, obj_url, marker_found=(marker in (rb.get("body") or "")),
                            statuses={"A": ra["status"], "B": rb["status"], "unauth": ru["status"]},
                            cleanup=cleanup_status)

    async def _get(self, client, url, profile):
        try:
            r = await client.get(url, headers=self._headers(profile))
            return {"status": r.status_code, "body": r.text, "len": len(r.text or "")}
        except Exception as exc:
            return {"status": None, "body": "", "len": 0, "error": str(exc)}

    def _verdict(self, marker, a, b, u):
        if a["status"] != 200:
            return ("inconclusive", False, False,
                    "identity A could not read the object it just created — "
                    "cannot baseline ownership.")
        if b["status"] in (401, 403, 404):
            return ("not_vulnerable", False, False,
                    f"identity B is denied (HTTP {b['status']}) — object-level "
                    "authorization enforced on the created object.")
        if b["status"] == 200 and marker and marker in (b["body"] or ""):
            # Ground-truth ownership (we created it as A) + our marker in B's
            # response = B definitively read A's object.
            return ("confirmed", True, True,
                    "identity B read the object created by identity A (unique "
                    "marker present in B's response) — confirmed BOLA via the "
                    "create→read workflow.")
        if b["status"] == 200:
            return ("suspected", True, False,
                    "identity B received HTTP 200 for A's object but the marker "
                    "was not echoed — suspected BOLA; verify the body manually.")
        return ("inconclusive", False, False,
                f"identity B returned HTTP {b['status']}; no clear BOLA signal.")

    def _result(self, verification, candidate, validated, reason,
                create_url, read_url, marker_found=None, statuses=None, cleanup=None):
        sev = "high"
        return {
            "success": True,
            "candidate": candidate,
            "validated": validated,
            "category": "idor",
            "verification": verification,
            "severity": sev,
            "url": read_url,
            "reason": reason,
            "evidence": {
                "request": f"workflow: create {create_url} as A → read {read_url} as B",
                "response_snippet": (
                    f"statuses={statuses} marker_in_B={marker_found} "
                    f"cleanup={cleanup}" if statuses else reason),
            },
        }
