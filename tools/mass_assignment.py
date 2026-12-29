"""Mass assignment / auto-binding tool (URL-level, JSON + form).

Submits the target endpoint with extra privileged fields injected and checks
whether the server echoes them back as bound. Tries JSON first (REST/ORM
APIs), then falls back to form-encoded. Best run against write endpoints
(signup, profile-update, create-resource).
"""
import json as _json
from core.safe_http import make_client
from payloads import mass_assignment as P


class MassAssignmentTool:
    name = "mass_assignment"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url, parameter=None, method="POST", form_data=None, **kwargs):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            req_headers[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie

        base_body = dict(form_data or {})
        # Build one enriched body carrying all privileged fields at once.
        injected = {**base_body, **P.PRIVILEGED_FIELDS}

        detected = False
        evidence = []
        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True,
                                         headers=req_headers) as client:
                attempts = [
                    ("json", {"content": _json.dumps(injected).encode(),
                              "headers": {"Content-Type": "application/json"}}),
                    ("form", {"data": injected}),
                ]
                for kind, req_kwargs in attempts:
                    try:
                        r = await client.post(url, **req_kwargs)
                    except Exception:
                        continue
                    low = r.text.lower()
                    for field, value in P.PRIVILEGED_FIELDS.items():
                        sigs = P.accepted_signatures(field, value)
                        hit = next((s for s in sigs if s in low), None)
                        if hit:
                            detected = True
                            evidence.append({
                                "vector": kind,
                                "field": field,
                                "value": value,
                                "echoed": hit,
                            })
                    if detected:
                        break
        except Exception as e:
            return {"success": False, "error": str(e)}

        reason = "No mass-assignment indicators detected"
        if detected:
            flds = ", ".join(sorted({e["field"] for e in evidence}))
            reason = f"Privileged field(s) bound from client input: {flds}"

        return {
            "success": True,
            "candidate": detected,
            "validated": detected,
            "category": "mass_assignment",
            "url": url,
            "evidence": evidence,
            "reason": reason,
        }
