"""Server-side prototype pollution tool (parameter-based).

Injects a unique marker through __proto__ / constructor chains via the query
string and a JSON body, then checks for the marker reflecting into an
unexpected context or server errors characteristic of a polluted prototype.
"""
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from core.safe_http import make_client
from payloads import prototype_pollution as P
from recon.baseline import ensure as ensure_baseline


class PrototypePollutionTool:
    name = "prototype_pollution"

    def __init__(self, scope):
        self.scope = scope

    def _with_raw_query(self, url, raw_kv):
        parsed = urlparse(url)
        existing = parse_qsl(parsed.query, keep_blank_values=True)
        query = urlencode(existing, doseq=True)
        query = (query + "&" + raw_kv) if query else raw_kv
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                           parsed.params, query, parsed.fragment))

    async def execute(self, url, parameter=None, method="GET", form_data=None):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            req_headers[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie

        detected = False
        validated = False
        evidence = []
        # Weak, reflection-only signal held aside: marker echoing back is NOT
        # proof of pollution (every SPA reflects its query string), so it can
        # only ever be a low-confidence candidate — never "validated".
        reflect_candidate = None
        parsed0 = urlparse(url)
        base_url = f"{parsed0.scheme}://{parsed0.netloc}"
        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True,
                                         headers=req_headers) as client:
                # Catch-all baseline: a SPA serves index.html for every path and
                # echoes the URL, so marker reflection there is pure noise.
                catchall = await ensure_baseline(self.scope, base_url, req_headers)

                def _note_reflection(vector, payload, resp):
                    """Record reflection ONLY when it lands in a JSON API
                    response that isn't the catch-all page — i.e. somewhere the
                    marker had no business being echoed. Still never validates."""
                    nonlocal reflect_candidate
                    if reflect_candidate is not None:
                        return
                    ctype = resp.headers.get("content-type", "")
                    if "json" not in ctype.lower():
                        return  # HTML echo = ordinary input reflection, not PP
                    if catchall.matches(resp.status_code, resp.text, ctype):
                        return
                    reflect_candidate = {"vector": vector, "payload": payload,
                                         "signal": "marker_reflected_json"}

                # 1. Query-string injections.
                for key_tpl in P.QUERY_KEYS:
                    raw_kv = key_tpl.format(m=P.MARKER) + "=" + "polluted"
                    try:
                        r = await client.get(self._with_raw_query(url, raw_kv))
                    except Exception:
                        continue
                    low = r.text.lower()
                    # STRONG signal: a gadget crash (5xx with a PP-shaped error).
                    if r.status_code >= 500 and any(s in low for s in P.ERROR_SIGNATURES):
                        detected = True
                        validated = True
                        evidence.append({"vector": "query", "payload": raw_kv,
                                         "signal": "prototype_error",
                                         "status": r.status_code})
                        break
                    if any(s in low for s in P.REFLECT_SIGNATURES):
                        _note_reflection("query", raw_kv, r)

                # 2. JSON body injections.
                if not validated:
                    for body_tpl in P.JSON_BODIES:
                        body = body_tpl.format(m=P.MARKER)
                        try:
                            r = await client.post(
                                url, content=body.encode(),
                                headers={"Content-Type": "application/json"},
                            )
                        except Exception:
                            continue
                        low = r.text.lower()
                        if r.status_code >= 500 and any(s in low for s in P.ERROR_SIGNATURES):
                            detected = True
                            validated = True
                            evidence.append({"vector": "json", "payload": body,
                                             "signal": "prototype_error",
                                             "status": r.status_code})
                            break
                        if any(s in low for s in P.REFLECT_SIGNATURES):
                            _note_reflection("json", body, r)

                # Reflection-only outcome → a suspected candidate, not validated.
                if not validated and reflect_candidate is not None:
                    detected = True
                    evidence.append(reflect_candidate)
        except Exception as e:
            return {"success": False, "error": str(e)}

        reason = "No prototype pollution indicators detected"
        if validated:
            reason = ("Server error consistent with prototype pollution after "
                      "__proto__ injection (gadget likely triggered)")
        elif detected:
            reason = ("__proto__ marker reflected into a JSON response — possible "
                      "prototype pollution; NOT proven, manual confirmation required")

        return {
            "success": True,
            "candidate": detected,
            "validated": validated,
            "category": "prototype_pollution",
            "url": url,
            "evidence": evidence,
            "reason": reason,
        }
