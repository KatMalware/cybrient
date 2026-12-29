"""LDAP Injection tool (error-signature based)."""
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from core.safe_http import make_client
from payloads import ldap as P
from payloads import payload_db
from tools.http_headers import build_headers


class LDAPTool:
    name = "ldap"

    def __init__(self, scope):
        self.scope = scope

    def _build_url(self, url, parameter, value):
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        params[parameter] = value
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                           parsed.params, urlencode(params, doseq=True), parsed.fragment))

    async def execute(self, url, parameter=None, method="GET", form_data=None):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        parsed = urlparse(url)
        q_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        targets = [parameter] if parameter else (list(q_params) or ["user", "username", "uid", "search"])

        req_headers = build_headers(self.scope)  # browser UA + any learned WAF bypass

        detected = False
        evidence = []
        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True,
                                         headers=req_headers) as client:
                for param in targets:
                    for payload in payload_db.augment(P.PAYLOADS, "ldap", self.scope):
                        if method == "POST":
                            try:
                                r = await client.post(url, data={**(form_data or {}), param: payload})
                            except Exception:
                                continue
                        else:
                            try:
                                r = await client.get(self._build_url(url, param, payload))
                            except Exception:
                                continue
                        body = r.text.lower()
                        sig = next((s for s in P.ERROR_SIGNATURES if s in body), None)
                        if sig:
                            detected = True
                            evidence.append({"parameter": param, "payload": payload, "signature": sig})
                            break
                    if detected:
                        break
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {
            "success": True,
            "candidate": detected,
            "validated": detected,
            "category": "ldap",
            "url": url,
            "evidence": evidence,
            "reason": (f"LDAP error signature '{evidence[0]['signature']}' triggered"
                       if detected else "No LDAP injection detected"),
        }
