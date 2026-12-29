"""CRLF Injection / HTTP Response Splitting tool."""
from urllib.parse import urlparse, parse_qsl, urlunparse
from core.safe_http import make_client
from payloads import crlf as P
from payloads import payload_db
from tools.http_headers import build_headers


class CRLFTool:
    name = "crlf"

    def __init__(self, scope):
        self.scope = scope

    @staticmethod
    def _crlf_injected(response) -> bool:
        """A genuine CRLF injection turns the injected directive into a REAL,
        separate response header. Merely echoing the payload inside another
        header's value — e.g. a Location that reflects our ?url= parameter —
        is NOT injection (that was the old false positive). So we check for the
        injected header structurally, not as a flat substring of all headers."""
        # Injected Set-Cookie became an actual Set-Cookie header.
        for sc in response.headers.get_list("set-cookie"):
            if "crlftest" in sc.lower():
                return True
        # Injected header appears as its own header name.
        for name in response.headers:
            n = name.lower()
            if n == "x-crlf-test" or n == "crlftest":
                return True
        return False

    def _build_url(self, url, parameter, value):
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        params[parameter] = value
        # Do NOT url-encode the CRLF payload again; inject raw into query.
        base = urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                           parsed.params, "", parsed.fragment))
        others = "&".join(f"{k}={v}" for k, v in params.items() if k != parameter)
        q = f"{parameter}={value}"
        if others:
            q = others + "&" + q
        return base + ("?" + q if q else "")

    async def execute(self, url, parameter=None, method="GET", form_data=None):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        parsed = urlparse(url)
        q_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        targets = [parameter] if parameter else (list(q_params) or ["q", "redirect", "page"])

        req_headers = build_headers(self.scope)  # browser UA + any learned WAF bypass

        detected = False
        results = []
        try:
            async with make_client(self.scope, timeout=8, follow_redirects=False,
                                         headers=req_headers) as client:
                for param in targets:
                    for payload in payload_db.augment(P.PAYLOADS, "crlf", self.scope):
                        test_url = self._build_url(url, param, payload)
                        try:
                            r = await client.get(test_url)
                        except Exception as e:
                            results.append({"parameter": param, "payload": payload, "error": str(e)})
                            continue
                        hit = self._crlf_injected(r)
                        if hit:
                            detected = True
                        results.append({"parameter": param, "payload": payload,
                                        "status": r.status_code, "injected": hit})
                        if hit:
                            break
                    if detected:
                        break
        except Exception as e:
            return {"success": False, "error": str(e)}

        return {
            "success": True,
            "candidate": detected,
            "validated": detected,
            "category": "crlf",
            "url": url,
            "tests": results[:20],
            "reason": ("Injected header reflected in response (CRLF injection)"
                       if detected else "No CRLF injection detected"),
        }
