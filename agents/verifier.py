"""Finding Verifier — Strix-style "prove it" layer for the validation phase.

Runs ONLY on candidate findings (bounded cost). For each one it attempts an
independent, high-signal confirmation rather than trusting the detector's
heuristic, which is what actually cuts false positives in a client report.

Verdicts:
  confirmed    — independently proven (e.g. arithmetic eval, file content,
                 external redirect, injected header reflected)
  unconfirmed  — re-test did not reproduce the condition (likely false positive)
  inconclusive — no deterministic proof possible; left for review / LLM

Mature external engines (nuclei / nikto / CVE) are trusted as confirmed.
An optional LLM adjudication (via the existing AIResponseAnalyzer) can upgrade
or downgrade 'inconclusive' verdicts when an llm_provider is supplied.
"""
import re
import time
import random
import string
import asyncio
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

from core.safe_http import make_client

try:
    from tools.ai_analyzer import AIResponseAnalyzer
except Exception:  # pragma: no cover
    AIResponseAnalyzer = None

CONFIRMED = "confirmed"
UNCONFIRMED = "unconfirmed"
INCONCLUSIVE = "inconclusive"

_PASSWD_RE = re.compile(r"root:.*?:0:0:", re.MULTILINE)


def _rand(n=10):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


class FindingVerifier:
    TRUSTED_ENGINES = {"nuclei", "nikto", "cve"}

    def __init__(self, scope, tool_registry=None, llm_provider=None, timeout=8):
        self.scope = scope
        self.tool_registry = tool_registry
        self.llm_provider = llm_provider
        self.timeout = timeout
        self._ai = AIResponseAnalyzer(llm_provider) if (llm_provider and AIResponseAnalyzer) else None
        self._dispatch = {
            "ssti": self._c_ssti,
            "cmdi": self._c_cmdi,
            "lfi": self._c_lfi,
            "open_redirect": self._c_open_redirect,
            "crlf": self._c_crlf,
            "cors": self._c_cors,
            "clickjacking": self._c_clickjacking,
            "graphql": self._c_graphql,
            "host_header": self._c_host_header,
            "secrets": self._c_secrets,
            "headers": self._c_headers,
            "sqli": self._c_sqli,
            "blind_sqli": self._c_sqli,
            "xss": self._c_xss_reflect,
            "dom_xss": self._c_inconclusive,
            "xpath": self._c_error_sig("xpath"),
            "ldap": self._c_error_sig("ldap"),
            "nosqli": self._c_inconclusive,
            "idor": self._c_inconclusive,
            "business_logic": self._c_inconclusive,
            "auth": self._c_inconclusive,
            "ssrf": self._c_inconclusive,
            "http_smuggling": self._c_inconclusive,
            "jwt_analyzer": self._c_inconclusive,
            "info_disclosure": self._c_inconclusive,
            "csrf": self._c_inconclusive,
        }

    # ------------------------------------------------------------------
    # Public entry
    # ------------------------------------------------------------------

    async def verify(self, finding) -> dict:
        cat = (getattr(finding, "category", "") or "").lower()
        if cat in self.TRUSTED_ENGINES:
            return {"verdict": CONFIRMED, "detail": "Reported by a trusted external scanner engine."}
        handler = self._dispatch.get(cat, self._c_inconclusive)
        try:
            result = await asyncio.wait_for(handler(finding), timeout=self.timeout + 12)
        except asyncio.TimeoutError:
            result = {"verdict": INCONCLUSIVE, "detail": "Verification timed out."}
        except Exception as e:
            result = {"verdict": INCONCLUSIVE, "detail": f"Verification error: {e}"}

        # Optional LLM adjudication for inconclusive verdicts.
        if result["verdict"] == INCONCLUSIVE and self._ai:
            adj = await self._llm_adjudicate(finding, cat)
            if adj:
                result = adj
        return result

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _allowed(self, url):
        return self.scope is None or self.scope.is_allowed(url)

    def _headers(self):
        h = {}
        if getattr(self.scope, "cookie", None):
            h[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie
        return h

    def _inject(self, url, parameter, value):
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        params[parameter] = value
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                           parsed.params, urlencode(params, doseq=True), parsed.fragment))

    def _client(self, follow=True):
        return make_client(self.scope, timeout=self.timeout, follow_redirects=follow,
                                 headers=self._headers())

    def _need_param(self, finding):
        p = getattr(finding, "parameter", None)
        return p if p else None

    # ------------------------------------------------------------------
    # Deterministic confirmers
    # ------------------------------------------------------------------

    async def _c_ssti(self, f):
        param = self._need_param(f)
        if not param:
            return {"verdict": INCONCLUSIVE, "detail": "No parameter to test."}
        a, b = random.randint(211, 499), random.randint(211, 499)
        product = str(a * b)
        payloads = [f"{{{{{a}*{b}}}}}", f"${{{a}*{b}}}", f"#{{{a}*{b}}}", f"<%= {a}*{b} %>"]
        async with self._client() as c:
            for pl in payloads:
                u = self._inject(f.url, param, pl)
                if not self._allowed(u):
                    continue
                try:
                    r = await c.get(u)
                except Exception:
                    continue
                if product in r.text and pl not in r.text:
                    return {"verdict": CONFIRMED,
                            "detail": f"Template evaluated {a}*{b}={product} (payload not echoed literally)."}
        return {"verdict": UNCONFIRMED, "detail": "Template expression did not evaluate on re-test."}

    async def _c_cmdi(self, f):
        param = self._need_param(f)
        if not param:
            return {"verdict": INCONCLUSIVE, "detail": "No parameter to test."}
        canary = "cyv" + _rand(9)
        payloads = [f";echo {canary}", f"|echo {canary}", f"&&echo {canary}",
                    f"`echo {canary}`", f"$(echo {canary})", f"%0aecho {canary}"]
        async with self._client() as c:
            for pl in payloads:
                u = self._inject(f.url, param, pl)
                if not self._allowed(u):
                    continue
                try:
                    r = await c.get(u)
                except Exception:
                    continue
                if canary in r.text and f"echo {canary}" not in r.text:
                    return {"verdict": CONFIRMED,
                            "detail": f"Command executed: canary '{canary}' echoed without the literal command."}
        return {"verdict": UNCONFIRMED, "detail": "Command canary not executed on re-test."}

    async def _c_lfi(self, f):
        param = self._need_param(f)
        if not param:
            return {"verdict": INCONCLUSIVE, "detail": "No parameter to test."}
        payloads = ["../../../../../../etc/passwd", "....//....//....//etc/passwd",
                    "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
                    "php://filter/convert.base64-encode/resource=/etc/passwd"]
        async with self._client() as c:
            for pl in payloads:
                u = self._inject(f.url, param, pl)
                if not self._allowed(u):
                    continue
                try:
                    r = await c.get(u)
                except Exception:
                    continue
                if _PASSWD_RE.search(r.text):
                    return {"verdict": CONFIRMED, "detail": "Read /etc/passwd (root:...:0:0: present)."}
        return {"verdict": UNCONFIRMED, "detail": "No file-content signature on re-test."}

    async def _c_open_redirect(self, f):
        param = self._need_param(f) or "url"
        evil = "evil-verify-%s.com" % _rand(6)
        payloads = [f"https://{evil}", f"//{evil}", f"https:{evil}"]
        async with self._client(follow=False) as c:
            for pl in payloads:
                u = self._inject(f.url, param, pl)
                if not self._allowed(u):
                    continue
                try:
                    r = await c.get(u)
                except Exception:
                    continue
                loc = r.headers.get("location", "")
                if r.status_code in (301, 302, 303, 307, 308) and evil in loc:
                    return {"verdict": CONFIRMED, "detail": f"3xx redirect to external host ({loc[:80]})."}
        return {"verdict": UNCONFIRMED, "detail": "No external redirect reproduced."}

    async def _c_crlf(self, f):
        param = self._need_param(f) or "q"
        marker = "x-verify-crlf-" + _rand(6)
        payload = f"%0d%0a{marker}: 1"
        parsed = urlparse(f.url)
        others = "&".join(f"{k}={v}" for k, v in parse_qsl(parsed.query) if k != param)
        q = (others + "&" if others else "") + f"{param}={payload}"
        u = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, q, ""))
        if not self._allowed(u):
            return {"verdict": INCONCLUSIVE, "detail": "Target out of scope."}
        async with self._client(follow=False) as c:
            try:
                r = await c.get(u)
            except Exception as e:
                return {"verdict": INCONCLUSIVE, "detail": f"request failed: {e}"}
            if marker in "\n".join(f"{k}:{v}" for k, v in r.headers.items()).lower():
                return {"verdict": CONFIRMED, "detail": "Injected header reflected in response."}
        return {"verdict": UNCONFIRMED, "detail": "Injected header not reflected on re-test."}

    async def _c_cors(self, f):
        evil = "https://evil-verify-%s.com" % _rand(6)
        async with self._client() as c:
            try:
                r = await c.get(f.url, headers={"Origin": evil})
            except Exception as e:
                return {"verdict": INCONCLUSIVE, "detail": f"request failed: {e}"}
        acao = r.headers.get("access-control-allow-origin", "")
        acac = r.headers.get("access-control-allow-credentials", "").lower()
        if acao == evil and acac == "true":
            return {"verdict": CONFIRMED, "detail": "Arbitrary Origin reflected with credentials=true."}
        if acao == "*":
            return {"verdict": CONFIRMED, "detail": "Wildcard ACAO permits any origin."}
        return {"verdict": UNCONFIRMED, "detail": "Origin not reflected on re-test."}

    async def _c_clickjacking(self, f):
        async with self._client() as c:
            try:
                r = await c.get(f.url)
            except Exception as e:
                return {"verdict": INCONCLUSIVE, "detail": f"request failed: {e}"}
        xfo = r.headers.get("x-frame-options", "").lower()
        csp = r.headers.get("content-security-policy", "").lower()
        html = "text/html" in r.headers.get("content-type", "").lower()
        if html and not xfo and "frame-ancestors" not in csp:
            return {"verdict": CONFIRMED, "detail": "No X-Frame-Options and no CSP frame-ancestors."}
        return {"verdict": UNCONFIRMED, "detail": "Framing protection present on re-test."}

    async def _c_graphql(self, f):
        import json as _j
        q = {"query": "{__schema{queryType{name}}}"}
        async with self._client() as c:
            try:
                r = await c.post(f.url, headers={"Content-Type": "application/json"},
                                 content=_j.dumps(q))
            except Exception as e:
                return {"verdict": INCONCLUSIVE, "detail": f"request failed: {e}"}
        if "__schema" in r.text and "queryType" in r.text:
            return {"verdict": CONFIRMED, "detail": "Introspection returned schema on re-test."}
        return {"verdict": UNCONFIRMED, "detail": "Introspection not reproduced."}

    async def _c_host_header(self, f):
        evil = "evil-verify-%s.com" % _rand(6)
        async with self._client(follow=False) as c:
            try:
                r = await c.get(f.url, headers={"Host": evil, "X-Forwarded-Host": evil})
            except Exception as e:
                return {"verdict": INCONCLUSIVE, "detail": f"request failed: {e}"}
        if evil in r.text or evil in r.headers.get("location", ""):
            return {"verdict": CONFIRMED, "detail": "Attacker Host reflected in response/redirect."}
        return {"verdict": UNCONFIRMED, "detail": "Host not reflected on re-test."}

    async def _c_secrets(self, f):
        try:
            from payloads import secrets as SP
        except Exception:
            return {"verdict": INCONCLUSIVE, "detail": "secrets patterns unavailable."}
        strong = {k: v for k, v in SP.PATTERNS.items() if k != "generic_api_key"}
        async with self._client() as c:
            try:
                r = await c.get(f.url)
            except Exception as e:
                return {"verdict": INCONCLUSIVE, "detail": f"request failed: {e}"}
        for name, rx in strong.items():
            if re.search(rx, r.text):
                return {"verdict": CONFIRMED, "detail": f"High-confidence secret present on re-test ({name})."}
        if re.search(SP.PATTERNS["generic_api_key"], r.text):
            return {"verdict": INCONCLUSIVE, "detail": "Only a generic key-like pattern; manual review advised."}
        return {"verdict": UNCONFIRMED, "detail": "No secret present on re-test."}

    async def _c_headers(self, f):
        async with self._client() as c:
            try:
                r = await c.get(f.url)
            except Exception as e:
                return {"verdict": INCONCLUSIVE, "detail": f"request failed: {e}"}
        required = ["content-security-policy", "strict-transport-security",
                    "x-frame-options", "x-content-type-options"]
        missing = [h for h in required if h not in {k.lower() for k in r.headers}]
        if missing:
            return {"verdict": CONFIRMED, "detail": f"Missing security headers: {', '.join(missing)}."}
        return {"verdict": UNCONFIRMED, "detail": "All checked security headers present on re-test."}

    async def _c_sqli(self, f):
        param = self._need_param(f)
        if not param:
            return {"verdict": INCONCLUSIVE, "detail": "No parameter to test."}
        async with self._client() as c:
            # Boolean differential — must REPEAT. A single-shot length diff
            # on a dynamic page (nonces, timestamps) over-confirms.
            try:
                t_url = self._inject(f.url, param, "1' AND '1'='1")
                fa_url = self._inject(f.url, param, "1' AND '1'='2")
                if self._allowed(t_url) and self._allowed(fa_url):
                    rt = await c.get(t_url)
                    rf = await c.get(fa_url)
                    diff1 = abs(len(rt.text) - len(rf.text))
                    if diff1 > 40 and rt.status_code == rf.status_code:
                        rt2 = await c.get(t_url)
                        rf2 = await c.get(fa_url)
                        diff2 = abs(len(rt2.text) - len(rf2.text))
                        stable = (abs(len(rt2.text) - len(rt.text)) <= 40
                                  and abs(len(rf2.text) - len(rf.text)) <= 40)
                        if diff2 > 40 and stable:
                            return {"verdict": CONFIRMED,
                                    "detail": "Boolean-based content differential between true/false payloads (reproduced)."}
            except Exception:
                pass
            # Time-based differential
            try:
                sleep0 = self._inject(f.url, param, "1' AND SLEEP(0)-- -")
                sleep4 = self._inject(f.url, param, "1' AND SLEEP(4)-- -")
                if self._allowed(sleep0) and self._allowed(sleep4):
                    t0 = time.monotonic(); await c.get(sleep0); base = time.monotonic() - t0
                    t1 = time.monotonic(); await c.get(sleep4); slow = time.monotonic() - t1
                    if slow - base >= 3.0:
                        return {"verdict": CONFIRMED,
                                "detail": f"Time-based: SLEEP(4) delayed response by {slow-base:.1f}s."}
            except Exception:
                pass
        return {"verdict": UNCONFIRMED, "detail": "No boolean/time SQL differential reproduced."}

    async def _c_xss_reflect(self, f):
        param = self._need_param(f)
        if not param:
            return {"verdict": INCONCLUSIVE, "detail": "No parameter to test."}
        canary = "cyxss" + _rand(6)
        payload = f'"><{canary}>'
        u = self._inject(f.url, param, payload)
        if not self._allowed(u):
            return {"verdict": INCONCLUSIVE, "detail": "Target out of scope."}
        async with self._client() as c:
            try:
                r = await c.get(u)
            except Exception as e:
                return {"verdict": INCONCLUSIVE, "detail": f"request failed: {e}"}
        if f"<{canary}>" in r.text:
            return {"verdict": CONFIRMED, "detail": "Canary reflected unencoded in an HTML tag context."}
        if canary in r.text:
            return {"verdict": INCONCLUSIVE, "detail": "Canary reflected but encoded; manual review advised."}
        return {"verdict": UNCONFIRMED, "detail": "Payload not reflected on re-test."}

    def _c_error_sig(self, module_name):
        async def _inner(f):
            param = self._need_param(f)
            if not param:
                return {"verdict": INCONCLUSIVE, "detail": "No parameter to test."}
            try:
                mod = __import__(f"payloads.{module_name}", fromlist=["x"])
                payloads = getattr(mod, "PAYLOADS", [])[:5]
                sigs = [s.lower() for s in getattr(mod, "ERROR_SIGNATURES", [])]
            except Exception:
                return {"verdict": INCONCLUSIVE, "detail": "payloads unavailable."}
            async with self._client() as c:
                for pl in payloads:
                    u = self._inject(f.url, param, pl)
                    if not self._allowed(u):
                        continue
                    try:
                        r = await c.get(u)
                    except Exception:
                        continue
                    body = r.text.lower()
                    hit = next((s for s in sigs if s in body), None)
                    if hit:
                        return {"verdict": CONFIRMED, "detail": f"Backend error signature reproduced ('{hit}')."}
            return {"verdict": UNCONFIRMED, "detail": "Error signature not reproduced on re-test."}
        return _inner

    async def _c_inconclusive(self, f):
        return {"verdict": INCONCLUSIVE, "detail": "No deterministic verifier for this class; review manually."}

    # ------------------------------------------------------------------
    # Optional LLM adjudication (best-effort; never raises)
    # ------------------------------------------------------------------

    async def _llm_adjudicate(self, f, cat):
        try:
            async with self._client() as c:
                r = await c.get(f.url)
            res = await self._ai.analyze(
                tool_name=cat, payload=getattr(f, "parameter", "") or "",
                url=f.url, parameter=getattr(f, "parameter", "") or "",
                response_body=r.text, status_code=r.status_code,
                response_headers=dict(r.headers),
            )
            conf = int(res.get("confidence", 0))
            if res.get("vulnerable") and conf >= 70:
                return {"verdict": CONFIRMED, "detail": f"LLM adjudication: {res.get('explanation','')[:120]}"}
            if (not res.get("vulnerable")) and conf >= 70:
                return {"verdict": UNCONFIRMED, "detail": f"LLM adjudication: {res.get('explanation','')[:120]}"}
        except Exception:
            return None
        return None
