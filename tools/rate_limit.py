"""Rate-limiting / brute-force exposure tool (URL-level).

Fires a concurrent burst of identical requests and checks whether the server
ever throttles (429/503, Retry-After, lockout wording). No throttling on a
sensitive endpoint => credential-stuffing / brute-force exposure. The burst is
deliberately small and capped so it probes, not floods.
"""
import asyncio
from core.safe_http import make_client
from payloads import rate_limit as P


class RateLimitTool:
    name = "rate_limit"

    def __init__(self, scope):
        self.scope = scope

    def _is_sensitive(self, url):
        u = url.lower()
        return any(h in u for h in P.SENSITIVE_HINTS)

    async def execute(self, url, **kwargs):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            req_headers[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie

        sensitive = self._is_sensitive(url)
        throttled = False
        sent = 0
        statuses = []
        signal = None

        sem = asyncio.Semaphore(P.CONCURRENCY)

        async def one(client):
            nonlocal throttled, sent, signal
            async with sem:
                try:
                    r = await client.get(url)
                except Exception:
                    return
                sent += 1
                statuses.append(r.status_code)
                if r.status_code in P.THROTTLE_STATUS:
                    throttled = True
                    signal = f"HTTP {r.status_code}"
                    return
                hdr_blob = " ".join(f"{k}:{v}" for k, v in r.headers.items()).lower()
                body = (r.text[:2000]).lower()
                hit = next((s for s in P.THROTTLE_SIGNATURES
                            if s in hdr_blob or s in body), None)
                if hit:
                    throttled = True
                    signal = hit

        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True,
                                         headers=req_headers) as client:
                tasks = [one(client) for _ in range(P.BURST)]
                await asyncio.gather(*tasks, return_exceptions=True)
        except Exception as e:
            return {"success": False, "error": str(e)}

        # Candidate only when we actually delivered a burst and saw NO throttle.
        missing = (sent >= max(5, P.BURST // 2)) and not throttled
        # Non-sensitive endpoints are informational at most.
        candidate = missing and sensitive

        if throttled:
            reason = f"Rate limiting present ({signal}) — not vulnerable"
        elif missing and sensitive:
            reason = (f"Sensitive endpoint absorbed {sent} rapid requests with no "
                      f"throttling — brute-force / credential-stuffing exposure")
        elif missing:
            reason = f"No throttling across {sent} requests (endpoint not auth-sensitive)"
        else:
            reason = "Inconclusive (requests did not complete)"

        return {
            "success": True,
            "candidate": candidate,
            "validated": candidate,
            "category": "rate_limit",
            "url": url,
            "evidence": [{"requests_sent": sent, "throttled": throttled,
                          "sensitive_endpoint": sensitive,
                          "status_sample": statuses[:10]}],
            "reason": reason,
        }
