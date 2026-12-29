"""Secret / API-key leakage scanner (HTML + referenced JS)."""
import re
from urllib.parse import urljoin, urlparse
from core.safe_http import make_client
from payloads import secrets as P


class SecretsTool:
    name = "secrets"

    def __init__(self, scope):
        self.scope = scope
        self._compiled = {k: re.compile(v) for k, v in P.PATTERNS.items()}

    def _scan(self, text, source):
        hits = []
        for name, rx in self._compiled.items():
            for m in rx.findall(text):
                val = m if isinstance(m, str) else (m[0] if m else "")
                snippet = str(val)[:12] + "..." if val else name
                hits.append({"type": name, "source": source, "match": snippet})
                break  # one hit per pattern per source is enough as evidence
        return hits

    async def execute(self, url, parameter=None):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            req_headers[getattr(self.scope, "auth_header_name", "Cookie")] = self.scope.cookie

        findings = []
        try:
            async with make_client(self.scope, timeout=8, follow_redirects=True,
                                         headers=req_headers) as client:
                r = await client.get(url)
                html = r.text
                findings += self._scan(html, url)

                # Scan up to 10 referenced same-origin JS files.
                js_urls = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I)
                f"{urlparse(url).scheme}://{urlparse(url).netloc}"
                seen = 0
                for ju in js_urls:
                    if seen >= 10:
                        break
                    full = urljoin(url, ju)
                    if not self.scope.is_allowed(full):
                        continue
                    try:
                        jr = await client.get(full)
                        findings += self._scan(jr.text, full)
                        seen += 1
                    except Exception:
                        continue
        except Exception as e:
            return {"success": False, "error": str(e)}

        # de-dup by (type, source)
        uniq, seen_keys = [], set()
        for f in findings:
            k = (f["type"], f["source"])
            if k not in seen_keys:
                seen_keys.add(k)
                uniq.append(f)

        detected = len(uniq) > 0
        return {
            "success": True,
            "candidate": detected,
            "validated": detected,
            "category": "secrets",
            "url": url,
            "secrets_found": uniq[:30],
            "count": len(uniq),
            "reason": (f"{len(uniq)} secret-like value(s) exposed in HTML/JS"
                       if detected else "No exposed secrets detected"),
        }
