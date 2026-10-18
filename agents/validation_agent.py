"""Upgraded Validation Agent — Finding verification, deduplication & enrichment.

Validates raw findings by:
- Deduplicating (same type + URL + param)
- CVSS v3.1 scoring
- CWE ID mapping
- OWASP Top 10 category mapping
- Generating remediation & PoC snippets
"""

import os
import time
import asyncio
from typing import Any, Optional

from agent.findings import FindingStore
from agents.verifier import FindingVerifier


# ======================================================================
# CWE / OWASP mappings
# ======================================================================

CWE_MAP: dict[str, dict] = {
    "xss": {"cwe_id": "CWE-79", "cwe_name": "Improper Neutralization of Input During Web Page Generation"},
    "sqli": {"cwe_id": "CWE-89", "cwe_name": "Improper Neutralization of Special Elements in SQL Command"},
    "blind_sqli": {"cwe_id": "CWE-89", "cwe_name": "SQL Injection (Blind)"},
    "nosqli": {"cwe_id": "CWE-943", "cwe_name": "Improper Neutralization of Special Elements in Data Query Logic"},
    "cmdi": {"cwe_id": "CWE-78", "cwe_name": "Improper Neutralization of Special Elements in OS Command"},
    "ssti": {"cwe_id": "CWE-1336", "cwe_name": "Improper Neutralization of Special Elements in Template Engine"},
    "lfi": {"cwe_id": "CWE-22", "cwe_name": "Improper Limitation of a Pathname to a Restricted Directory"},
    "ssrf": {"cwe_id": "CWE-918", "cwe_name": "Server-Side Request Forgery"},
    "csrf": {"cwe_id": "CWE-352", "cwe_name": "Cross-Site Request Forgery"},
    "idor": {"cwe_id": "CWE-639", "cwe_name": "Authorization Bypass Through User-Controlled Key"},
    "headers": {"cwe_id": "CWE-693", "cwe_name": "Protection Mechanism Failure"},
    "auth": {"cwe_id": "CWE-287", "cwe_name": "Improper Authentication"},
    "http_smuggling": {"cwe_id": "CWE-444", "cwe_name": "Inconsistent Interpretation of HTTP Requests"},
    "open_redirect": {"cwe_id": "CWE-601", "cwe_name": "URL Redirection to Untrusted Site (Open Redirect)"},
    "dom_xss": {"cwe_id": "CWE-79", "cwe_name": "DOM-Based Cross-Site Scripting"},
    "jwt_analyzer": {"cwe_id": "CWE-347", "cwe_name": "Improper Verification of Cryptographic Signature"},
    "file_upload": {"cwe_id": "CWE-434", "cwe_name": "Unrestricted Upload of File with Dangerous Type"},
    "info_disclosure": {"cwe_id": "CWE-200", "cwe_name": "Exposure of Sensitive Information to an Unauthorized Actor"},
    "business_logic": {"cwe_id": "CWE-840", "cwe_name": "Business Logic Errors"},
    "nuclei": {"cwe_id": "CWE-1035", "cwe_name": "Using Components with Known Vulnerabilities"},
    "nikto": {"cwe_id": "CWE-16", "cwe_name": "Configuration"},
    "cve": {"cwe_id": "CWE-1395", "cwe_name": "Dependency on Vulnerable Third-Party Component"},
    "crlf": {"cwe_id": "CWE-93", "cwe_name": "Improper Neutralization of CRLF Sequences"},
    "xpath": {"cwe_id": "CWE-643", "cwe_name": "Improper Neutralization of Data within XPath Expressions"},
    "ldap": {"cwe_id": "CWE-90", "cwe_name": "Improper Neutralization of Special Elements in LDAP Query"},
    "cors": {"cwe_id": "CWE-942", "cwe_name": "Permissive Cross-domain Policy with Untrusted Domains"},
    "host_header": {"cwe_id": "CWE-644", "cwe_name": "Improper Neutralization of HTTP Headers"},
    "graphql": {"cwe_id": "CWE-200", "cwe_name": "Exposure of Sensitive Information (GraphQL Introspection)"},
    "clickjacking": {"cwe_id": "CWE-1021", "cwe_name": "Improper Restriction of Rendered UI Layers (Clickjacking)"},
    "secrets": {"cwe_id": "CWE-312", "cwe_name": "Cleartext Storage / Exposure of Sensitive Information"},
}

OWASP_MAP: dict[str, str] = {
    "xss": "A03:2021 - Injection",
    "sqli": "A03:2021 - Injection",
    "blind_sqli": "A03:2021 - Injection",
    "nosqli": "A03:2021 - Injection",
    "cmdi": "A03:2021 - Injection",
    "ssti": "A03:2021 - Injection",
    "lfi": "A01:2021 - Broken Access Control",
    "ssrf": "A10:2021 - SSRF",
    "csrf": "A01:2021 - Broken Access Control",
    "idor": "A01:2021 - Broken Access Control",
    "headers": "A05:2021 - Security Misconfiguration",
    "auth": "A07:2021 - Identification and Authentication Failures",
    "http_smuggling": "A05:2021 - Security Misconfiguration",
    "open_redirect": "A01:2021 - Broken Access Control",
    "dom_xss": "A03:2021 - Injection",
    "jwt_analyzer": "A02:2021 - Cryptographic Failures",
    "file_upload": "A04:2021 - Insecure Design",
    "info_disclosure": "A05:2021 - Security Misconfiguration",
    "business_logic": "A04:2021 - Insecure Design",
    "nuclei": "A06:2021 - Vulnerable and Outdated Components",
    "nikto": "A05:2021 - Security Misconfiguration",
    "cve": "A06:2021 - Vulnerable and Outdated Components",
    "crlf": "A03:2021 - Injection",
    "xpath": "A03:2021 - Injection",
    "ldap": "A03:2021 - Injection",
    "cors": "A05:2021 - Security Misconfiguration",
    "host_header": "A03:2021 - Injection",
    "graphql": "A05:2021 - Security Misconfiguration",
    "clickjacking": "A05:2021 - Security Misconfiguration",
    "secrets": "A02:2021 - Cryptographic Failures",
}

# CVSS v3.1 base scores by category
CVSS_MAP: dict[str, dict] = {
    "xss": {"score": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "sqli": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "blind_sqli": {"score": 8.6, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"},
    "nosqli": {"score": 8.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "cmdi": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "ssti": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "lfi": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "ssrf": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "csrf": {"score": 4.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"},
    "idor": {"score": 6.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"},
    "headers": {"score": 4.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"},
    "auth": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "http_smuggling": {"score": 9.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "open_redirect": {"score": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "dom_xss": {"score": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "jwt_analyzer": {"score": 8.1, "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "file_upload": {"score": 8.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
    "info_disclosure": {"score": 5.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "business_logic": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "nuclei": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "nikto": {"score": 5.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "crlf": {"score": 5.4, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"},
    "xpath": {"score": 8.2, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
    "ldap": {"score": 8.2, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
    "cors": {"score": 6.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N"},
    "host_header": {"score": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "graphql": {"score": 5.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "clickjacking": {"score": 4.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"},
    "secrets": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
}

REMEDIATION_MAP: dict[str, str] = {
    "xss": "Encode all user-supplied data before rendering in HTML. Use Content-Security-Policy headers.",
    "sqli": "Use parameterized queries or prepared statements. Never concatenate user input into SQL.",
    "blind_sqli": "Use parameterized queries. Implement query timeouts and monitor for anomalous delays.",
    "nosqli": "Validate and sanitize all inputs. Use schema validation for NoSQL operations.",
    "cmdi": "Never pass user input to system commands. Use safe APIs (e.g., subprocess with shell=False).",
    "ssti": "Never render user input in templates. Use sandboxed template engines.",
    "lfi": "Use allowlists for file paths. Never pass user input directly to file operations.",
    "ssrf": "Validate and restrict outbound URLs. Block internal IP ranges and cloud metadata endpoints.",
    "csrf": "Implement anti-CSRF tokens. Set SameSite=Strict on session cookies.",
    "idor": "Implement server-side authorization checks on every object access.",
    "headers": "Add security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.",
    "auth": "Implement rate limiting, account lockout, and MFA. Use bcrypt for password hashing.",
    "http_smuggling": "Normalize Transfer-Encoding and Content-Length handling between front/back-end proxies.",
    "open_redirect": "Validate redirect targets against a strict allowlist of internal paths; avoid user-controlled redirects.",
    "dom_xss": "Avoid passing untrusted data to DOM sinks (innerHTML, eval, document.write); use textContent and sanitizers.",
    "jwt_analyzer": "Reject the 'none' algorithm, verify signatures with strong keys, and validate exp/aud/iss claims.",
    "file_upload": "Enforce an allowlist of MIME types and extensions, randomize filenames, and store files outside the webroot.",
    "info_disclosure": "Remove backup/config files from the webroot, disable directory listing, and suppress verbose error output.",
    "business_logic": "Enforce server-side authorization and state invariants on every workflow step; never trust client-side checks.",
    "nuclei": "Patch or upgrade the affected component, or remove the exposed resource flagged by the matched template.",
    "nikto": "Update web server software to a supported version and remove default, sample, and test resources.",
    "cve": "Patch or upgrade the affected component to a vendor-fixed version; subscribe to its security advisories.",
    "crlf": "Strip CR/LF (\\r\\n) from user input before writing it into HTTP response headers.",
    "xpath": "Use parameterized/precompiled XPath queries; never concatenate untrusted input into expressions.",
    "ldap": "Escape LDAP filter metacharacters per RFC 4515 and validate inputs against an allowlist.",
    "cors": "Reflect only origins on a server-side allowlist; never combine wildcard/reflected origin with credentials.",
    "host_header": "Validate the Host header against an allowlist and avoid building absolute URLs from it.",
    "graphql": "Disable introspection in production and enforce query depth and cost limits.",
    "clickjacking": "Set X-Frame-Options: DENY (or SAMEORIGIN) and a CSP frame-ancestors directive.",
    "secrets": "Remove secrets from client-side assets, rotate exposed credentials, and scan builds for secrets.",
}


class ValidationAgent:
    """Specialized agent for finding verification, deduplication,
    and enrichment with CVSS/CWE/OWASP mappings."""

    def __init__(
        self,
        target: str,
        scope,
        tool_registry,
        raw_findings: list,
        llm_provider=None,
        context=None,
    ):
        self.target = target
        self.scope = scope
        self.tool_registry = tool_registry
        self.raw_findings = raw_findings
        self.llm_provider = llm_provider
        self.context = context

    async def run(self) -> list:
        """Validate, deduplicate, and enrich raw findings."""

        print(f"[*] ValidationAgent processing {len(self.raw_findings)} findings...")
        start = time.monotonic()

        # Step 1: Deduplicate
        unique = self._deduplicate(self.raw_findings)
        print(f"[*] After deduplication: {len(unique)} unique findings")

        # Step 2: Enrich each finding
        enriched = []
        for finding in unique:
            enriched.append(self._enrich(finding))

        # Step 2.5: Verify candidates (Strix-style "prove it" pass)
        enriched = await self._verify_findings(enriched)

        # Step 3: Sort by severity (critical first)
        severity_order = {
            "critical": 0, "high": 1, "medium": 2,
            "low": 3, "info": 4,
        }
        enriched.sort(
            key=lambda f: severity_order.get(
                getattr(f, "severity", "info"), 99
            )
        )

        # Step 4: Add to FindingStore for final dedup
        store = FindingStore()
        for finding in enriched:
            store.add(finding)

        validated = store.get_all()

        elapsed = time.monotonic() - start
        print(
            f"[*] ValidationAgent finished in {elapsed:.1f}s — "
            f"{len(validated)} validated findings"
        )

        # Emit summary
        self._emit_event("validation_complete", {
            "total_raw": len(self.raw_findings),
            "total_validated": len(validated),
            "by_severity": self._count_by_severity(validated),
        })

        return validated

    # ------------------------------------------------------------------
    # Verification ("prove it" pass)
    # ------------------------------------------------------------------

    async def _verify_findings(self, findings: list) -> list:
        """Independently confirm each candidate. Annotates confidence/status;
        keeps all findings unless CYBRIENT_DROP_UNCONFIRMED=1 is set."""
        if not findings:
            return findings

        verifier = FindingVerifier(
            self.scope, self.tool_registry, self.llm_provider,
        )
        drop_unconfirmed = os.environ.get("CYBRIENT_DROP_UNCONFIRMED", "") in ("1", "true", "yes")

        conf_map = {"confirmed": "high", "inconclusive": "medium", "unconfirmed": "low"}
        status_map = {"confirmed": "confirmed", "inconclusive": "needs-review",
                      "unconfirmed": "unconfirmed"}

        out, counts = [], {"confirmed": 0, "unconfirmed": 0, "inconclusive": 0}
        batch = 5
        for i in range(0, len(findings), batch):
            chunk = findings[i:i + batch]
            results = await asyncio.gather(
                *[verifier.verify(f) for f in chunk], return_exceptions=True,
            )
            for f, res in zip(chunk, results):
                if isinstance(res, Exception) or not isinstance(res, dict):
                    res = {"verdict": "inconclusive", "detail": f"verify error: {res}"}
                verdict = res.get("verdict", "inconclusive")
                f.verification = verdict
                f.verification_detail = res.get("detail", "")
                f.confidence = conf_map.get(verdict, getattr(f, "confidence", "medium"))
                f.status = status_map.get(verdict, getattr(f, "status", "open"))
                counts[verdict] = counts.get(verdict, 0) + 1
                if drop_unconfirmed and verdict == "unconfirmed":
                    continue
                out.append(f)

        self._emit_event("validation_verified", counts)
        print(f"[*] Verification: {counts['confirmed']} confirmed, "
              f"{counts['inconclusive']} need review, "
              f"{counts['unconfirmed']} unconfirmed"
              + (" (dropped)" if drop_unconfirmed else ""))
        return out

    # ------------------------------------------------------------------
    # Deduplication
    # ------------------------------------------------------------------

    def _deduplicate(self, findings: list) -> list:
        """Remove duplicate findings (same type + URL + param)."""

        seen: set[str] = set()
        unique: list = []

        for finding in findings:
            category = getattr(finding, "category", "unknown")
            url = getattr(finding, "url", "")
            param = getattr(finding, "parameter", "") or ""

            key = f"{category}:{url}:{param}"

            if key in seen:
                continue

            seen.add(key)
            unique.append(finding)

        return unique

    # ------------------------------------------------------------------
    # Enrichment
    # ------------------------------------------------------------------

    def _enrich(self, finding) -> Any:
        """Enrich a finding with CVSS, CWE, OWASP, and remediation."""

        category = getattr(finding, "category", "")

        # CWE mapping
        cwe = CWE_MAP.get(category, {})
        if cwe:
            finding.cwe_id = cwe.get("cwe_id", "")
            finding.cwe_name = cwe.get("cwe_name", "")

        # OWASP mapping
        owasp = OWASP_MAP.get(category, "")
        if owasp:
            finding.owasp_category = owasp

        # CVSS scoring
        cvss = CVSS_MAP.get(category, {})
        if cvss:
            finding.cvss_score = cvss.get("score", 0.0)
            finding.cvss_vector = cvss.get("vector", "")

            # Adjust severity based on CVSS score
            score = finding.cvss_score
            if score >= 9.0:
                finding.severity = "critical"
            elif score >= 7.0:
                finding.severity = "high"
            elif score >= 4.0:
                finding.severity = "medium"
            elif score > 0.0:
                finding.severity = "low"
            else:
                finding.severity = "info"

        # Remediation
        if not getattr(finding, "remediation", ""):
            finding.remediation = REMEDIATION_MAP.get(category, "")

        # PoC generation
        if not getattr(finding, "poc", ""):
            finding.poc = self._generate_poc(finding)

        return finding

    # ------------------------------------------------------------------
    # PoC generation
    # ------------------------------------------------------------------

    def _generate_poc(self, finding) -> str:
        """Generate a proof-of-concept code snippet."""

        category = getattr(finding, "category", "")
        url = getattr(finding, "url", self.target)
        param = getattr(finding, "parameter", "test")

        poc_templates = {
            "xss": (
                f"import requests\n"
                f"r = requests.get('{url}', params={{'{param}': '<script>alert(1)</script>'}})\n"
                f"print(r.status_code, r.text[:200])"
            ),
            "sqli": (
                f"import requests\n"
                f"r = requests.get('{url}', params={{'{param}': \"1' OR '1'='1\"}})\n"
                f"print(r.status_code)"
            ),
            "blind_sqli": (
                f"import requests, time\n"
                f"t0 = time.time()\n"
                f"r = requests.get('{url}', params={{'{param}': \"1' AND SLEEP(3)--\"}})\n"
                f"print('Elapsed:', time.time() - t0)"
            ),
            "cmdi": (
                f"import requests\n"
                f"r = requests.get('{url}', params={{'{param}': '127.0.0.1; id'}})\n"
                f"print(r.text[:300])"
            ),
            "lfi": (
                f"import requests\n"
                f"r = requests.get('{url}', params={{'{param}': '../../../../../../etc/passwd'}})\n"
                f"print(r.text[:300])"
            ),
            "ssti": (
                f"import requests\n"
                f"r = requests.get('{url}', params={{'{param}': '{{{{7*7}}}}'}})\n"
                f"print(r.text)"
            ),
            "ssrf": (
                f"import requests\n"
                f"r = requests.get('{url}', params={{'{param}': 'http://169.254.169.254/latest/meta-data/'}})\n"
                f"print(r.text)"
            ),
        }

        return poc_templates.get(category, "")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _count_by_severity(self, findings: list) -> dict:
        counts: dict[str, int] = {}
        for f in findings:
            sev = getattr(f, "severity", "info")
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def _emit_event(self, event_type: str, data: dict | None = None):
        if self.context and hasattr(self.context, "events"):
            self.context.events.append({
                "type": event_type,
                "timestamp": time.time(),
                **(data or {}),
            })
