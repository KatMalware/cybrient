"""Traceable OWASP Top 10 (2021) detection-coverage matrix.

This is the single source of truth that maps every registered Cybrient tool to
the OWASP category it contributes to, and — crucially — states *honestly* how
much of each category is actually testable black-box versus what needs
authenticated identities, source/config review, or out-of-band confirmation.

Design principle (matches the FP-reduction work): a tool *running* is NOT the
same as a category being *tested*. So each row carries:

    status          tested      strong black-box detectors + evidence-based confirm
                    partial     detectors exist, but full confirmation needs auth /
                                a 2nd identity / OAST / version visibility
                    blind_spot  not observable black-box — needs source / config /
                                log access (documented, not pretended)
    blackbox        True/False  can this be meaningfully tested over HTTP alone?
    confirm         what it takes to turn a *signal* into a *confirmed* finding.

``build_matrix(registered)`` cross-checks this mapping against the tools that
are actually registered, so the matrix can never silently drift from the code:
the regression test fails if a mapped tool disappears or a new detector is left
unclassified.
"""
from __future__ import annotations

from typing import Iterable

OWASP_2021 = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable & Outdated Components",
    "A07": "Identification & Authentication Failures",
    "A08": "Software & Data Integrity Failures",
    "A09": "Security Logging & Monitoring Failures",
    "A10": "Server-Side Request Forgery (SSRF)",
}

# Support / recon / verification tools — not OWASP *detectors* themselves, so
# they are deliberately NOT counted as category coverage.
SUPPORT_TOOLS = {
    "http_request", "analyze", "browser", "crawl", "validate",
    "fingerprint", "subdomain", "waf", "ffuf", "spec_import",
}

# Source-review engine: only produces findings when code is provided
# (--code-path). Listed per-category under `source_tools`, never as black-box.
SOURCE_TOOLS = {"sast"}

COVERAGE = {
    "A01": {
        "tools": ["idor", "bola", "workflow_bola", "csrf", "open_redirect", "lfi"],
        "source_tools": ["sast"],
        "blackbox": True,
        "status": "partial",
        "confirm": "two authorized identities for BOLA/IDOR; unauth differential alone is only a signal",
        "notes": "CSRF applies only to cookie-based sessions; path traversal via lfi; "
                 "full object-level authz needs CYBRIENT_ID1/ID2 (see auth login engine).",
    },
    "A02": {
        "tools": ["jwt_analyzer", "secrets", "info_disclosure", "headers"],
        "source_tools": ["sast"],
        "blackbox": False,
        "status": "partial",
        "confirm": "weak-cipher / at-rest crypto needs TLS config or source; black-box sees only transport headers + leaked secrets",
        "notes": "jwt_analyzer catches weak alg/none; headers catch missing HSTS; "
                 "true cryptographic design review is out of black-box reach.",
    },
    "A03": {
        "tools": ["sqli", "blind_sqli", "nosqli", "cmdi", "ssti", "xpath",
                  "ldap", "xss", "dom_xss", "crlf"],
        "source_tools": ["sast"],
        "blackbox": True,
        "status": "tested",
        "confirm": "evidence-based: DBMS fingerprint / sqlmap, OOB or marker execution, time-delta — not status/reflection alone",
        "notes": "Strongest category; post-FP-work detectors require real proof, "
                 "not bare 200s or reflected strings.",
    },
    "A04": {
        "tools": ["business_logic", "workflow_bola", "rate_limit", "file_upload"],
        "source_tools": ["sast"],
        "blackbox": False,
        "status": "partial",
        "confirm": "design flaws need app-context / expected-behaviour knowledge; file_upload needs a dangerous-type accepted AND retrievable/executable to confirm",
        "notes": "Insecure design is largely a review category; rate_limit/business_logic "
                 "give black-box signals for anti-automation and workflow abuse; "
                 "file_upload (CWE-434) is cross-cutting and can escalate to RCE (A03).",
    },
    "A05": {
        "tools": ["headers", "cors", "clickjacking", "host_header",
                  "http_smuggling", "xxe", "info_disclosure", "nuclei", "nikto",
                  "graphql"],
        "source_tools": [],
        "blackbox": True,
        "status": "tested",
        "confirm": "observed response headers / framing / templated checks are directly verifiable",
        "notes": "XXE folded here per OWASP-2021; header/CORS/clickjacking are "
                 "directly observable config facts; graphql covers introspection "
                 "exposure (can also surface A01/A03).",
    },
    "A06": {
        "tools": ["cve_scan", "vuln_db", "nuclei"],
        "source_tools": [],
        "blackbox": True,
        "status": "partial",
        "confirm": "needs a disclosed/fingerprinted version; full SCA needs an SBOM or dependency manifest",
        "notes": "Version-based CVE matching only works when the component version "
                 "is observable; dependency-graph SCA needs source.",
    },
    "A07": {
        "tools": ["auth", "jwt_analyzer", "rate_limit"],
        "source_tools": [],
        "blackbox": True,
        "status": "partial",
        "confirm": "weak-password/default-creds/enumeration require a real auth API (not a catch-all SPA shell); MFA/session-fixation need flow context",
        "notes": "auth tool now evidence-gated (JSON success, not bare 200) after the "
                 "noteboat catch-all FP; brute-force is approval-gated.",
    },
    "A08": {
        "tools": ["deserialization", "prototype_pollution", "mass_assignment"],
        "source_tools": ["sast"],
        "blackbox": False,
        "status": "partial",
        "confirm": "deser/PP need a demonstrable gadget effect (5xx/behaviour change), not mere reflection; CI/CD & update-integrity need source",
        "notes": "prototype_pollution now validates only on a real gadget crash, not a "
                 "reflected marker (noteboat FP); supply-chain integrity is source review.",
    },
    "A09": {
        "tools": [],
        "source_tools": [],
        "blackbox": False,
        "status": "blind_spot",
        "confirm": "not observable from the outside — needs application logs / SIEM / alerting access",
        "notes": "DOCUMENTED BLIND SPOT: logging & monitoring failures cannot be "
                 "proven black-box. rate_limit is only a weak anti-automation proxy.",
    },
    "A10": {
        "tools": ["ssrf"],
        "source_tools": [],
        "blackbox": True,
        "status": "partial",
        "confirm": "in-band: HTTP-200 internal content not matching the payload; BLIND: an out-of-band OAST callback (now supported — set --oast-url)",
        "notes": "ssrf requires HTTP-200 internal content not matching the "
                 "reflected payload; BLIND SSRF is now confirmed out-of-band via "
                 "the built-in OAST collaborator (oast/) when --oast-url is set and "
                 "the target can reach it → 'tested' with OAST, 'partial' without.",
    },
}


def all_mapped_tools() -> set:
    """Every tool named anywhere in the matrix (detectors + source tools)."""
    out = set()
    for info in COVERAGE.values():
        out.update(info.get("tools", []))
        out.update(info.get("source_tools", []))
    return out


def build_matrix(registered: Iterable[str]) -> list:
    """Cross-check the mapping against the live registry. Each row reports which
    mapped tools are actually present vs missing, so the matrix stays truthful."""
    reg = set(registered)
    rows = []
    for code, title in OWASP_2021.items():
        info = COVERAGE[code]
        mapped = list(info.get("tools", []))
        present = [t for t in mapped if t in reg]
        missing = [t for t in mapped if t not in reg]
        src_present = [t for t in info.get("source_tools", []) if t in reg]
        rows.append({
            "code": code,
            "title": title,
            "status": info["status"],
            "blackbox": info["blackbox"],
            "tools_present": present,
            "tools_missing": missing,          # mapped but NOT registered → drift
            "source_tools": src_present,
            "confirm": info["confirm"],
            "notes": info["notes"],
        })
    return rows


def unclassified_detectors(registered: Iterable[str]) -> list:
    """Registered tools that are neither mapped to a category nor known support/
    source tools — i.e. a detector someone forgot to classify."""
    reg = set(registered)
    known = all_mapped_tools() | SUPPORT_TOOLS | SOURCE_TOOLS
    return sorted(t for t in reg if t not in known)


def render(registered: Iterable[str]) -> str:
    """A readable text matrix for the CLI / reports."""
    rows = build_matrix(registered)
    glyph = {"tested": "[TESTED]", "partial": "[PARTIAL]", "blind_spot": "[BLIND SPOT]"}
    out = ["OWASP Top 10 (2021) — Cybrient detection coverage matrix", "=" * 78]
    for r in rows:
        bb = "black-box" if r["blackbox"] else "needs source/auth/OAST"
        out.append(f"{r['code']}  {r['title']}   {glyph.get(r['status'], r['status'])}  ({bb})")
        tools = ", ".join(r["tools_present"]) or "—"
        out.append(f"      tools:   {tools}")
        if r["source_tools"]:
            out.append(f"      source:  {', '.join(r['source_tools'])} (only with --code-path)")
        if r["tools_missing"]:
            out.append(f"      MISSING (mapped but not registered): {', '.join(r['tools_missing'])}")
        out.append(f"      confirm: {r['confirm']}")
    extra = unclassified_detectors(registered)
    if extra:
        out.append("")
        out.append(f"UNCLASSIFIED tools (need a category mapping): {', '.join(extra)}")
    out.append("=" * 78)
    tested = sum(1 for r in rows if r["status"] == "tested")
    partial = sum(1 for r in rows if r["status"] == "partial")
    blind = sum(1 for r in rows if r["status"] == "blind_spot")
    out.append(f"Summary: {tested} tested, {partial} partial, {blind} blind spot "
               f"(of {len(rows)} categories). 'partial'/'blind spot' are honest "
               f"limits, not failures.")
    return "\n".join(out)
