"""Labelled benchmark corpus: (tool, target app, path, param, ground-truth).

Each vulnerable case has a matched safe control on the hardened app, so the
score reflects BOTH recall (did we catch the real bug?) and the false-positive
rate (did we stay quiet on the safe look-alike?). Extend by appending cases.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Case:
    id: str
    tool: str          # registry tool name
    owasp: str         # OWASP-2021 category
    app: str           # "vuln" | "safe"
    path: str          # request path on that app
    param: str | None  # parameter under test (None if N/A)
    vulnerable: bool   # ground truth: should this be flagged?
    note: str = ""


CASES = [
    # A05 Security Misconfiguration — missing security headers
    Case("headers.vuln", "headers", "A05", "vuln", "/", None, True, "no CSP/HSTS/XFO"),
    Case("headers.safe", "headers", "A05", "safe", "/", None, False, "all headers present"),
    # A05 — clickjacking (framable)
    Case("clickjacking.vuln", "clickjacking", "A05", "vuln", "/", None, True, "no X-Frame-Options"),
    Case("clickjacking.safe", "clickjacking", "A05", "safe", "/", None, False, "X-Frame-Options: DENY"),
    # A05 — CORS misconfiguration (reflected origin + credentials)
    Case("cors.vuln", "cors", "A05", "vuln", "/", None, True, "ACAO reflects Origin + ACAC true"),
    Case("cors.safe", "cors", "A05", "safe", "/", None, False, "no CORS exposure"),
    # A01 — open redirect
    Case("open_redirect.vuln", "open_redirect", "A01", "vuln", "/redirect", "url", True, "302 to attacker URL"),
    Case("open_redirect.safe", "open_redirect", "A01", "safe", "/redirect", "url", False, "redirects internally only"),
    # A03 Injection — reflected XSS
    Case("xss.vuln", "xss", "A03", "vuln", "/xss", "q", True, "raw reflected parameter"),
    Case("xss.safe", "xss", "A03", "safe", "/xss", "q", False, "HTML-escaped reflection"),
    # A02/A05 — sensitive file / info disclosure
    Case("info.vuln", "info_disclosure", "A02", "vuln", "/", None, True, "/.env leaks secrets"),
    Case("info.safe", "info_disclosure", "A02", "safe", "/", None, False, "catch-all 200, no secrets"),
    # A03 Injection — error-based SQL injection (native detection, no sqlmap)
    Case("sqli.vuln", "sqli", "A03", "vuln", "/sqli", "id", True, "quote triggers a SQL error"),
    Case("sqli.safe", "sqli", "A03", "safe", "/sqli", "id", False, "no SQL error on injection"),
    # A03 Injection — command injection (execution, not reflection)
    Case("cmdi.vuln", "cmdi", "A03", "vuln", "/cmd", "cmd", True, "shell executes injected echo"),
    Case("cmdi.safe", "cmdi", "A03", "safe", "/cmd", "cmd", False, "no execution / no reflection"),
    # A03 Injection — server-side template injection
    Case("ssti.vuln", "ssti", "A03", "vuln", "/ssti", "name", True, "{{7*7}} evaluates to 49"),
    Case("ssti.safe", "ssti", "A03", "safe", "/ssti", "name", False, "template not evaluated"),
    # A03 Injection / A01 — local file inclusion (path traversal)
    Case("lfi.vuln", "lfi", "A03", "vuln", "/lfi", "file", True, "traversal reads /etc/passwd"),
    Case("lfi.safe", "lfi", "A03", "safe", "/lfi", "file", False, "traversal not honoured"),
    # A10 SSRF — BLIND, confirmed out-of-band via the OAST collaborator
    Case("ssrf.blind.vuln", "ssrf", "A10", "vuln", "/fetch", "url", True, "server fetches attacker URL (OAST callback)"),
    Case("ssrf.blind.safe", "ssrf", "A10", "safe", "/fetch", "url", False, "no server-side fetch, no callback"),
    # FP-tempting look-alikes — reflection/echo that naive scanners over-flag.
    Case("xss.json.safe", "xss", "A03", "safe", "/api/echo", "q", False, "reflected into JSON, not executable HTML"),
    Case("cmdi.reflect.safe", "cmdi", "A03", "safe", "/cmd", "cmd", False, "payload echoed verbatim (reflection, not execution)"),
    Case("open_redirect.reflect.safe", "open_redirect", "A01", "safe", "/goto", "url", False, "url reflected in body, no actual redirect"),
]
