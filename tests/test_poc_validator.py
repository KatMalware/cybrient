"""Regression: PoC validation tier (status = exploited / validated / suspected).

A finding is promoted to 'exploited' ONLY when its captured evidence
demonstrates real impact; config-only issues never are. Pure, deterministic,
no network. Run: PYTHONPATH=. python tests/test_poc_validator.py
"""
import sys

from agent.findings import Finding
from agents.poc_validator import PoCValidator, exploited_reason


def _mk(category, details=None, verification="suspected", evidence=None):
    ev = evidence if evidence is not None else [{"type": category, "details": details or {}}]
    return Finding(title="t", category=category, severity="high", confidence="high",
                   url="http://t/x", evidence=ev, verification=verification)


def test_exploited_cases():
    assert exploited_reason(_mk("sqli", {"technique": "error_based", "database_type": "SQLite", "payload": "')"}))
    assert exploited_reason(_mk("sqli", {"sqlmap": {"sqlmap_vulnerable": True}}))
    assert exploited_reason(_mk("ssrf", {"evidence": [{"type": "internal_access", "indicator": "root:x:0:0", "payload": "http://169.254.169.254/"}]}))
    assert exploited_reason(_mk("idor", {"path_idor": [{"path_template": "/api/Users/{id}"}]}))
    assert exploited_reason(_mk("info_disclosure", {"disclosures": [{"type": "unauthenticated_api_exposure", "path": "http://t/api/auth/me", "indicators": ["email address"]}]}))
    assert exploited_reason(_mk("xss", verification="confirmed"))
    assert exploited_reason(_mk("cve", evidence=[{"type": "known_cve", "details": {"validated": True, "cve_id": "CVE-2025-1"}}]))
    print("  [PASS] exploited: sqli/ssrf/idor/info/xss/cve with real impact evidence")


def test_not_exploited_cases():
    # Thin / rejected evidence must NOT promote.
    assert exploited_reason(_mk("ssrf", {"evidence": []})) is None
    assert exploited_reason(_mk("idor", {})) is None
    assert exploited_reason(_mk("sqli", {"technique": "boolean"})) is None  # no DBMS/sqlmap
    # Config-only issues are never "exploited", even when tool-confirmed.
    assert exploited_reason(_mk("headers", {"missing_headers": [{"header": "CSP"}]}, verification="confirmed")) is None
    assert exploited_reason(_mk("cors", {}, verification="confirmed")) is None
    assert exploited_reason(_mk("csrf", {}, verification="confirmed")) is None
    print("  [PASS] not-exploited: thin evidence + config issues (headers/cors/csrf) excluded")


def test_validate_assigns_tiers():
    fx = _mk("sqli", {"sqlmap": {"sqlmap_vulnerable": True}})
    fc = _mk("headers", {"missing_headers": [{"header": "CSP"}]}, verification="confirmed")
    fs = _mk("cors", {}, verification="suspected")
    n = PoCValidator().validate([fx, fc, fs])
    assert n == 1, n
    assert fx.status == "exploited" and fx.poc, fx.status
    assert fc.status == "validated", fc.status
    assert fs.status == "suspected", fs.status
    print("  [PASS] validate(): exploited / validated / suspected tiers assigned")


if __name__ == "__main__":
    try:
        test_exploited_cases()
        test_not_exploited_cases()
        test_validate_assigns_tiers()
        print("\n  ALL POC-VALIDATOR TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
