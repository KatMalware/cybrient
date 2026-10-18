"""Regression: per-endpoint coverage ledger (agents/coverage_ledger.py).

Pure/deterministic, no network. Verifies each discovered endpoint is classified
confirmed / inconclusive / tested / untested from the scan state, that an
UNTESTED (discovered-but-not-attempted) endpoint is surfaced with a reason, and
that the aggregate coverage % is right. Run:
PYTHONPATH=. python tests/test_coverage_ledger.py
"""
import sys

from agent.findings import Finding
from agents.coverage_ledger import build_ledger, render_ledger


class _AS:
    def __init__(self, endpoints):
        self.endpoints = set(endpoints)


class _State:
    def __init__(self, endpoints, attempted, findings):
        self.attack_surface = _AS(endpoints)
        self.attempted_tasks = attempted   # set of (tool, norm_path, param, method)
        self.findings = findings


class _Scope:
    discovered_api_urls = []


def _f(url, status):
    f = Finding(title="t", category="sqli", severity="high", confidence="high", url=url)
    f.status = status
    return f


def test_classification_and_coverage():
    endpoints = ["/login", "/api/users", "/api/orders", "/admin", "/search"]
    attempted = {
        ("sqli", "/login", "-", "GET"),
        ("xss", "/search", "q", "GET"),
        ("sqli", "/api/users", "id", "GET"),
        ("idor", "/api/orders", "id", "GET"),
    }
    findings = [
        _f("http://t/api/users?id=1", "exploited"),    # confirmed (query stripped → /api/users)
        _f("http://t/api/orders", "suspected"),         # inconclusive
        # /login + /search attempted, no finding → tested; /admin never attempted → untested
    ]
    led = build_ledger(_State(endpoints, attempted, findings), _Scope())
    by = {r["endpoint"]: r for r in led["endpoints"]}

    assert by["/api/users"]["status"] == "confirmed", by["/api/users"]
    assert by["/api/orders"]["status"] == "inconclusive", by["/api/orders"]
    assert by["/login"]["status"] == "tested" and by["/search"]["status"] == "tested"
    assert by["/admin"]["status"] == "untested" and by["/admin"]["reason"]

    s = led["summary"]
    assert s["endpoints_total"] == 5
    assert s["confirmed"] == 1 and s["inconclusive"] == 1 and s["tested"] == 2 and s["untested"] == 1
    assert s["coverage_pct"] == 80.0   # 4 of 5 exercised
    print("  [PASS] classify confirmed/inconclusive/tested/untested + 80% coverage")


def test_untested_surfaced_with_reason():
    led = build_ledger(_State(["/a", "/b"], {("sqli", "/a", "-", "GET")}, []), _Scope())
    txt = render_ledger(led)
    assert "untested" in txt and "/b" in txt
    untested = [r for r in led["endpoints"] if r["status"] == "untested"]
    assert len(untested) == 1 and untested[0]["endpoint"] == "/b"
    print("  [PASS] untested endpoint surfaced in the report with a reason")


def test_empty_state():
    led = build_ledger(_State([], set(), []), _Scope())
    assert led["summary"]["endpoints_total"] == 0 and led["summary"]["coverage_pct"] == 0.0
    print("  [PASS] empty scan → empty ledger, no crash")


if __name__ == "__main__":
    try:
        test_classification_and_coverage()
        test_untested_surfaced_with_reason()
        test_empty_state()
        print("\n  ALL COVERAGE-LEDGER TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
