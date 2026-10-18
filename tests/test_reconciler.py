"""Regression: finding reconciliation + exploitation queue (agents/reconciler.py).

Pure, deterministic, no network. Verifies cross-tool merge (same issue on the
same endpoint+param collapses to one finding with combined evidence), that
distinct params/hosts/categories are NOT merged, corroboration confidence
boost, severity = strongest, and the priority ordering of the exploitation
queue. Run: PYTHONPATH=. python tests/test_reconciler.py
"""
import sys

from agent.findings import Finding
from agents.reconciler import Reconciler


def _mk(category, url, param=None, severity="high", confidence="low",
        title=None, evidence=None, status="open", verification="unverified"):
    return Finding(title=title or f"{category} finding", category=category,
                   severity=severity, confidence=confidence, url=url, parameter=param,
                   evidence=evidence if evidence is not None else [{"type": category}],
                   status=status, verification=verification)


def test_crosstool_merge():
    f1 = _mk("sqli", "http://t/api/x", "id", title="SQLi via error", evidence=[{"type": "error_based"}])
    f2 = _mk("blind_sqli", "http://t/api/x", "id", title="Blind SQLi", evidence=[{"type": "time_based"}])
    out = Reconciler().reconcile([f1, f2])
    assert len(out) == 1, len(out)
    m = out[0]
    # combined evidence + a reconciliation record
    types = {e.get("type") for e in m.evidence}
    assert {"error_based", "time_based", "reconciliation"} <= types, types
    meta = next(e for e in m.evidence if e["type"] == "reconciliation")
    assert meta["merged_count"] == 2 and meta["corroborated"] is True
    assert set(meta["sources"]) == {"sqli", "blind_sqli"}
    print("  [PASS] cross-tool merge: sqli+blind_sqli on same endpoint → 1 corroborated finding")


def test_corroboration_bumps_confidence():
    f1 = _mk("idor", "http://t/api/u/1", "id", confidence="low", title="BOLA A")
    f2 = _mk("bola", "http://t/api/u/1", "id", confidence="low", title="IDOR B")
    out = Reconciler().reconcile([f1, f2])
    assert len(out) == 1 and out[0].confidence == "medium", out[0].confidence
    print("  [PASS] two independent reports corroborate → confidence low → medium (one notch)")


def test_no_merge_distinct():
    # different parameter, different host, different category must NOT merge
    a = _mk("sqli", "http://t/api/x", "id")
    b = _mk("sqli", "http://t/api/x", "name")        # diff param
    c = _mk("sqli", "http://other/api/x", "id")      # diff host
    d = _mk("xss", "http://t/api/x", "id")           # diff category
    out = Reconciler().reconcile([a, b, c, d])
    assert len(out) == 4, len(out)
    print("  [PASS] distinct param / host / category are kept separate")


def test_severity_is_strongest():
    f1 = _mk("sqli", "http://t/api/x", "id", severity="medium", title="A")
    f2 = _mk("sqli", "http://t/api/x", "id", severity="critical", title="B")
    out = Reconciler().reconcile([f1, f2])
    assert len(out) == 1 and out[0].severity == "critical", out[0].severity
    print("  [PASS] merged severity = strongest of the group")


def test_singleton_untouched():
    f = _mk("ssrf", "http://t/api/x", "url", evidence=[{"type": "ssrf"}])
    out = Reconciler().reconcile([f])
    assert len(out) == 1
    assert all(e.get("type") != "reconciliation" for e in out[0].evidence)
    assert out[0].confidence == "low"  # no spurious bump for a lone finding
    print("  [PASS] singleton finding passes through unchanged (no recon metadata)")


def test_queue_priority_order():
    exploited = _mk("sqli", "http://t/a", "id", severity="high", status="exploited")
    exploited.poc = "sqlmap confirmed"
    val_crit = _mk("xss", "http://t/b", "q", severity="critical", status="validated")
    susp_high = _mk("headers", "http://t/c", severity="high", status="suspected")
    susp_low = _mk("cors", "http://t/d", severity="low", status="suspected")
    q = Reconciler().build_queue([susp_low, susp_high, val_crit, exploited])
    order = [(it["status"], it["severity"]) for it in q]
    # exploited first regardless of severity, then validated, then suspected by severity
    assert order == [("exploited", "high"), ("validated", "critical"),
                     ("suspected", "high"), ("suspected", "low")], order
    assert q[0]["rank"] == 1 and q[0]["reason"] == "sqlmap confirmed"
    assert "_sort" not in q[0]  # internal sort key stripped from output
    print("  [PASS] exploitation queue ordered by tier → severity; reason + rank set")


if __name__ == "__main__":
    tests = [test_crosstool_merge, test_corroboration_bumps_confidence, test_no_merge_distinct,
             test_severity_is_strongest, test_singleton_untouched, test_queue_priority_order]
    try:
        for t in tests:
            t()
        print("\n  ALL RECONCILER TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
