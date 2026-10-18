"""Regression: OWASP Top 10 coverage matrix stays traceable to the registry.

Guards against the matrix drifting from the code: every tool the matrix names
must actually be registered, and every registered detector must be classified
(mapped to a category, or declared support/source). Also pins the honest labels
(A09 is a documented blind spot; A03 is the strongest category).

Run: PYTHONPATH=. python tests/test_owasp_coverage.py
"""
import sys

from scope.manager import ScopeManager
from tools.registry import ToolRegistry
from core.owasp_coverage import (OWASP_2021, build_matrix, all_mapped_tools,
                                 unclassified_detectors, render, SUPPORT_TOOLS,
                                 SOURCE_TOOLS)


def _registered():
    reg = ToolRegistry.register_all_defaults(ScopeManager(allowed_hosts=["x.test"]))
    return set(reg.list_tools())


def test_all_ten_categories_present():
    rows = build_matrix(_registered())
    assert len(rows) == 10
    assert [r["code"] for r in rows] == list(OWASP_2021.keys())
    print("  [PASS] all 10 OWASP-2021 categories present and ordered")


def test_no_mapping_drift():
    """Every tool the matrix references must actually be registered."""
    reg = _registered()
    missing = sorted(all_mapped_tools() - reg)
    assert not missing, f"matrix names unregistered tools: {missing}"
    rows = build_matrix(reg)
    assert all(not r["tools_missing"] for r in rows), \
        [(r["code"], r["tools_missing"]) for r in rows if r["tools_missing"]]
    print("  [PASS] no drift: every mapped tool is actually registered")


def test_every_detector_is_classified():
    """No registered tool may be silently unclassified."""
    reg = _registered()
    orphans = unclassified_detectors(reg)
    assert not orphans, f"unclassified detectors: {orphans}"
    # sanity: the known buckets partition the registry
    assert (all_mapped_tools() | SUPPORT_TOOLS | SOURCE_TOOLS) >= reg
    print(f"  [PASS] all {len(reg)} registered tools classified (detector/support/source)")


def test_honest_labels():
    rows = {r["code"]: r for r in build_matrix(_registered())}
    # A09 must be an honest blind spot, not pretended coverage.
    assert rows["A09"]["status"] == "blind_spot"
    assert rows["A09"]["blackbox"] is False
    assert rows["A09"]["tools_present"] == []
    # A03 injection is the strongest, fully black-box category.
    assert rows["A03"]["status"] == "tested" and rows["A03"]["blackbox"] is True
    assert {"sqli", "xss"} <= set(rows["A03"]["tools_present"])
    # A10 SSRF present and mapped to the ssrf tool.
    assert rows["A10"]["tools_present"] == ["ssrf"]
    print("  [PASS] honest labels: A09 blind spot, A03 tested, A10→ssrf")


def test_render_runs():
    txt = render(_registered())
    assert "OWASP Top 10" in txt and "BLIND SPOT" in txt and "Summary:" in txt
    print("  [PASS] render() produces a readable matrix with a summary line")


if __name__ == "__main__":
    tests = [test_all_ten_categories_present, test_no_mapping_drift,
             test_every_detector_is_classified, test_honest_labels, test_render_runs]
    try:
        for t in tests:
            t()
        print("\n  ALL OWASP-COVERAGE TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
