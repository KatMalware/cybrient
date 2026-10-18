"""Regression gate: detection-accuracy benchmark (benchmark/).

Runs the real tools against the labelled loopback corpus and asserts the
accuracy bars hold. This is both the measured-accuracy deliverable and a gate:
if a change reintroduces a false positive (safe control flagged) or a false
negative (real bug missed — e.g. the XSS GET→POST regression this suite
caught), the bar fails. Offline, deterministic. Run:
PYTHONPATH=. python tests/test_benchmark.py
"""
import asyncio
import sys

from benchmark.harness import run_benchmark


def test_accuracy_and_balance():
    result = asyncio.run(run_benchmark())   # run the corpus once
    m = result["metrics"]

    errors = [c for c in result["cases"] if c["error"]]
    assert not errors, f"tool errors during benchmark: {[(c['id'], c['error']) for c in errors]}"
    # Core promise: ZERO false positives on the safe controls.
    assert m["fp"] == 0, [c["id"] for c in result["cases"] if c["outcome"] == "FP"]
    # And no regressions that drop real detections.
    assert m["fn"] == 0, [c["id"] for c in result["cases"] if c["outcome"] == "FN"]
    assert m["precision"] == 1.0 and m["recall"] == 1.0, m
    print(f"  [PASS] accuracy bars: precision={m['precision']} recall={m['recall']} "
          f"fp_rate={m['fp_rate']} (n={m['total']}, TP={m['tp']} TN={m['tn']})")

    # A benchmark with only vulnerable cases can't measure false positives.
    vuln = [c for c in result["cases"] if c["expected_vulnerable"]]
    safe = [c for c in result["cases"] if not c["expected_vulnerable"]]
    assert len(vuln) >= 5 and len(safe) >= 5, (len(vuln), len(safe))
    # The OAST blind-SSRF case must actually be exercised + confirmed.
    blind = [c for c in result["cases"] if c["id"] == "ssrf.blind.vuln"]
    assert blind and blind[0]["outcome"] == "TP", "blind SSRF not confirmed via OAST"
    print(f"  [PASS] corpus balanced ({len(vuln)} vuln + {len(safe)} safe) incl. OAST blind SSRF")


if __name__ == "__main__":
    try:
        test_accuracy_and_balance()
        print("\n  ALL BENCHMARK TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
