"""CVSS calibration regression test.

Every (score, vector) pair in reporting/cvss.py is recomputed with an
independent, self-contained CVSS 3.1 base-score calculator. If someone edits a
vector without updating its score (or vice versa), this test fails.

Run: PYTHONPATH=. python -m pytest tests/test_cvss.py
"""
import math

from reporting.cvss import estimate_cvss_for_category, score_to_severity

_METRIC = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _pr_value(pr: str, scope_changed: bool) -> float:
    if pr == "N":
        return 0.85
    if pr == "L":
        return 0.68 if scope_changed else 0.62
    return 0.50 if scope_changed else 0.27


def _roundup(x: float) -> float:
    # CVSS 3.1 roundup (integer-arithmetic definition from the spec).
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 10000.0
    return (math.floor(i / 10000) + 1) / 10.0


def compute_base_score(vector: str) -> float:
    """Reference CVSS 3.1 base-score computation (spec section 7)."""
    parts = dict(kv.split(":") for kv in vector.replace("CVSS:3.1/", "").split("/"))
    scope_changed = parts["S"] == "C"
    isc_complement = 1.0
    for m in ("C", "I", "A"):
        isc_complement *= 1.0 - _METRIC["CIA"][parts[m]]
    isc = 1.0 - isc_complement
    if scope_changed:
        impact = 7.52 * (isc - 0.029) - 3.25 * ((isc - 0.02) ** 15)
    else:
        impact = 6.42 * isc
    exploitability = (
        8.22
        * _METRIC["AV"][parts["AV"]]
        * _METRIC["AC"][parts["AC"]]
        * _pr_value(parts["PR"], scope_changed)
        * _METRIC["UI"][parts["UI"]]
    )
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))


# Mirror of the table under test (plus the documented fallback) so the test
# can enumerate every entry without importing private state.
_CATEGORIES = [
    "cmdi", "ssti", "file_upload", "deserialization", "code_injection",
    "sqli", "blind_sqli", "nosqli", "http_smuggling", "ssrf", "lfi", "auth",
    "xxe", "xpath", "ldap", "secrets", "jwt_analyzer", "idor",
    "mass_assignment", "business_logic", "xss", "dom_xss", "open_redirect",
    "crlf", "host_header", "prototype_pollution", "weak_crypto", "graphql",
    "cors", "info_disclosure", "rate_limit", "csrf", "clickjacking", "headers",
]


def test_every_vector_matches_its_recorded_score():
    for category in _CATEGORIES:
        recorded, vector = estimate_cvss_for_category(category)
        computed = compute_base_score(vector)
        assert abs(recorded - computed) < 0.001, (
            f"{category}: recorded {recorded} but vector {vector} "
            f"computes to {computed}"
        )
    print(f"  [PASS] {len(_CATEGORIES)} CVSS vector↔score pairs verified")


def test_fallback_vector_is_self_consistent():
    # Unknown categories must get a score that matches its own vector
    # (regression: the old fallback claimed 5.0 for a vector computing 5.3).
    recorded, vector = estimate_cvss_for_category("totally_unknown_category")
    assert abs(recorded - compute_base_score(vector)) < 0.001
    print("  [PASS] fallback vector↔score consistent")


def test_severity_band_edges():
    assert score_to_severity(0.0) == "info"
    assert score_to_severity(3.9) == "low"
    assert score_to_severity(4.0) == "medium"
    assert score_to_severity(6.9) == "medium"
    assert score_to_severity(7.0) == "high"
    assert score_to_severity(8.9) == "high"
    assert score_to_severity(9.0) == "critical"
    assert score_to_severity(10.0) == "critical"
    print("  [PASS] severity band boundaries correct")
