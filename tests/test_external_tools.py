"""Regression: external-tool boundary enforcement (core/external_tools.py).

Subprocess scanners bypass the per-request guard, so we gate them at launch.
Verifies scope/metadata/governor refusals and the rate-flag translation.
Deterministic, no network. Run: PYTHONPATH=. python tests/test_external_tools.py
"""
import sys
import time

from core.external_tools import ensure_external_allowed, rate_args


class Scope:
    def __init__(self, hosts=("target.test",), **kw):
        self.allowed_hosts = set(hosts)
        self.deny_hosts = set()
        self.aborted = False
        self._kill_reason = ""
        self.deadline_ts = None
        self.request_budget = None
        self._net_count = 0
        self.min_interval = 0.0
        for k, v in kw.items():
            setattr(self, k, v)


def test_in_scope_allowed_and_counted():
    s = Scope()
    ok, reason = ensure_external_allowed(s, "https://target.test/x", "sqlmap")
    assert ok and reason == ""
    assert s._net_count == 1          # launch charged to the budget
    print("  [PASS] in-scope launch allowed and counted against the budget")


def test_offscope_refused():
    ok, reason = ensure_external_allowed(Scope(), "https://evil.test/x", "nuclei")
    assert ok is False and "scope" in reason
    print("  [PASS] off-scope target refused")


def test_metadata_refused():
    # metadata IP, even if someone allowlisted it
    ok, reason = ensure_external_allowed(Scope(hosts=["169.254.169.254"]),
                                         "http://169.254.169.254/latest/", "ssrfmap")
    assert ok is False and "metadata" in reason
    print("  [PASS] internal / cloud-metadata target refused")


def test_governor_refusals():
    assert ensure_external_allowed(Scope(aborted=True, _kill_reason="user"),
                                   "https://target.test/x", "nikto")[0] is False
    assert ensure_external_allowed(Scope(deadline_ts=time.monotonic() - 1),
                                   "https://target.test/x", "nikto")[0] is False
    assert ensure_external_allowed(Scope(request_budget=5, _net_count=5),
                                   "https://target.test/x", "sqlmap")[0] is False
    print("  [PASS] kill switch / deadline / exhausted budget all refuse launch")


def test_rate_args_translation():
    s = Scope(min_interval=0.2)              # 5 req/s
    assert rate_args(s, "nuclei") == ["-rl", "5"]
    assert rate_args(s, "sqlmap") == ["--delay=0.20"]
    assert rate_args(s, "nikto") == ["-Pause", "1"]      # rounds up to >=1s
    assert rate_args(Scope(), "nuclei") == []            # no limit → no flag
    print("  [PASS] rate limit translated to each tool's throttle flag")


if __name__ == "__main__":
    tests = [test_in_scope_allowed_and_counted, test_offscope_refused,
             test_metadata_refused, test_governor_refusals, test_rate_args_translation]
    try:
        for t in tests:
            t()
        print("\n  ALL EXTERNAL-TOOL TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
