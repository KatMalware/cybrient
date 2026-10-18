"""Regression: resumable-scan checkpointing (core/checkpoint.py).

Verifies the save → load → restore round-trip: a scan's attempted tasks,
findings (full fields incl. status tier) and attack surface survive a crash and
come back on resume, so the planner skips done work. Deterministic, no network,
uses a temp dir. Run: PYTHONPATH=. python tests/test_checkpoint.py
"""
import os
import sys
import tempfile

from agent.findings import Finding
from core.checkpoint import save_checkpoint, load_checkpoint, restore_into, checkpoint_path


class _AS:
    def __init__(self):
        self.endpoints = set()
        self.parameters = set()
        self.pages = []


class _State:
    def __init__(self, target="http://t"):
        self.target = target
        self.attempted_tasks = set()
        self.findings = []
        self.attack_surface = _AS()


class _Scope:
    def __init__(self):
        self.discovered_api_urls = []


def _populated():
    s = _State()
    s.attempted_tasks.add(("sqli", "/login", "id", "GET"))
    s.attempted_tasks.add(("xss", "/search", "q", "GET"))
    s.attack_surface.endpoints.update(["/login", "/search", "/admin"])
    s.attack_surface.parameters.update(["id", "q"])
    f = Finding(title="SQLi", category="sqli", severity="high", confidence="high",
                url="http://t/login?id=1")
    f.status = "exploited"
    f.poc = "sqlmap confirmed"
    s.findings.append(f)
    return s


def test_save_load_restore_roundtrip():
    with tempfile.TemporaryDirectory() as d:
        src, scope = _populated(), _Scope()
        scope.discovered_api_urls = ["http://t/api/me"]
        assert save_checkpoint(src, d, scope, status="interrupted", step=7) is True
        assert os.path.isfile(checkpoint_path(d))

        data = load_checkpoint(d)
        assert data and data["status"] == "interrupted" and data["step"] == 7

        # restore into a FRESH state (simulating a resumed process)
        dst, dscope = _State(), _Scope()
        r = restore_into(dst, data, dscope)
        assert r["attempted"] == 2 and r["findings"] == 1
        assert ("sqli", "/login", "id", "GET") in dst.attempted_tasks
        assert dst.findings[0].category == "sqli"
        assert dst.findings[0].status == "exploited"       # tier survived
        assert dst.findings[0].poc == "sqlmap confirmed"   # full fields survived
        assert "/admin" in dst.attack_surface.endpoints
        assert "http://t/api/me" in dscope.discovered_api_urls
        print("  [PASS] save → load → restore round-trip (tasks, findings, surface, api urls)")


def test_resume_lets_planner_skip_done_work():
    # The whole point: restored attempted_tasks means the task is 'already done'.
    with tempfile.TemporaryDirectory() as d:
        save_checkpoint(_populated(), d, _Scope(), step=4)
        dst = _State()
        restore_into(dst, load_checkpoint(d), _Scope())
        key = ("sqli", "/login", "id", "GET")
        assert key in dst.attempted_tasks   # planner's is_attempted() → True → skip
        print("  [PASS] restored attempted tasks → planner skips already-done work")


def test_no_checkpoint_and_bad_version():
    with tempfile.TemporaryDirectory() as d:
        assert load_checkpoint(d) is None                 # none yet
        with open(checkpoint_path(d), "w") as f:
            f.write('{"version": 999}')
        assert load_checkpoint(d) is None                 # wrong version ignored
        print("  [PASS] missing / incompatible checkpoint → None (fresh start, no crash)")


if __name__ == "__main__":
    tests = [test_save_load_restore_roundtrip, test_resume_lets_planner_skip_done_work,
             test_no_checkpoint_and_bad_version]
    try:
        for t in tests:
            t()
        print("\n  ALL CHECKPOINT TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
