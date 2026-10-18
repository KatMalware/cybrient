"""Tests for persistent per-target memory + learned priors (offline, temp DB).

    PYTHONPATH=. python tests/test_memory.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from memory.store import ScanMemory
from agent.planning_engine import PlanningEngine
import agent.planning_engine as PE

_fail = []


def check(cond, msg):
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        _fail.append(msg)


def _mem():
    fd, path = tempfile.mkstemp(suffix="_cybrient_mem.db")
    os.close(fd)
    os.unlink(path)  # let ScanMemory create it fresh
    return ScanMemory(db_path=path, enabled=True), path


def test_record_and_prior():
    mem, path = _mem()
    try:
        # 3 confirmed, 1 refuted for (search, sqli) on target A.
        for _ in range(3):
            mem.record_outcome("http://a.test/x", "search", "sqli", "confirmed")
        mem.record_outcome("http://a.test/x", "search", "sqli", "refuted")
        prior = mem.prior_for("a.test", "search", "sqli")
        check(abs(prior - 0.75) < 1e-6, f"prior = confirmed-rate (got {prior})")
        check(mem.prior_for("a.test", "login", "sqli") is None,
              "no history → prior None")
    finally:
        mem.close(); os.path.exists(path) and os.unlink(path)


def test_per_target_isolation():
    mem, path = _mem()
    try:
        mem.record_outcome("http://a.test/", "search", "sqli", "confirmed")
        check(mem.prior_for("b.test", "search", "sqli") is None,
              "target B does not see target A's history (isolation)")
    finally:
        mem.close(); os.path.exists(path) and os.unlink(path)


def test_refuses_sensitive_fields():
    mem, path = _mem()
    try:
        raised = False
        try:
            mem.record_scan("http://a.test", "s1", 1, 0, cookie="session=abc")
        except ValueError:
            raised = True
        check(raised, "record_scan refuses a sensitive field (cookie)")
    finally:
        mem.close(); os.path.exists(path) and os.unlink(path)


def test_inspect_export_clear_disable():
    mem, path = _mem()
    try:
        mem.record_outcome("http://a.test/", "search", "sqli", "confirmed")
        mem.record_finding("http://a.test/", "sqli", "/search", "q", "high", "confirmed")
        info = mem.inspect("a.test")
        check(info["test_outcomes"] >= 1 and info["findings"] >= 1, "inspect counts rows")
        exp = mem.export("a.test")
        check("test_outcomes" in exp and exp["findings"], "export returns structured data")
        n = mem.clear("a.test")
        check(n >= 2 and mem.inspect("a.test")["test_outcomes"] == 0,
              "clear removes the target's rows")
    finally:
        mem.close(); os.path.exists(path) and os.unlink(path)

    # Disabled store is a no-op and never raises.
    off = ScanMemory(enabled=False)
    off.record_outcome("x", "search", "sqli", "confirmed")
    check(off.prior_for("x", "search", "sqli") is None and off.inspect()["enabled"] is False,
          "disabled memory is an inert no-op")


def test_engine_uses_learned_prior():
    mem, path = _mem()
    try:
        # Seed strong history: sqli on search confirmed repeatedly.
        for _ in range(5):
            mem.record_outcome("http://t/", "search", "sqli", "confirmed")

        surface = {"api_inventory": [{"url": "http://t/search", "method": "GET",
                                      "query_parameters": ["q"]}],
                   "forms": [], "api_endpoints": [], "pages": [], "endpoints": []}

        base = PlanningEngine("http://t", memory=None)
        base.ingest(surface)
        base_sqli = next(h for h in base.hypotheses.values()
                         if h.vuln_class == "sqli" and h.endpoint_class == "search")

        learned = PlanningEngine("http://t", memory=mem)
        learned.ingest(surface)
        learned_sqli = next(h for h in learned.hypotheses.values()
                            if h.vuln_class == "sqli" and h.endpoint_class == "search")

        check(learned_sqli.confidence > base_sqli.confidence,
              f"history raised the sqli prior ({base_sqli.confidence} → {learned_sqli.confidence})")
        check(any(e.source == "history" for e in learned_sqli.evidence),
              "learned hypothesis records 'history' provenance")
        # Bounded influence — never jumps to certainty from history alone.
        check(learned_sqli.confidence <= 0.95,
              "learned prior is bounded (history prioritises, not proof)")
    finally:
        mem.close(); os.path.exists(path) and os.unlink(path)


def test_engine_persist_roundtrip():
    mem, path = _mem()
    try:
        surface = {"api_inventory": [{"url": "http://t/search", "method": "GET",
                                      "query_parameters": ["q"]}],
                   "forms": [], "api_endpoints": [], "pages": [], "endpoints": []}
        e = PlanningEngine("http://t", memory=mem)
        e.ingest(surface)
        sqli = next(h for h in e.hypotheses.values() if h.vuln_class == "sqli")
        sqli.status = PE.CONFIRMED
        wrote = e.persist()
        check(wrote >= 1, "persist writes resolved outcomes")
        check(mem.prior_for("t", "search", "sqli") is not None,
              "persisted outcome is retrievable as a future prior")
    finally:
        mem.close(); os.path.exists(path) and os.unlink(path)


if __name__ == "__main__":
    test_record_and_prior()
    test_per_target_isolation()
    test_refuses_sensitive_fields()
    test_inspect_export_clear_disable()
    test_engine_uses_learned_prior()
    test_engine_persist_roundtrip()
    if _fail:
        print(f"\n  ❌ {len(_fail)} check(s) failed")
        sys.exit(1)
    print("\n  ALL MEMORY TESTS PASSED ✅")
