"""Tests for the provenance-tracked application model + multi-step scenarios.

    PYTHONPATH=. python tests/test_knowledge_graph.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.knowledge_graph import build_application_model, ApplicationModel

_fail = []


def check(cond, msg):
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
    if not cond:
        _fail.append(msg)


# A surface where resource "orders" has a creation workflow (POST /api/orders)
# AND an object read (GET /api/orders/{id}) → a workflow-BOLA scenario exists.
SURFACE = {
    "forms": [
        {"action": "http://t/api/orders", "method": "POST",
         "parameters": ["item", "qty"]},
        {"action": "http://t/login", "method": "POST",
         "parameters": ["email", "password"]},
    ],
    "api_inventory": [
        {"url": "http://t/api/orders/42", "method": "GET", "query_parameters": []},
        {"url": "http://t/go", "method": "GET", "query_parameters": ["url"]},
    ],
    "api_endpoints": ["/style.css"],
    "pages": [], "endpoints": [],
}


def test_build_and_provenance():
    m = build_application_model(SURFACE, "http://t")
    s = m.summary()
    check(s["nodes"].get("endpoint", 0) >= 3, "endpoints modeled")
    check("orders" in s["resources"], "resource 'orders' inferred from REST paths")
    # Every edge must carry provenance (no evidence-free inference).
    check(all(e.provenance for e in m.edges.values()),
          "every edge carries provenance (no invented relationships)")
    # CRUD edges inferred from method.
    kinds = {e.kind for e in m.edges.values()}
    check("creates" in kinds and "reads" in kinds,
          "CRUD edges inferred (POST→creates, GET→reads)")
    check("has_param" in kinds, "endpoint→parameter edges present")
    check("may_redirect" in kinds, "URL-valued param → may_redirect edge")


def test_resource_crud_grouping():
    m = build_application_model(SURFACE, "http://t")
    creators = m._endpoints_for_resource("resource:orders", ("creates", "updates"))
    readers = m._endpoints_for_resource("resource:orders", ("reads",))
    check(len(creators) >= 1, "orders has a creation endpoint (POST)")
    check(any(n.attrs.get("has_object_id") for _, n in readers),
          "orders has an object-read endpoint (GET /orders/{id})")


def test_multistep_scenario_detection():
    m = build_application_model(SURFACE, "http://t")
    scen = m.scenarios()
    check(len(scen) == 1 and scen[0]["type"] == "workflow_bola",
          "detects exactly one workflow-BOLA scenario for 'orders'")
    sc = scen[0]
    check("create" in sc["steps"][0].lower() and "identity A" in sc["steps"][0],
          "scenario step 1 = create as identity A")
    check("identity B" in " ".join(sc["steps"]),
          "scenario includes a cross-identity read as identity B")
    check(any("two authorized identities" in p for p in sc["preconditions"]),
          "scenario requires two identities as a precondition")
    check(sc["provenance"], "scenario carries supporting provenance")


def test_no_scenario_without_creation_workflow():
    # Only a read endpoint, no create → no workflow scenario invented.
    surface = {"api_inventory": [{"url": "http://t/api/items/7", "method": "GET",
                                  "query_parameters": []}],
               "forms": [], "api_endpoints": [], "pages": [], "endpoints": []}
    m = build_application_model(surface, "http://t")
    check(m.scenarios() == [],
          "no creation workflow → no multi-step scenario fabricated")


def test_describe():
    m = build_application_model(SURFACE, "http://t")
    text = m.describe()
    check("APPLICATION MODEL" in text and "workflow_bola" in text,
          "describe() renders the model + detected scenarios")


if __name__ == "__main__":
    test_build_and_provenance()
    test_resource_crud_grouping()
    test_multistep_scenario_detection()
    test_no_scenario_without_creation_workflow()
    test_describe()
    if _fail:
        print(f"\n  ❌ {len(_fail)} check(s) failed")
        sys.exit(1)
    print("\n  ALL KNOWLEDGE-GRAPH TESTS PASSED ✅")
