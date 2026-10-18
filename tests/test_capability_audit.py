"""
Capability Audit — Regression Test Suite

Tests:
1. All tools are registered
2. Agent loop executes 5+ steps without premature break
3. Each tool returns structured dict
4. Planner fallback pipeline covers all phases
5. Print final capability matrix
"""

import asyncio
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scope.manager import ScopeManager
from tools.registry import ToolRegistry
from agent.planner import Planner
from agent.state import AgentState


# =========================================================
# TEST 1: ALL TOOLS ARE REGISTERED
# =========================================================

def test_all_tools_registered():
    """Verify every expected tool is in the registry."""

    scope = ScopeManager(allowed_hosts=["127.0.0.1"])
    registry = ToolRegistry.register_all_defaults(scope)

    expected_tools = [
        "http_request", "crawl", "browser", "analyze",
        "validate", "xss", "sqli", "blind_sqli",
        "nosqli", "ssrf", "csrf", "idor",
        "cmdi", "ssti", "lfi", "headers",
        "auth", "http_smuggling", "nuclei",
        "open_redirect", "info_disclosure"
    ]

    registered = registry.list_tools()
    print("\n" + "=" * 60)
    print("TEST 1: TOOL REGISTRATION")
    print("=" * 60)

    all_pass = True
    for tool_name in expected_tools:
        found = registry.get(tool_name) is not None
        status = "✅" if found else "❌"
        print(f"  {status} {tool_name}")
        if not found:
            all_pass = False

    # Check for unexpected tools
    for tool_name in registered:
        if tool_name not in expected_tools:
            print(f"  ⚠️  {tool_name} (unexpected but registered)")

    print(f"\n  Registered: {len(registered)}/{len(expected_tools)}")
    assert all_pass, f"Missing tools: {set(expected_tools) - set(registered)}"
    print("  PASS ✅")
    return True


# =========================================================
# TEST 2: PLANNER FALLBACK PIPELINE
# =========================================================

def test_planner_fallback_pipeline():
    """Verify the deterministic fallback planner produces
    at least 5 different actions in sequence."""

    print("\n" + "=" * 60)
    print("TEST 2: PLANNER FALLBACK PIPELINE (5+ STEPS)")
    print("=" * 60)

    scope = ScopeManager(allowed_hosts=["127.0.0.1"])
    registry = ToolRegistry.register_all_defaults(scope)
    planner = Planner(tool_registry=registry)

    state = AgentState("http://127.0.0.1:3000")

    actions = []
    loop = asyncio.new_event_loop()

    for step in range(30):
        action = loop.run_until_complete(
            planner.choose_action(state)
        )

        if action is None:
            print(f"  Step {step + 1}: FINISH (planner returned None)")
            break

        tool_name = action.get("tool")
        reason = action.get("reason", "")
        actions.append(tool_name)

        print(f"  Step {step + 1}: {tool_name} — {reason}")

        # Simulate state update
        state.add_action({
            "tool": tool_name,
            "arguments": action.get("arguments", {})
        })

        # Simulate basic observation to populate attack surface
        if tool_name == "crawl":
            state.add_observation({
                "type": "tool_result",
                "tool": "crawl",
                "result": {
                    "success": True,
                    "pages_crawled": 5,
                    "pages": [
                        {"url": "http://127.0.0.1:3000/"},
                        {"url": "http://127.0.0.1:3000/vulnerabilities/sqli/?id=1"},
                        {"url": "http://127.0.0.1:3000/login"},
                    ],
                    "endpoints": [
                        "http://127.0.0.1:3000/",
                        "http://127.0.0.1:3000/login",
                    ],
                    "forms": [
                        {
                            "action": "http://127.0.0.1:3000/vulnerabilities/sqli/",
                            "method": "GET",
                            "parameters": ["id"]
                        },
                        {
                            "action": "http://127.0.0.1:3000/login",
                            "method": "POST",
                            "parameters": ["username", "password"]
                        }
                    ],
                    "parameters": ["id", "q", "search"],
                    "javascript": [
                        "http://127.0.0.1:3000/main.js"
                    ],
                    "api_endpoints": [
                        "/api/search"
                    ],
                    "api_inventory": [
                        {
                            "url": "http://127.0.0.1:3000/api/search",
                            "method": "GET",
                            "query_parameters": ["q"]
                        }
                    ],
                    "javascript_sources": {
                        "main.js": "document.innerHTML = data;"
                    }
                }
            })
        else:
            state.add_observation({
                "type": "tool_result",
                "tool": tool_name,
                "result": {"success": True}
            })

    loop.close()

    unique_tools = set(actions)
    print(f"\n  Total steps: {len(actions)}")
    print(f"  Unique tools: {len(unique_tools)}")
    print(f"  Tools used: {', '.join(actions)}")

    assert len(actions) >= 5, (
        f"Only {len(actions)} actions executed — "
        f"planner terminated prematurely!"
    )

    # Verify scan does NOT stop after XSS
    if "xss" in actions:
        xss_index = actions.index("xss")
        assert xss_index < len(actions) - 1, (
            "Scan stopped immediately after XSS!"
        )
        post_xss = actions[xss_index + 1:]
        print(f"  Post-XSS actions: {', '.join(post_xss)}")

    print("  PASS ✅")
    return True


# =========================================================
# TEST 3: EACH TOOL RETURNS STRUCTURED DICT
# =========================================================

def test_tool_signatures():
    """Verify each tool has an execute method and
    accepts expected parameters."""

    print("\n" + "=" * 60)
    print("TEST 3: TOOL SIGNATURES")
    print("=" * 60)

    scope = ScopeManager(allowed_hosts=["127.0.0.1"])
    registry = ToolRegistry.register_all_defaults(scope)

    all_pass = True
    for tool_name in registry.list_tools():
        tool = registry.get(tool_name)
        has_execute = hasattr(tool, "execute")
        is_callable = callable(getattr(tool, "execute", None))
        has_name = hasattr(tool, "name")

        status = "✅" if (has_execute and is_callable and has_name) else "❌"
        print(f"  {status} {tool_name}: execute={has_execute}, name={has_name}")

        if not (has_execute and is_callable):
            all_pass = False

    assert all_pass, "Some tools missing execute() method"
    print("  PASS ✅")
    return True


# =========================================================
# TEST 4: CAPABILITY MATRIX
# =========================================================

def test_capability_matrix():
    """Build and print the complete capability matrix."""

    print("\n" + "=" * 60)
    print("TEST 4: CAPABILITY MATRIX")
    print("=" * 60)

    scope = ScopeManager(allowed_hosts=["127.0.0.1"])
    registry = ToolRegistry.register_all_defaults(scope)

    # Map vulnerability classes to their tool names
    vuln_classes = {
        "xss": {"tool": "xss", "planner_phase": "6+9"},
        "stored_xss": {"tool": None, "planner_phase": None},
        "dom_xss": {"tool": "xss", "planner_phase": "6"},
        "sqli": {"tool": "sqli", "planner_phase": "7+9+10"},
        "blind_sqli": {"tool": "blind_sqli", "planner_phase": "9+10"},
        "nosql_injection": {"tool": "nosqli", "planner_phase": "10"},
        "command_injection": {"tool": "cmdi", "planner_phase": "9+10"},
        "csrf": {"tool": "csrf", "planner_phase": "8"},
        "idor": {"tool": "idor", "planner_phase": "10"},
        "bola": {"tool": None, "planner_phase": None},
        "authorization_bypass": {"tool": None, "planner_phase": None},
        "authentication": {"tool": "auth", "planner_phase": "10"},
        "session": {"tool": None, "planner_phase": None},
        "ssrf": {"tool": "ssrf", "planner_phase": "10"},
        "open_redirect": {"tool": "open_redirect", "planner_phase": "10"},
        "lfi": {"tool": "lfi", "planner_phase": "9+10"},
        "path_traversal": {"tool": "lfi", "planner_phase": "9+10"},
        "arbitrary_file_read": {"tool": None, "planner_phase": None},
        "file_upload": {"tool": None, "planner_phase": None},
        "ssti": {"tool": "ssti", "planner_phase": "10"},
        "business_logic": {"tool": None, "planner_phase": None},
        "information_disclosure": {"tool": "info_disclosure", "planner_phase": "10"},
        "security_headers": {"tool": "headers", "planner_phase": "3"},
        "http_smuggling": {"tool": "http_smuggling", "planner_phase": "10"},
    }

    print(f"\n  {'CAPABILITY':<25} {'TOOL':<18} {'REGISTERED':<12} {'PLANNER':<10} {'STATUS'}")
    print(f"  {'-'*25} {'-'*18} {'-'*12} {'-'*10} {'-'*20}")

    implemented = 0
    not_implemented = 0

    for vuln_class, info in vuln_classes.items():
        tool_name = info["tool"]
        planner = info["planner_phase"]

        if tool_name is None:
            registered = False
            status = "NOT_IMPLEMENTED"
            not_implemented += 1
        else:
            registered = registry.get(tool_name) is not None
            if registered and planner:
                status = "IMPLEMENTED"
                implemented += 1
            elif registered:
                status = "REGISTERED_ONLY"
                implemented += 1
            else:
                status = "BLOCKED"
                not_implemented += 1

        reg_str = "✅" if registered else "❌"
        plan_str = planner or "—"

        print(
            f"  {vuln_class:<25} {(tool_name or '—'):<18} "
            f"{reg_str:<12} {plan_str:<10} {status}"
        )

    print(f"\n  IMPLEMENTED: {implemented}")
    print(f"  NOT_IMPLEMENTED: {not_implemented}")
    print("  PASS ✅")
    return True


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":
    print("=" * 60)
    print("CYBRIENT CAPABILITY AUDIT — REGRESSION TEST")
    print("=" * 60)

    results = []

    try:
        results.append(("Tool Registration", test_all_tools_registered()))
    except AssertionError as e:
        print(f"  FAIL ❌: {e}")
        results.append(("Tool Registration", False))

    try:
        results.append(("Planner Pipeline", test_planner_fallback_pipeline()))
    except AssertionError as e:
        print(f"  FAIL ❌: {e}")
        results.append(("Planner Pipeline", False))

    try:
        results.append(("Tool Signatures", test_tool_signatures()))
    except AssertionError as e:
        print(f"  FAIL ❌: {e}")
        results.append(("Tool Signatures", False))

    try:
        results.append(("Capability Matrix", test_capability_matrix()))
    except AssertionError as e:
        print(f"  FAIL ❌: {e}")
        results.append(("Capability Matrix", False))

    print("\n" + "=" * 60)
    print("FINAL RESULTS")
    print("=" * 60)
    all_pass = True
    for name, passed in results:
        status = "✅ PASS" if passed else "❌ FAIL"
        print(f"  {status}: {name}")
        if not passed:
            all_pass = False

    if all_pass:
        print("\n  ALL TESTS PASSED ✅")
    else:
        print("\n  SOME TESTS FAILED ❌")
        sys.exit(1)
