"""
Cybrient Planner Verification Test
===================================
Validates that the planner fixes are working correctly:
- Phase 9 budget cap (PHASE9_MAX = 30)
- NON_INJECTABLE param filtering
- Phase 11 uses actual form parameters
- analyze + nuclei are routed
- Coverage logging at finish

This test simulates the planner's decision-making using
a mock attack surface — no network requests are made.
"""

import sys
import json
sys.path.insert(0, '.')

from agent.planner import Planner
from agent.state import AgentState


def make_dvwa_surface():
    """Return a mock DVWA attack surface matching real crawl results."""
    return {
        "pages": [
            {"url": "http://127.0.0.1:3000/"},
            {"url": "http://127.0.0.1:3000/instructions.php"},
            {"url": "http://127.0.0.1:3000/setup.php"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/brute/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/exec/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/csrf/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/upload/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/captcha/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/sqli/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/sqli_blind/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/xss_d/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/xss_r/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/xss_s/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/csp/"},
            {"url": "http://127.0.0.1:3000/vulnerabilities/javascript/"},
        ],
        "forms": [
            {"action": "http://127.0.0.1:3000/setup.php", "method": "POST", "parameters": ["create_db", "user_token"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/brute/", "method": "GET", "parameters": ["username", "password", "Login"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/exec/", "method": "POST", "parameters": ["ip", "Submit"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/csrf/", "method": "GET", "parameters": ["password_new", "password_conf", "Change"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/upload/", "method": "POST", "parameters": ["MAX_FILE_SIZE", "uploaded", "Upload"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/captcha/", "method": "POST", "parameters": ["step", "password_new", "password_conf", "Change"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/sqli/", "method": "GET", "parameters": ["id", "Submit"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/sqli_blind/", "method": "GET", "parameters": ["id", "Submit"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/xss_d/", "method": "GET", "parameters": ["default"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/xss_r/", "method": "GET", "parameters": ["name"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/xss_s/", "method": "POST", "parameters": ["txtName", "mtxMessage", "btnSign", "btnClear"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/csp/", "method": "POST", "parameters": ["include"]},
            {"action": "http://127.0.0.1:3000/vulnerabilities/javascript/", "method": "POST", "parameters": ["token", "phrase", "send"]},
        ],
        "javascript": ["dvwaPage.js", "add_event_listeners.js"],
        "javascript_sources": {"dvwaPage.js": "...", "add_event_listeners.js": "..."},
        "endpoints": [],
        "parameters": [],
        "api_inventory": [],
        "api_endpoints": [],
        "network_requests": [],
    }


def test_planner_routing():
    """Simulate 50 planner steps and check routing decisions."""

    print("=" * 60)
    print("PLANNER VERIFICATION TEST")
    print("=" * 60)

    state = AgentState("http://127.0.0.1:3000")

    # Inject the DVWA attack surface
    surface_data = make_dvwa_surface()
    state.attack_surface.pages = surface_data["pages"]
    state.attack_surface.forms = surface_data["forms"]
    state.attack_surface.javascript = set(surface_data["javascript"])
    state.attack_surface.javascript_sources = surface_data["javascript_sources"]
    state.attack_surface.endpoints = set()
    state.attack_surface.parameters = set()
    state.attack_surface.api_inventory = []
    state.attack_surface.api_endpoints = set()
    state.attack_surface.network_requests = []

    planner = Planner()

    tool_counts = {}
    all_steps = []
    non_injectable_tested = []

    NON_INJECTABLE = {
        "submit", "login", "change", "upload",
        "send", "btnclear", "btnsign", "create_db",
        "user_token", "uploaded", "step",
        "max_file_size",
    }

    for step in range(50):
        action = planner._fallback_action(state)
        if action is None:
            print(f"\n  Step {step+1}: FINISH (no more actions)")
            break

        tool = action["tool"]
        param = action.get("arguments", {}).get("parameter", "")
        url = action.get("arguments", {}).get("url", "")
        reason = action.get("reason", "")

        tool_counts[tool] = tool_counts.get(tool, 0) + 1
        all_steps.append((step+1, tool, param, url, reason))

        # Track if NON_INJECTABLE params are being tested
        if param and param.lower() in NON_INJECTABLE:
            non_injectable_tested.append((step+1, tool, param))

        # Record action in state so planner advances
        state.add_action({
            "tool": tool,
            "arguments": action.get("arguments", {}),
            "reason": reason,
        })

        # Mark the task as attempted — the planner's phase checks read from
        # state.attempted_tasks (via is_attempted), NOT from state.actions.
        # The real agent calls this after every execution (agent.py), so the
        # simulation must too; without it the deterministic planner re-selects
        # Phase 1 (crawl) forever and never advances.
        args = action.get("arguments", {})
        state.mark_attempted(
            tool=tool,
            url=args.get("url", state.target),
            parameter=args.get("parameter", "-"),
            method=args.get("method", "GET"),
            phase=reason,
        )

    total_steps = len(all_steps)

    # Print step trace
    print(f"\n{'STEP TRACE':^60}")
    print("-" * 90)
    for step, tool, param, url, reason in all_steps:
        short_url = url.replace("http://127.0.0.1:3000", "") or "/"
        print(f"  {step:2d} | {tool:20s} | {short_url:35s} | {param:15s}")

    # Print distribution
    print(f"\n{'TOOL DISTRIBUTION':^60}")
    print("-" * 40)
    for t, c in sorted(tool_counts.items(), key=lambda x: -x[1]):
        pct = c * 100 // total_steps
        bar = "█" * (pct // 2)
        print(f"  {t:20s}: {c:3d} ({pct:2d}%) {bar}")
    print(f"  {'TOTAL':20s}: {total_steps}")

    # ========== TESTS ==========

    print(f"\n{'TEST RESULTS':^60}")
    print("=" * 60)
    passed = 0
    failed = 0

    # Test 1: NON_INJECTABLE filtering
    if not non_injectable_tested:
        print("  ✅ TEST 1: NON_INJECTABLE params correctly filtered (0 tested)")
        passed += 1
    else:
        print(f"  ❌ TEST 1: NON_INJECTABLE params still tested: {non_injectable_tested}")
        failed += 1

    # Test 2: Phase 9 budget cap
    phase9_steps = sum(1 for _, t, _, _, r in all_steps if "Form parameter" in r)
    if phase9_steps <= 30:
        print(f"  ✅ TEST 2: Phase 9 budget cap working ({phase9_steps} ≤ 30)")
        passed += 1
    else:
        print(f"  ❌ TEST 2: Phase 9 exceeded budget ({phase9_steps} > 30)")
        failed += 1

    # Test 3: XSS not over-dominant
    xss_count = tool_counts.get("xss", 0)
    xss_pct = xss_count * 100 // total_steps if total_steps else 0
    if xss_pct <= 40:
        print(f"  ✅ TEST 3: XSS not over-dominant ({xss_count} steps, {xss_pct}% ≤ 40%)")
        passed += 1
    else:
        print(f"  ❌ TEST 3: XSS still over-dominant ({xss_count} steps, {xss_pct}%)")
        failed += 1

    # Test 4: Phase 11 tools reached (info_disclosure, auth, http_smuggling, open_redirect)
    phase11_tools = {"info_disclosure", "auth", "http_smuggling", "open_redirect"}
    phase11_reached = phase11_tools & set(tool_counts.keys())
    if len(phase11_reached) >= 3:
        print(f"  ✅ TEST 4: Phase 11 tools reached ({sorted(phase11_reached)})")
        passed += 1
    else:
        missing = phase11_tools - phase11_reached
        print(f"  ❌ TEST 4: Phase 11 tools missing ({sorted(missing)})")
        failed += 1

    # Test 5: analyze and nuclei routed
    new_tools = {"analyze", "nuclei"}
    new_reached = new_tools & set(tool_counts.keys())
    if len(new_reached) >= 1:
        print(f"  ✅ TEST 5: New tools routed ({sorted(new_reached)})")
        passed += 1
    else:
        print(f"  ❌ TEST 5: analyze/nuclei still not routed")
        failed += 1

    # Test 6: No "Parameter not in URL" style errors
    # Phase 11 should use actual form params now
    phase11_steps = [
        (s, t, p, u) for s, t, p, u, r in all_steps
        if "Coverage:" in r
    ]
    bad_params = []
    for s, t, p, u in phase11_steps:
        if p and p not in ("username", "password", "ip", "id", "default",
                           "name", "txtName", "mtxMessage", "include",
                           "token", "phrase", "password_new", "password_conf",
                           "url"):
            # Check if param actually exists in a form
            form_params_all = set()
            for form in surface_data["forms"]:
                form_params_all.update(form["parameters"])
            if p not in form_params_all:
                bad_params.append((s, t, p))

    if not bad_params:
        print(f"  ✅ TEST 6: Phase 11 uses valid parameters")
        passed += 1
    else:
        print(f"  ❌ TEST 6: Phase 11 uses invalid params: {bad_params}")
        failed += 1

    # Test 7: Total unique tools
    unique_tools = len(tool_counts)
    if unique_tools >= 16:
        print(f"  ✅ TEST 7: Tool diversity improved ({unique_tools} unique tools)")
        passed += 1
    else:
        print(f"  ⚠️  TEST 7: Tool diversity could be better ({unique_tools} unique tools)")
        failed += 1

    # Summary
    print(f"\n{'SUMMARY':^60}")
    print("=" * 60)
    print(f"  Passed: {passed}/{passed+failed}")
    print(f"  Failed: {failed}/{passed+failed}")
    print(f"  Steps used: {total_steps}/50")
    print(f"  Unique tools: {unique_tools}")

    # Comparison
    print(f"\n{'BEFORE vs AFTER':^60}")
    print("-" * 60)
    print(f"  {'Metric':<35} {'Before':>10} {'After':>10}")
    print(f"  {'XSS steps':<35} {'25':>10} {xss_count:>10}")
    print(f"  {'Phase 9 steps':<35} {'41':>10} {phase9_steps:>10}")
    print(f"  {'Phase 11 tools reached':<35} {'4':>10} {len(phase11_reached):>10}")
    print(f"  {'NON_INJECTABLE tested':<35} {'15':>10} {len(non_injectable_tested):>10}")
    print(f"  {'Unique tools selected':<35} {'14':>10} {unique_tools:>10}")

    return failed == 0


if __name__ == "__main__":
    success = test_planner_routing()
    sys.exit(0 if success else 1)
