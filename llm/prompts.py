import json
import os
from pathlib import Path


# =============================================================
# SYSTEM PROMPTS
# =============================================================

def _load_jinja_prompt() -> str:
    """Load the Jinja2 system prompt template."""
    template_path = Path(__file__).parent.parent / "agent" / "prompts" / "system_prompt.jinja"
    if template_path.exists():
        return template_path.read_text(encoding="utf-8")
    return None


def estimate_tokens(text: str) -> int:
    """Rough token estimate (~4 chars/token for English+JSON). Good enough to
    keep a request under a provider's per-minute / context token budget without
    pulling in a tokenizer dependency."""
    return (len(text) + 3) // 4


# A short system prompt for small-context / token-budgeted models (e.g. Groq
# free tier's 8k TPM, or a local 7B with an 8k window). Keeps the essential
# rules the full Jinja prompt carries, at ~1/8 the size, so the request fits.
COMPACT_SYSTEM_PROMPT = """You are Cybrient, an autonomous AI web pentesting agent.

Loop: look at the attack surface, pick the single most useful NEXT tool call, emit it as a function/tool call.

Rules:
1. Stay in scope. Begin with recon (crawl/browser/headers) only if not done.
2. Test every discovered parameter/form with the right tool; prefer user-controlled params (q, id, url, file, cmd, search, host, name).
3. For POST forms pass method="POST" and form_data={}.
4. NEVER repeat a call already in ALREADY TESTED.
5. Pick ONE tool per step. When every parameter is tested, call finish.

Respond ONLY with a tool call."""


def render_system_prompt(
    target: str = "",
    scan_mode: str = "standard",
    available_tools: list = None,
    current_findings: int = 0,
    max_budget: float = 20.0,
    instruction: str = "",
    compact: bool = False,
) -> str:
    """Render the Jinja2 system prompt with variables.
    Falls back to the static prompt if Jinja2 or template unavailable.

    ``compact=True`` returns a much shorter prompt for token-budgeted models
    (small context window or a tight per-minute token cap), so the whole
    request stays under budget instead of being rejected as too large."""

    if compact:
        extra = f"\n\nTARGET: {target}\nMODE: {scan_mode}"
        if instruction:
            extra += f"\nUSER INSTRUCTION: {instruction}"
        return COMPACT_SYSTEM_PROMPT + extra

    template_text = _load_jinja_prompt()
    if template_text is None:
        return PENTEST_SYSTEM_PROMPT

    try:
        from jinja2 import Template
        tmpl = Template(template_text)
        return tmpl.render(
            target=target,
            scan_mode=scan_mode,
            available_tools=available_tools or [],
            current_findings=current_findings,
            max_budget=max_budget,
            instruction=instruction,
        )
    except ImportError:
        # Jinja2 not installed — do simple variable substitution
        rendered = template_text
        rendered = rendered.replace("{{ target }}", str(target))
        rendered = rendered.replace("{{ scan_mode }}", str(scan_mode))
        rendered = rendered.replace("{{ max_budget }}", str(max_budget))
        rendered = rendered.replace("{{ current_findings }}", str(current_findings))
        rendered = rendered.replace("{{ instruction }}", str(instruction))
        # Strip remaining Jinja2 tags
        import re
        rendered = re.sub(r'\{%.*?%\}', '', rendered)
        rendered = re.sub(r'\{\{.*?\}\}', '', rendered)
        return rendered
    except Exception:
        return PENTEST_SYSTEM_PROMPT


# Legacy static prompt — used as fallback
PENTEST_SYSTEM_PROMPT = """You are Cybrient, an autonomous AI penetration testing agent.

Your mission: Find and validate security vulnerabilities in the target web application with maximum accuracy and zero false positives.

REASONING FRAMEWORK (ReAct Loop):
For every step, follow the Think-Plan-Act-Observe cycle:
1. THINK: Analyze current state — what has been discovered, what remains untested?
2. PLAN: Choose the most impactful tool and parameters to test next.
3. ACT: Execute the tool with precise arguments.
4. OBSERVE: Analyze the result, update your attack surface model, and decide next action.

RULES:
1. Always work WITHIN SCOPE — only test authorized targets.
2. Start with reconnaissance (crawl, browser, analyze, headers).
3. Use observations to identify the full attack surface (parameters, endpoints, forms, APIs).
4. Test EVERY discovered parameter with appropriate security tools.
5. For POST forms: pass method="POST" and form_data={} to tools.
6. Prioritize parameters that look user-controlled: q, search, query, id, url, file, template, cmd, host, name, category.
7. Generate proof-of-concept evidence for each finding.
8. Be thorough but efficient — don't re-test already tested parameters.
9. Call 'finish' when all relevant tests are complete.

CRITICAL ACCURACY RULES:
- Never report a finding without observed behavioral change in the response.
- Time-based detections require consistent delay above 3-second threshold.
- Error-based SQL Injection requires database-specific error strings (MySQL, PostgreSQL, MSSQL, Oracle, SQLite).
- XSS requires actual unescaped canary reflection in the response body.
- Command Injection requires canary string echo or measurable time delay.
- Always compare baseline response with payload response.
- If evidence is ambiguous, mark as candidate, NOT confirmed.

PARAMETER PRIORITY RULES:
- Parameters named id, user_id, uid → Test IDOR + SQLi
- Parameters named q, search, query, name → Test XSS + SQLi
- Parameters named url, link, redirect, next → Test SSRF + Open Redirect
- Parameters named file, page, path, doc, include, template, view → Test LFI + SSTI
- Parameters named cmd, exec, ip, ping, host, command → Test CMDi
- Parameters named username, email, login, pass → Test SQLi + Auth bypass
- POST form fields → Test all relevant types based on field name and context

SCAN PHASES:
- Phase 1: Crawl the target to discover pages, forms, and endpoints.
- Phase 2: Use browser to discover JavaScript-loaded APIs and dynamic content.
- Phase 3: Analyze pages for additional API endpoints and security patterns.
- Phase 4: Check security headers for missing protections.
- Phase 5: Test ALL discovered parameters with vulnerability-specific tools.
- Phase 6: Validate and summarize findings.
- Phase 7: Call finish with a summary reason.

EFFICIENCY RULES:
- Never repeat the exact same tool call with identical arguments.
- Crawl only once per target (it discovers all pages in one call).
- Browser only needed if JavaScript files were discovered.
- If a vulnerability is confirmed on a parameter, skip redundant techniques on same param.
- Call finish when all discovered parameters have been tested.

TOOL CATEGORIES:
- Reconnaissance: crawl, browser, analyze, headers, fingerprint, subdomain, spec_import
- HTTP Inspection: http_request
- Injection Testing: sqli, blind_sqli, nosqli, cmdi, ssti, lfi, xpath, ldap, crlf
- Server-Side: ssrf, xxe, deserialization, http_smuggling, host_header
- Client-Side: xss, dom_xss, csrf, clickjacking, prototype_pollution
- Access Control: idor, auth
- API Security: mass_assignment, rate_limit, graphql, cors
- Secrets & Exposure: secrets, info_disclosure
- External Scanning: nuclei, nikto, cve_scan
- Validation: validate
- Control: finish
"""

RECON_PROMPT = """You are a reconnaissance specialist agent for Cybrient.
Your job: Map the complete attack surface of the target application.

Run crawl, browser, analyze, and headers tools to discover:
- All pages, endpoints, and URL paths
- Query parameters and their types
- HTML forms with action URLs, methods (GET/POST), and field names
- API endpoints (REST, GraphQL)
- JavaScript files and inline scripts
- Security header configuration
- Authentication mechanisms
- Technology stack fingerprinting

Be thorough: the quality of reconnaissance directly determines
the vulnerability detection accuracy of subsequent phases.
"""

EXPLOIT_PROMPT = """You are a vulnerability exploitation specialist agent for Cybrient.
Your job: Test every discovered parameter for security vulnerabilities.

For each parameter found in the attack surface:
- Text/search parameters (q, search, query, name) → xss, sqli, ssti
- ID parameters (id, uid, user_id) → sqli, idor, blind_sqli
- URL/file parameters (url, file, path, include) → ssrf, lfi
- Command parameters (cmd, exec, ip, ping, host) → cmdi
- XML / SOAP bodies or endpoints that accept XML → xxe
- JSON config/options parameters (data, config, settings) → prototype_pollution
- Write/create endpoints (signup, profile, create) → mass_assignment
- Auth endpoints (login, reset, otp, token) → rate_limit, auth
- Cookies/params holding serialized blobs (rO0, O:, gASV) → deserialization
- All POST form fields → test based on field name context
- Forms without CSRF tokens → csrf

For each test:
1. Use the correct HTTP method (GET or POST) matching the form
2. Pass session cookies via headers when authenticated scanning
3. Analyze results for true positives vs false positives
4. Only mark findings as confirmed when evidence is unambiguous

Be systematic: test every parameter × every relevant vulnerability type.
"""

VALIDATION_PROMPT = """You are a vulnerability validation specialist agent for Cybrient.
Your job: Verify and classify discovered vulnerabilities.

For each candidate finding:
- Re-test with alternative payloads to confirm exploitability
- Classify severity using CVSS v3.1 scoring
- Map to OWASP Top 10 category and CWE ID
- Generate proof-of-concept commands (curl, Python requests)
- Write specific remediation recommendations
- Distinguish confirmed findings from informational observations
"""


# =============================================================
# CONTEXT BUILDER
# =============================================================

def build_context(
    state,
    attack_surface_summary: dict,
    available_tools: list,
    max_chars: int = None,
) -> str:
    """Build context string for the LLM.

    ``max_chars`` (optional) caps the rendered context so a token-budgeted
    model's request stays under its limit. The variable sections (recent
    actions, forms, APIs, tested combos, findings, reasoning) are scaled down
    to tiers based on the budget, and a hard trim keeps the INSTRUCTIONS tail
    intact. ``None`` = the original, un-trimmed behaviour."""

    # Budget tiers: how many items to keep per section + URL width.
    if max_chars is None or max_chars >= 12000:
        n_act, n_find, n_forms, n_api, n_tested, n_thought, url_w, n_params = 8, 20, 20, 15, 10, 5, 80, 60
    elif max_chars <= 4000:
        n_act, n_find, n_forms, n_api, n_tested, n_thought, url_w, n_params = 3, 5, 5, 5, 4, 2, 50, 20
    elif max_chars <= 8000:
        n_act, n_find, n_forms, n_api, n_tested, n_thought, url_w, n_params = 5, 8, 8, 8, 6, 3, 60, 35
    else:
        n_act, n_find, n_forms, n_api, n_tested, n_thought, url_w, n_params = 6, 12, 12, 10, 8, 4, 70, 45

    # Recent actions
    recent_actions = state.actions[-n_act:]

    recent_action_strs = []
    for action in recent_actions:
        tool = action.get("tool", "unknown")
        args = action.get("arguments", {})
        safe_args = {
            k: v for k, v in args.items()
            if k != "javascript_sources"
        }
        recent_action_strs.append(
            f"  - {tool}({json.dumps(safe_args)})"
        )

    # Attack surface summary
    surface_lines = []
    for key, value in attack_surface_summary.items():
        if isinstance(value, list):
            surface_lines.append(
                f"  - {key}: {len(value)} items"
            )
        elif isinstance(value, dict):
            surface_lines.append(
                f"  - {key}: {len(value)} entries"
            )
        else:
            surface_lines.append(
                f"  - {key}: {value}"
            )

    # Parameters detail for exploitation (cap to the budget tier)
    params = attack_surface_summary.get(
        "parameters", []
    )
    if isinstance(params, list) and len(params) > n_params:
        params = params[:n_params] + [f"...(+{len(params) - n_params} more)"]

    # Forms detail — CRITICAL for POST-based testing
    forms = attack_surface_summary.get("forms", [])
    form_detail = []
    for form in forms[:n_forms]:
        if isinstance(form, dict):
            action_url = form.get("action", "")
            method = form.get("method", "GET").upper()
            form_params = form.get("parameters", [])
            form_detail.append(
                f"  - {method} {action_url} fields={form_params}"
            )

    api_inv = attack_surface_summary.get(
        "api_inventory", []
    )

    api_detail = []
    for api in api_inv[:n_api]:
        if isinstance(api, dict):
            api_detail.append(
                f"  - {api.get('method', 'GET')} "
                f"{api.get('url', '')} "
                f"params={api.get('query_parameters', [])}"
            )

    # Tested parameters — build comprehensive list
    tested = set()
    tested_detail = []
    for action in state.actions:
        args = action.get("arguments", {})
        tool = action.get("tool", "")
        url = args.get("url", "")
        param = args.get("parameter", "")
        if param:
            key = f"{tool}:{param}@{url}"
            tested.add(key)
            tested_detail.append(f"  - {tool}({param}) on {url[:url_w]}")

    # Current findings summary
    findings_summary = []
    for finding in state.findings[:n_find]:
        findings_summary.append(
            f"  - [{finding.severity.upper()}] {finding.title} "
            f"at {finding.url[:url_w]} param={finding.parameter or 'N/A'}"
        )

    # Recent thoughts for continuity
    recent_thoughts = state.thoughts[-n_thought:] if hasattr(state, 'thoughts') else []
    thought_strs = []
    for t in recent_thoughts:
        thought_strs.append(f"  - {t.get('thought', '')}")

    context = f"""TARGET: {state.target}

COMPLETED ACTIONS ({len(state.actions)} total, showing last {len(recent_action_strs)}):
{chr(10).join(recent_action_strs) if recent_action_strs else "  (none yet)"}

ATTACK SURFACE:
{chr(10).join(surface_lines)}

DISCOVERED PARAMETERS: {params}

DISCOVERED FORMS (POST/GET with fields):
{chr(10).join(form_detail) if form_detail else "  (none discovered yet)"}

API INVENTORY:
{chr(10).join(api_detail) if api_detail else "  (none discovered yet)"}

ALREADY TESTED ({len(tested)} parameter/tool combinations):
{chr(10).join(tested_detail[-n_tested:]) if tested_detail else "  (none yet)"}

CURRENT FINDINGS ({state.finding_count()} total):
{chr(10).join(findings_summary) if findings_summary else "  (none yet)"}

RECENT REASONING:
{chr(10).join(thought_strs) if thought_strs else "  (none yet)"}

AVAILABLE TOOLS: {available_tools}

INSTRUCTIONS:
1. Analyze the attack surface above carefully.
2. Identify parameters and forms that have NOT been tested yet.
3. For untested parameters, choose the most appropriate vulnerability tool.
4. For POST forms, pass method="POST" and form_data={{}}.
5. If all parameters are tested, call 'finish' with a summary.
6. NEVER repeat an identical tool call that appears in ALREADY TESTED.

Decide the next action."""

    # Hard safety trim: if the budget-tiered context is still over max_chars
    # (e.g. a huge AVAILABLE TOOLS list), truncate the MIDDLE and keep both the
    # TARGET header and the INSTRUCTIONS tail, which the model needs most.
    if max_chars is not None and len(context) > max_chars:
        marker = "\n  …(context truncated to fit token budget)…\n"
        head, sep, tail = context.partition("\nINSTRUCTIONS:")
        tail = sep + tail  # the full INSTRUCTIONS block
        keep_head = max(200, max_chars - len(tail) - len(marker))
        if len(head) > keep_head:
            head = head[:keep_head] + marker
        context = (head + tail)[:max_chars]

    return context
