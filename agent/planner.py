import json


class Planner:
    """LLM-powered autonomous planner with
    deterministic fallback pipeline."""

    def __init__(
        self,
        llm_provider=None,
        tool_registry=None,
        max_api_inspections=4
    ):
        self.llm_provider = llm_provider
        self.tool_registry = tool_registry
        self.max_api_inspections = max_api_inspections

        # Tools that are stuck in a loop — skip them in fallback
        self._stuck_tools: set[str] = set()

        # Pre-generate tool schemas if LLM available
        self._tool_schemas = None
        if llm_provider and tool_registry:
            self._tool_schemas = (
                llm_provider.generate_tool_schemas(
                    tool_registry
                )
            )

    def _is_attempted(self, state, tool, url, parameter="-", method="GET"):
        """Check if this exact task was already attempted."""
        return state.is_attempted(tool, url, parameter, method)

    def _tool_count(self, state, tool):
        """Count total executions of a given tool."""
        return sum(1 for a in state.actions if a.get("tool") == tool)

    def _is_tool_done(self, state, tool):
        """Check if a tool has been executed at least once (by action history or stuck set)."""
        if tool in self._stuck_tools:
            return True
        return self._tool_count(state, tool) > 0

    # =========================================================
    # MAIN ENTRY POINT
    # =========================================================

    async def choose_action(self, state):
        """Choose the next action using LLM or fallback."""

        # ── Hard guard: never allow 2 consecutive identical actions ──
        if len(state.actions) >= 2:
            last = state.actions[-1]
            prev = state.actions[-2]
            if (last.get("tool") == prev.get("tool") and
                    last.get("arguments") == prev.get("arguments")):
                stuck_tool = last.get("tool")
                print(f"[!] Hard guard: consecutive identical {stuck_tool}. Marking as stuck and forcing fallback.")
                self._stuck_tools.add(stuck_tool)
                return self._fallback_action(state)

        # Try LLM-based planning first
        if self.llm_provider and self._tool_schemas:
            try:
                result = await self._llm_action(
                    state
                )
                if result is not None:
                    return result
            except Exception as exc:
                exc_l = str(exc).lower()
                hard_limited = (
                    getattr(self.llm_provider, "hard_limited", False)
                    or "per-day" in exc_l or "free-models-per-day" in exc_l
                    or "daily free-tier" in exc_l
                    # expired / invalid API key — won't fix itself mid-run
                    or "api key expired" in exc_l or "authenticationerror" in exc_l
                    or "invalid_token" in exc_l or "invalid api key" in exc_l
                    or "unauthorized" in exc_l or "401" in exc_l
                )
                unreachable = "connection" in exc_l or "connect" in exc_l

                if hard_limited:
                    # Daily quota or a bad key won't clear mid-run — stop calling
                    # the LLM and run the deterministic planner for the rest.
                    print(
                        "[!] LLM unavailable (daily limit or expired/invalid key) — switching "
                        "to the deterministic planner for the rest of this run."
                    )
                    self.llm_provider = None
                else:
                    print(f"[!] LLM planner error: {exc}")
                    print("[*] Falling back to deterministic planner")
                    # Don't keep retrying every step if host is unreachable
                    if unreachable:
                        self.llm_provider = None

        # Deterministic fallback
        return self._fallback_action(state)

    # =========================================================
    # LLM-BASED PLANNING
    # =========================================================

    async def _llm_action(self, state):
        """Use LLM function calling to choose next action."""

        from llm.prompts import (
            render_system_prompt,
            build_context,
            estimate_tokens,
        )

        surface = state.attack_surface.summary()

        available_tools = []
        if self.tool_registry:
            available_tools = (
                self.tool_registry.list_tools()
            )

        # ── Token budget ──────────────────────────────────────────────
        # Keep the whole request under the model's token budget so small-ctx
        # or tight per-minute-cap providers (e.g. Groq free tier = 8k TPM, a
        # local 7B = 8k ctx) don't reject it as "too large". Budget is the
        # provider's context window (or CYBRIENT_LLM_PROMPT_BUDGET), minus room
        # for the tool schemas and the model's own output.
        import os as _os
        token_budget = 0
        try:
            token_budget = int(_os.environ.get("CYBRIENT_LLM_PROMPT_BUDGET", "0"))
        except (TypeError, ValueError):
            token_budget = 0
        if token_budget <= 0:
            caps = getattr(self.llm_provider, "capabilities", None)
            token_budget = getattr(caps, "context_limit", 0) or 16000
        schema_tokens = 0
        try:
            schema_tokens = estimate_tokens(json.dumps(self._tool_schemas))
        except Exception:
            schema_tokens = 1500
        output_reserve = 700
        # Compact the system prompt when the budget is tight or the full prompt
        # + schemas would not leave usable room for the context.
        compact = token_budget < 10000 or (6000 + schema_tokens + output_reserve) > token_budget

        # Render the system prompt (compact when budgeted)
        system_prompt = render_system_prompt(
            target=state.target,
            scan_mode=getattr(self, '_scan_mode', 'standard'),
            available_tools=available_tools,
            current_findings=state.finding_count(),
            max_budget=getattr(self, '_max_budget', 20.0),
            instruction=getattr(self, '_instruction', ''),
            compact=compact,
        )

        system_tokens = estimate_tokens(system_prompt)
        ctx_token_room = token_budget - system_tokens - schema_tokens - output_reserve
        ctx_char_budget = None
        if token_budget < 32000:  # only trim when the budget is actually finite/tight
            ctx_char_budget = max(1000, ctx_token_room * 4)

        context = build_context(
            state,
            surface,
            available_tools,
            max_chars=ctx_char_budget,
        )

        # RAG: ground the planner with retrieved security knowledge (attack
        # techniques + CVEs relevant to the target's tech stack / parameters).
        # Offline, best-effort — a no-op if the KB index isn't built.
        try:
            from rag.retriever import context_for_prompt, is_available as _rag_ok
            if _rag_ok():
                techs = " ".join(
                    str(v) for v in (surface.get("technologies") or {}).values()
                )
                params = " ".join(surface.get("parameters", []) or [])
                query = f"{state.target} {techs} {params}".strip()
                # Fewer snippets when the budget is tight.
                rag_block = context_for_prompt(query, k=2 if compact else 4)
                if rag_block:
                    # Only attach RAG if it still fits the context budget.
                    if (ctx_char_budget is None
                            or len(context) + len(rag_block) + 2 <= ctx_char_budget):
                        context = f"{context}\n\n{rag_block}"
        except Exception:
            pass

        messages = [
            {
                "role": "system",
                "content": system_prompt
            },
            {
                "role": "user",
                "content": context
            }
        ]

        response = await self.llm_provider.chat(
            messages=messages,
            tools=self._tool_schemas,
            tool_choice="auto"
        )

        if response["type"] == "tool_call":

            tool_name = response["tool"]
            arguments = response["arguments"]

            print(
                f"[*] LLM chose: {tool_name}"
            )

            # Finish signal
            if tool_name == "finish":
                print(
                    f"[*] LLM finish reason: "
                    f"{arguments.get('reason', 'done')}"
                )
                return None

            # Registry guard — verify tool exists before returning it
            if self.tool_registry and self.tool_registry.get(tool_name) is None:
                print(f"[!] LLM chose non-existent tool '{tool_name}'. Marking stuck, forcing fallback.")
                self._stuck_tools.add(tool_name)
                return self._fallback_action(state)

            # Stuck guard — a tool that repeatedly crashed/looped is off-limits
            if tool_name in self._stuck_tools:
                print(f"[!] LLM chose stuck tool '{tool_name}'. Forcing fallback.")
                return self._fallback_action(state)

            # If crawl has already been executed at least once, don't allow repeating crawl endlessly
            if tool_name == "crawl":
                already_crawled = self._is_attempted(state, "crawl", state.target)
                if already_crawled:
                    print(f"[*] Crawl already executed once. Skipping duplicate crawl request from LLM.")
                    return self._fallback_action(state)

            # Prevent infinite loops on identical repeated calls
            action_key = (tool_name, json.dumps(arguments, sort_keys=True))
            recent_keys = [
                (a.get("tool"), json.dumps(a.get("arguments", {}), sort_keys=True))
                for a in state.actions[-3:]
            ]
            if recent_keys.count(action_key) >= 1:
                print(f"[!] Detected loop: LLM repeated {tool_name} with same arguments. Forcing next phase.")
                return self._fallback_action(state)

            # ── Monotonic guard ──
            if self._is_attempted(state, tool_name,
                                   arguments.get("url", state.target),
                                   arguments.get("parameter", "-"),
                                   arguments.get("method", "GET")):
                print(f"[!] LLM chose already-attempted {tool_name}. Forcing fallback.")
                return self._fallback_action(state)

            state.add_thought(f"Selected tool '{tool_name}' for execution based on LLM reasoning model.", step=len(state.actions) + 1)
            return {
                "tool": tool_name,
                "arguments": arguments,
                "reason": (
                    f"LLM-selected: {tool_name}"
                )
            }

        # Text response — try to parse as JSON
        content = response.get("content", "")

        if content:
            print(
                f"[*] LLM text response: "
                f"{content[:200]}"
            )

            try:
                raw = content.strip()
                raw = raw.replace("```json", "")
                raw = raw.replace("```", "")
                raw = raw.strip()

                start = raw.find("{")
                end = raw.rfind("}")

                if start != -1 and end != -1:
                    parsed = json.loads(
                        raw[start:end + 1]
                    )

                    # Normalize Ollama function format {"name": "x", "parameters": {...}} -> {"tool": "x", "arguments": {...}}
                    tool_name = parsed.get("tool") or parsed.get("name") or parsed.get("function")
                    arguments = parsed.get("arguments") or parsed.get("parameters") or {}

                    if tool_name:
                        if tool_name == "finish":
                            return None

                        # Registry guard — verify parsed tool exists
                        if self.tool_registry and self.tool_registry.get(tool_name) is None:
                            print(f"[!] LLM text-parsed non-existent tool '{tool_name}'. Marking stuck, forcing fallback.")
                            self._stuck_tools.add(tool_name)
                            return self._fallback_action(state)

                        # Stuck guard — skip a tool that repeatedly crashed/looped
                        if tool_name in self._stuck_tools:
                            print(f"[!] LLM text-parsed stuck tool '{tool_name}'. Forcing fallback.")
                            return self._fallback_action(state)

                        # Prevent infinite loops on identical repeated calls with same arguments
                        action_key = (tool_name, json.dumps(arguments, sort_keys=True))
                        recent_keys = [
                            (a.get("tool"), json.dumps(a.get("arguments", {}), sort_keys=True))
                            for a in state.actions[-4:]
                        ]
                        all_keys = [
                            (a.get("tool"), json.dumps(a.get("arguments", {}), sort_keys=True))
                            for a in state.actions
                        ]
                        if recent_keys.count(action_key) >= 2 or all_keys.count(action_key) >= 3:
                            print(f"[!] Detected identical loop for tool '{tool_name}' with args {arguments}. Switching to fallback phase.")
                            return self._fallback_action(state)

                        # ── Monotonic guard ──
                        if self._is_attempted(state, tool_name,
                                               arguments.get("url", state.target),
                                               arguments.get("parameter", "-"),
                                               arguments.get("method", "GET")):
                            print(f"[!] LLM chose already-attempted {tool_name}. Forcing fallback.")
                            return self._fallback_action(state)

                        return {
                            "tool": tool_name,
                            "arguments": arguments,
                            "reason": parsed.get(
                                "reason",
                                "LLM-selected"
                            )
                        }
            except Exception:
                pass

        # Could not parse — fall through to fallback
        return None

    # =========================================================
    # REGISTRY GUARD
    # =========================================================

    def _validate_action(self, action):
        """Verify the tool in `action` exists in the registry.
        If missing, mark it as stuck and return None so the
        fallback pipeline advances to the next phase."""
        if action is None:
            return None
        tool_name = action.get("tool")
        if tool_name and self.tool_registry:
            if self.tool_registry.get(tool_name) is None:
                print(
                    f"[!] Planner guard: tool '{tool_name}' not in registry — skipping."
                )
                self._stuck_tools.add(tool_name)
                return None
        return action

    # =========================================================
    # DETERMINISTIC FALLBACK PIPELINE
    # =========================================================

    def _fallback_action(self, state):
        """Deterministic multi-phase fallback planner.

        Pipeline ordering:
          Phases 1-9:   UNAUTHENTICATED checks (no login required)
          Phases 10-18: AUTHENTICATED checks (login/session required)
          Phases 19-21: Validation, exhaustive coverage, finish
        """
        result = self._fallback_action_inner(state)
        validated = self._validate_action(result)
        if validated is not None:
            return validated
        # Tool was missing — re-run to get the next phase
        # Track seen tools to detect infinite cycles
        seen_rejected = set()
        for _ in range(50):
            result = self._fallback_action_inner(state)
            if result is None:
                return None  # All phases exhausted
            tool_name = result.get("tool")
            if tool_name in seen_rejected:
                # Same stuck tool returned again — skip to avoid infinite loop
                continue
            validated = self._validate_action(result)
            if validated is not None:
                return validated
            # Track this rejected tool so we don't spin on it
            if tool_name:
                seen_rejected.add(tool_name)
        return None

    def _get_engine(self, state):
        """Lazily create the per-run hypothesis-driven planning engine."""
        if getattr(self, "_engine", None) is None:
            try:
                from agent.planning_engine import PlanningEngine
            except Exception:
                return None
            budget = getattr(self, "_request_budget", 500)
            self._engine = PlanningEngine(
                state.target,
                identities=getattr(self, "_identities", 0),
                max_requests=budget,
                memory=getattr(self, "_memory", None),
            )
        return self._engine

    def record_engine_result(self, hyp_id, result):
        """Feedback hook (called by the agent after a tool runs) so the engine
        updates hypothesis confidence/status and re-plans adaptively."""
        engine = getattr(self, "_engine", None)
        if engine is not None and hyp_id:
            try:
                engine.record_result(hyp_id, result)
            except Exception:
                pass

    def _context_aware_action(self, state, surface):
        """Select the next test using the hypothesis-driven planning engine.

        The engine ranks policy-approved hypotheses by expected value (impact ×
        plausibility ÷ cost) against a request budget; this method commits the
        highest-ranked one that also clears the planner's live guards
        (not-stuck, per-tool cap, in-registry, not-already-attempted, budget).
        Returns an action tagged with its hypothesis id so the agent can feed
        the result back for adaptive re-planning. Returns None when the engine
        has no further worthwhile tests (legacy phases then take over).
        """
        try:
            from agent.endpoint_inventory import build_inventory
            from agent.applicability import FORM, JSON
            from agent import planning_engine as PE
        except Exception:
            return None

        engine = self._get_engine(state)
        if engine is None:
            return None

        # Grow the hypothesis set as the surface expands (adaptive re-planning).
        engine.ingest(surface)

        # Build the application model once and surface any multi-step
        # (workflow) authorization scenarios it finds into the trace. These
        # chained tests (create as A → read as B) need two identities + opt-in,
        # so they are reported for the operator, not auto-executed here.
        if not getattr(self, "_scenarios", None):
            try:
                from agent.knowledge_graph import build_application_model
                model = build_application_model(surface, state.target)
                self._scenarios = model.scenarios()
                for sc in self._scenarios:
                    gated = (" [needs 2 identities + opt-in]"
                             if getattr(self, "_identities", 0) < 2
                             or not getattr(self, "_workflow_optin", False) else "")
                    state.add_thought(
                        f"[graph] multi-step {sc['type']} on '{sc['resource']}': "
                        f"create via {sc['create_endpoint']} → read via "
                        f"{sc['read_endpoint']} as a 2nd identity{gated}",
                        step=len(state.actions) + 1,
                    )
            except Exception:
                self._scenarios = []

        # Dispatch a detected multi-step workflow test when it can actually run
        # (two identities + explicit opt-in). Each scenario runs at most once.
        if (getattr(self, "_identities", 0) >= 2
                and getattr(self, "_workflow_optin", False)
                and self.tool_registry
                and self.tool_registry.get("workflow_bola") is not None):
            done = getattr(self, "_workflow_done", None)
            if done is None:
                done = self._workflow_done = set()
            for sc in (getattr(self, "_scenarios", None) or []):
                if sc.get("type") != "workflow_bola" or not sc.get("create_url"):
                    continue
                if sc["resource"] in done:
                    continue
                done.add(sc["resource"])
                state.add_thought(
                    f"[graph] executing multi-step workflow BOLA on "
                    f"'{sc['resource']}' (create as A → read as B)",
                    step=len(state.actions) + 1,
                )
                return {
                    "tool": "workflow_bola",
                    "arguments": {
                        "create_url": sc["create_url"],
                        "read_url": sc["read_url"],
                        "create_method": sc.get("create_method", "POST"),
                    },
                    "reason": f"Multi-step workflow BOLA on '{sc['resource']}' "
                              f"(create→read across identities)",
                }

        # Index endpoint params (for POST form_data reconstruction).
        inventory = {(e.method, e.url): e for e in build_inventory(surface, state.target)}

        for hyp in engine.ranked_plan():
            if hyp.status != PE.PROPOSED:
                continue
            if hyp.vuln_class in self._stuck_tools:
                continue
            if self._tool_count(state, hyp.vuln_class) >= 6:
                continue
            if self.tool_registry and self.tool_registry.get(hyp.vuln_class) is None:
                continue
            if not engine.budget.can_afford(hyp.cost):
                continue
            if self._is_attempted(state, hyp.vuln_class, hyp.endpoint_url,
                                  hyp.param or "-", hyp.method):
                continue

            # Commit: mark selected, charge the budget, log the trace.
            hyp.status = PE.SELECTED
            engine.budget.charge(hyp.cost)
            engine._log("select", f"{hyp.vuln_class} @ {hyp.method} {hyp.endpoint_class}"
                        + (f" param={hyp.param}" if hyp.param else ""), hyp=hyp.id)

            args = {"url": hyp.endpoint_url}
            if hyp.param:
                args["parameter"] = hyp.param
            ep = inventory.get((hyp.method, hyp.endpoint_url))
            if hyp.method in ("POST", "PUT") and hyp.location in (FORM, JSON) and ep:
                args["method"] = "POST"
                args["form_data"] = {
                    p.name: "test" for p in ep.params
                    if p.name != hyp.param and p.location in (FORM, JSON)
                }
            if hyp.vuln_class == "xss":
                args["javascript_sources"] = list(
                    surface.get("javascript_sources", {}).values()
                )

            state.add_thought(
                f"[engine] {hyp.method} {hyp.endpoint_class} → {hyp.vuln_class}"
                + (f"({hyp.param})" if hyp.param else "")
                + f" | score={hyp.score() or hyp.impact:.3f} conf={hyp.confidence} "
                + f"— {hyp.rationale}",
                step=len(state.actions) + 1,
            )
            return {
                "tool": hyp.vuln_class,
                "arguments": args,
                "reason": f"Adaptive [{hyp.endpoint_class}]: {hyp.rationale}",
                "_hyp_id": hyp.id,
            }
        return None

    def _fallback_action_inner(self, state):
        """Inner fallback logic — returns raw action dicts.

        Pipeline ordering:
          Phases 1-9:   UNAUTHENTICATED checks (no login required)
          Phases 10-18: AUTHENTICATED checks (login/session required)
          Phases 19-21: Validation, exhaustive coverage, finish
        """

        surface = state.attack_surface.summary()

        # =============================================
        #  UNAUTHENTICATED PHASES (no login required)
        # =============================================

        # -------------------------------------------------
        # PHASE 1: INITIAL CRAWL
        # -------------------------------------------------

        crawl_done = self._is_attempted(
            state, "crawl", state.target
        )

        if not crawl_done:
            return {
                "tool": "crawl",
                "arguments": {
                    "url": state.target
                },
                "reason": "Phase 1: Initial reconnaissance crawl"
            }

        # -------------------------------------------------
        # PHASE 1.5: FFUF CONTENT DISCOVERY (after crawl)
        # Brute-force hidden endpoints the crawler can't reach
        # (no inbound links). Results merge into the attack
        # surface and feed the later injection phases.
        # -------------------------------------------------

        ffuf_done = (
            self._is_attempted(state, "ffuf", state.target)
            or self._is_tool_done(state, "ffuf")
        )

        if not ffuf_done:
            return {
                "tool": "ffuf",
                "arguments": {
                    "url": state.target
                },
                "reason": "Phase 1.5: Content discovery (ffuf) for hidden endpoints"
            }

        # -------------------------------------------------
        # PHASE 2: BROWSER DISCOVERY
        # -------------------------------------------------

        browser_done = (
            self._is_attempted(state, "browser", state.target)
            or self._is_tool_done(state, "browser")
        )

        if (
            surface.get("javascript")
            and not browser_done
        ):
            return {
                "tool": "browser",
                "arguments": {
                    "url": state.target
                },
                "reason": (
                    "Phase 2: Observe runtime JavaScript "
                    "and network requests"
                )
            }

        # -------------------------------------------------
        # PHASE 3: SECURITY HEADERS CHECK (no auth)
        # -------------------------------------------------

        headers_done = (
            self._is_attempted(state, "headers", state.target)
            or self._is_tool_done(state, "headers")
        )

        if not headers_done:
            return {
                "tool": "headers",
                "arguments": {
                    "url": state.target
                },
                "reason": "Phase 3: Check security headers (no auth needed)"
            }

        # -------------------------------------------------
        # PHASE 4: INFO DISCLOSURE (no auth)
        # Scan for sensitive files, directories, backups
        # -------------------------------------------------

        info_disc_done = (
            self._is_attempted(state, "info_disclosure", state.target)
            or self._is_tool_done(state, "info_disclosure")
        )

        if not info_disc_done:
            return {
                "tool": "info_disclosure",
                "arguments": {
                    "url": state.target
                },
                "reason": "Phase 4: Scan for sensitive file paths & info leakage (no auth needed)"
            }

        # -------------------------------------------------
        # PHASE 5: OPEN REDIRECT (no auth)
        # -------------------------------------------------

        open_redir_done = (
            self._is_attempted(state, "open_redirect", state.target, "url")
            or self._is_attempted(state, "open_redirect", state.target)
            or self._is_tool_done(state, "open_redirect")
        )

        if not open_redir_done:
            return {
                "tool": "open_redirect",
                "arguments": {
                    "url": state.target,
                    "parameter": "url"
                },
                "reason": "Phase 5: Test for open redirect (no auth needed)"
            }

        # -------------------------------------------------
        # PHASE 6: HTTP SMUGGLING (no auth)
        # -------------------------------------------------

        smuggling_done = (
            self._is_attempted(state, "http_smuggling", state.target)
            or self._is_tool_done(state, "http_smuggling")
        )

        if not smuggling_done:
            return {
                "tool": "http_smuggling",
                "arguments": {
                    "url": state.target
                },
                "reason": "Phase 6: Test for HTTP request smuggling (no auth needed)"
            }

        # -------------------------------------------------
        # PHASE 7: SAFE API INSPECTION (no auth)
        # Probe discovered GET endpoints
        # -------------------------------------------------

        http_actions = [
            action
            for action in state.actions
            if action.get("tool") == "http_request"
        ]

        if len(http_actions) < self.max_api_inspections:

            api_inventory = surface.get(
                "api_inventory", []
            )

            tested_urls = set()
            for action in http_actions:
                args = action.get("arguments", {})
                url = args.get("url")
                if url:
                    tested_urls.add(url)

            candidates = []
            for api in api_inventory:
                if not isinstance(api, dict):
                    continue
                method = api.get(
                    "method", "GET"
                ).upper()
                url = api.get("url")
                if method != "GET":
                    continue
                if not url:
                    continue
                if url in tested_urls:
                    continue
                candidates.append(api)

            if candidates:
                selected = candidates[0]
                return {
                    "tool": "http_request",
                    "arguments": {
                        "url": selected["url"],
                        "method": "GET"
                    },
                    "reason": (
                        "Phase 7: Inspect discovered API endpoint (no auth)"
                    )
                }

        # -------------------------------------------------
        # PHASE 8: SPA API DISCOVERY (no auth)
        # Probe known REST API patterns for SPAs
        # -------------------------------------------------

        spa_probe_count = sum(
            1 for action in state.actions
            if action.get("reason", "").startswith("SPA API probe")
        )

        SPA_PROBE_MAX = 8
        if spa_probe_count < SPA_PROBE_MAX and not surface.get("forms", []):
            spa_api_probes = [
                f"{state.target}/rest/products/search?q=test",
                f"{state.target}/api/Users/",
                f"{state.target}/rest/user/login",
                f"{state.target}/api/Feedbacks/",
                f"{state.target}/ftp",
                f"{state.target}/api-docs",
                f"{state.target}/redirect?to=https://owasp.org",
                f"{state.target}/rest/track-order/1",
            ]

            probed_urls = set()
            for action in state.actions:
                if action.get("tool") == "http_request":
                    probed_urls.add(action.get("arguments", {}).get("url"))

            for probe_url in spa_api_probes:
                if probe_url not in probed_urls and not self._is_attempted(
                        state, "http_request", probe_url):
                    return {
                        "tool": "http_request",
                        "arguments": {
                            "url": probe_url,
                            "method": "GET"
                        },
                        "reason": f"SPA API probe: {probe_url}"
                    }

        # -------------------------------------------------
        # PHASE 9: DOM XSS STATIC ANALYSIS (no auth)
        # Scan JS bundles for dangerous sink/source patterns
        # -------------------------------------------------

        if not surface.get("forms", []):
            dom_xss_done = (
                self._is_attempted(state, "dom_xss", state.target)
                or self._is_tool_done(state, "dom_xss")
            )
            if not dom_xss_done:
                js_sources = list(
                    surface.get("javascript_sources", {}).values()
                )
                return {
                    "tool": "dom_xss",
                    "arguments": {
                        "url": state.target,
                        "javascript_sources": js_sources,
                    },
                    "reason": "Phase 9: Static analysis of JS for DOM XSS (no auth needed)",
                }

        # =============================================
        #  CONTEXT-AWARE PER-ENDPOINT TESTING
        #  Drive tests from the applicability policy: each discovered endpoint
        #  is classified and gets ONLY its relevant attacks. Runs before the
        #  legacy hardcoded fan-out so real discovered endpoints are tested
        #  intelligently first; legacy phases remain as coverage backstop.
        # =============================================

        ctx_action = self._context_aware_action(state, surface)
        if ctx_action is not None:
            return ctx_action

        # =============================================
        #  UNAUTHENTICATED INJECTION TESTING
        #  (public endpoints, no session required)
        # =============================================

        # -------------------------------------------------
        # PHASE 10: UNAUTHENTICATED INJECTION TESTS
        # SQLi, XSS, Blind SQLi, NoSQLi, SSRF, LFI,
        # CMDi, SSTI on public-facing endpoints
        # -------------------------------------------------

        if not surface.get("forms", []):
            # Unauthenticated targets — public endpoints only
            unauth_injection_targets = [
                # SQLi on public search/order endpoints
                (f"{state.target}/rest/products/search?q=test", "q", "sqli"),
                (f"{state.target}/rest/track-order/1", "id", "sqli"),
                # XSS on public search
                (f"{state.target}/rest/products/search?q=test", "q", "xss"),
                # Blind SQLi on public endpoints
                (f"{state.target}/rest/products/search?q=test", "q", "blind_sqli"),
                (f"{state.target}/rest/track-order/1", "id", "blind_sqli"),
                # NoSQLi on public endpoints
                (f"{state.target}/rest/products/search?q=test", "q", "nosqli"),
                # SSRF on redirect
                (f"{state.target}/redirect?to=https://owasp.org", "to", "ssrf"),
                # Open redirect on redirect endpoint
                (f"{state.target}/redirect?to=https://owasp.org", "to", "open_redirect"),
                # LFI on ftp
                (f"{state.target}/ftp", "file", "lfi"),
                (f"{state.target}/rest/track-order/1", "id", "lfi"),
                # SSTI on public chatbot
                (f"{state.target}/rest/chatbot/respond", "query", "ssti"),
                # HTTP Smuggling on public search
                (f"{state.target}/rest/products/search?q=test", "q", "http_smuggling"),
            ]

            for spa_url, spa_param, tool_name in unauth_injection_targets:
                if self._tool_count(state, tool_name) >= 6:
                    continue
                if tool_name in self._stuck_tools:
                    continue
                already = self._is_attempted(
                    state, tool_name, spa_url, spa_param
                )
                if not already:
                    args = {"url": spa_url, "parameter": spa_param}
                    return {
                        "tool": tool_name,
                        "arguments": args,
                        "reason": f"Phase 10: Unauth {tool_name} test on {spa_param}"
                    }

        # =============================================
        #  AUTHENTICATED PHASES (login/session required)
        # =============================================

        # -------------------------------------------------
        # PHASE 11: AUTHENTICATION & SESSION CHECK
        # -------------------------------------------------

        auth_done = (
            self._is_attempted(state, "auth", state.target)
            or self._is_tool_done(state, "auth")
        )

        if not auth_done:
            return {
                "tool": "auth",
                "arguments": {
                    "url": state.target
                },
                "reason": "Phase 11: Test authentication & session security mechanisms"
            }

        # -------------------------------------------------
        # PHASE 12: CSRF TESTING (needs auth context)
        # -------------------------------------------------

        csrf_done = (
            self._is_attempted(state, "csrf", state.target)
            or self._is_tool_done(state, "csrf")
        )

        if not csrf_done:
            return {
                "tool": "csrf",
                "arguments": {
                    "url": state.target
                },
                "reason": "Phase 12: Check for CSRF protection (auth required)"
            }

        # -------------------------------------------------
        # PHASE 13: AUTHENTICATED INJECTION TESTS
        # SQLi, XSS, NoSQLi, IDOR, CMDi, SSTI on
        # endpoints that require login/session
        # -------------------------------------------------

        if not surface.get("forms", []):
            auth_injection_targets = [
                # SQLi on login endpoint (POST)
                (f"{state.target}/rest/user/login", "email", "sqli", "POST", {"email": "test", "password": "test"}),
                # NoSQLi on login
                (f"{state.target}/rest/user/login", "email", "nosqli", "POST", {"email": "test", "password": "test"}),
                # XSS on authenticated endpoints
                (f"{state.target}/api/Feedbacks/", "comment", "xss", "GET", None),
                (f"{state.target}/profile", "username", "xss", "GET", None),
                # IDOR on user-specific resources
                (f"{state.target}/api/Products/1", "id", "idor", "GET", None),
                (f"{state.target}/api/Users/", "id", "idor", "GET", None),
                (f"{state.target}/rest/basket/2", "id", "idor", "GET", None),
                (f"{state.target}/api/Feedbacks/1", "id", "idor", "GET", None),
                # SSRF on profile image
                (f"{state.target}/profile/image/url", "imageUrl", "ssrf", "GET", None),
                # CMDi on authenticated endpoints
                (f"{state.target}/rest/saveLoginIp", "ip", "cmdi", "GET", None),
                (f"{state.target}/api/Users/", "username", "cmdi", "GET", None),
                # SSTI on profile
                (f"{state.target}/profile", "username", "ssti", "GET", None),
                # CSRF on state-changing endpoints
                (f"{state.target}/rest/user/login", "email", "csrf", "POST", None),
                (f"{state.target}/api/Users/", "id", "csrf", "POST", None),
            ]

            for spa_url, spa_param, tool_name, method, form_data in auth_injection_targets:
                if self._tool_count(state, tool_name) >= 6:
                    continue
                if tool_name in self._stuck_tools:
                    continue
                already = self._is_attempted(
                    state, tool_name, spa_url, spa_param, method
                )
                if not already:
                    args = {"url": spa_url, "parameter": spa_param}
                    if method == "POST":
                        args["method"] = "POST"
                        if form_data:
                            args["form_data"] = form_data
                    return {
                        "tool": tool_name,
                        "arguments": args,
                        "reason": f"Phase 13: Auth {tool_name} test on {spa_param}"
                    }

        # -------------------------------------------------
        # PHASE 14: BUSINESS LOGIC TESTING (auth)
        # Negative quantities, role escalation, cross-user
        # -------------------------------------------------

        if not surface.get("forms", []):
            biz_done = (
                self._is_attempted(state, "business_logic", state.target)
                or self._is_tool_done(state, "business_logic")
            )
            if not biz_done:
                return {
                    "tool": "business_logic",
                    "arguments": {"url": state.target},
                    "reason": "Phase 14: Test business logic flaws (auth required)",
                }

        # -------------------------------------------------
        # PHASE 15: JWT SECURITY ANALYSIS (auth)
        # Weak secrets, algorithm issues, claims
        # -------------------------------------------------

        if not surface.get("forms", []):
            jwt_done = (
                self._is_attempted(state, "jwt_analyzer", state.target)
                or self._is_tool_done(state, "jwt_analyzer")
            )
            if not jwt_done:
                return {
                    "tool": "jwt_analyzer",
                    "arguments": {"url": state.target},
                    "reason": "Phase 15: Analyze JWT token security (auth required)",
                }

        # -------------------------------------------------
        # PHASE 16: FILE UPLOAD TESTING (auth)
        # Extension bypass, content-type mismatch
        # -------------------------------------------------

        file_upload_done = (
            self._is_attempted(state, "file_upload", state.target)
            or self._is_tool_done(state, "file_upload")
        )
        if not file_upload_done:
            return {
                "tool": "file_upload",
                "arguments": {"url": state.target},
                "reason": "Phase 16: Test file upload security (auth required)",
            }

        # -------------------------------------------------
        # PHASE 17: CRAWLER-DISCOVERED API TESTING (auth)
        # Test API endpoints found by crawler in JS bundles
        # -------------------------------------------------

        crawler_api_eps = surface.get("api_endpoints", [])
        if crawler_api_eps and self._tool_count(state, "sqli") < 6:
            spa_covered_paths = {
                "/rest/products/search", "/rest/user/login", "/rest/track-order",
                "/api/Products", "/api/Feedbacks", "/api/Users",
                "/rest/basket", "/redirect", "/ftp", "/rest/saveLoginIp",
                "/profile", "/rest/memories", "/api/Complaints", "/rest/chatbot",
                "/api-docs", "/rest/repeat-notification",
            }

            tested_api_bases = set()
            for a in state.actions:
                aurl = a.get("arguments", {}).get("url", "")
                for ep in crawler_api_eps:
                    if ep in aurl:
                        tested_api_bases.add(ep)

            untested = [ep for ep in crawler_api_eps
                        if ep not in tested_api_bases
                        and not any(ep.endswith(ext) for ext in (".js", ".css", ".map", ".ico"))
                        and not any(sp in ep for sp in spa_covered_paths)]

            PHASE17_MAX = 5
            phase17_done = len([ep for ep in tested_api_bases
                                if not any(sp in ep for sp in spa_covered_paths)])

            if untested and phase17_done < PHASE17_MAX:
                priority_keywords = ["User", "Product", "Feedback", "Complaint",
                                     "Basket", "Order", "Card", "Address", "Recycle"]
                sorted_eps = sorted(
                    untested,
                    key=lambda e: (0 if any(k.lower() in e.lower() for k in priority_keywords) else 1, e)
                )
                ep = sorted_eps[0]
                full_url = f"{state.target}{ep}"
                param = "id" if ep.rstrip("/").split("/")[-1].isdigit() else "q"
                return {
                    "tool": "sqli",
                    "arguments": {"url": full_url, "parameter": param},
                    "reason": f"Phase 17: Crawler-discovered API: sqli on {ep}"
                }

        # =============================================
        #  FORM-BASED TESTING (for traditional apps)
        # =============================================

        # Extract all pages, forms, and discovered parameters
        pages = surface.get("pages", [])
        forms = surface.get("forms", [])
        discovered_params = surface.get("parameters", [])

        # Parameters that should NOT be tested for injection
        NON_INJECTABLE = {
            "submit", "login", "change", "upload",
            "send", "btnclear", "btnsign", "create_db",
            "user_token", "uploaded", "step",
            "max_file_size",
        }

        def _build_form_data(form_params, target_param):
            """Build form_data dict including all non-target fields.
            Critical: DVWA requires Submit=Submit to process forms."""
            other = {}
            for p in form_params:
                if p == target_param:
                    continue
                p_lower = p.lower()
                if p_lower in ("submit", "login", "change"):
                    other[p] = p
                elif p_lower == "user_token":
                    other[p] = ""
                else:
                    other[p] = "test"
            return other

        def _build_get_url(action_url, form_params, target_param, test_value="1"):
            """Build GET URL including all form params, not just the target."""
            parts = [f"{target_param}={test_value}"]
            for p in form_params:
                if p == target_param:
                    continue
                p_lower = p.lower()
                if p_lower in ("submit", "login", "change"):
                    parts.append(f"{p}={p}")
                elif p_lower != "user_token":
                    parts.append(f"{p}=test")
            return action_url + "?" + "&".join(parts)

        # -------------------------------------------------
        # PHASE 18: DISCOVERED FORMS & ENDPOINTS AUDIT
        # Build REAL URLs from discovered forms
        # Budget cap: limit to avoid starving later phases
        # -------------------------------------------------
        PHASE18_MAX = 30
        phase18_count = sum(
            1 for a in state.actions
            if a.get("reason", "").endswith("test")
            and "Form parameter" in a.get("reason", "")
        )

        for form in forms:
            if phase18_count >= PHASE18_MAX:
                break
            if not isinstance(form, dict):
                continue
            action_url = form.get("action", state.target)
            form_method = form.get("method", "GET").upper()
            form_params = form.get("parameters", [])

            for param in form_params:
                if phase18_count >= PHASE18_MAX:
                    break
                param_lower = param.lower()

                if param_lower in NON_INJECTABLE:
                    continue

                # CMDi check
                if any(k in param_lower for k in ("cmd", "exec", "ip", "ping", "host", "command")) and self._tool_count(state, "cmdi") < 6:
                    already_tested = self._is_attempted(
                        state, "cmdi", action_url, param, form_method
                    )
                    if not already_tested:
                        args = {"url": action_url, "parameter": param, "method": form_method}
                        if form_method == "POST":
                            args["form_data"] = _build_form_data(form_params, param)
                        else:
                            args["url"] = _build_get_url(action_url, form_params, param)
                        return {
                            "tool": "cmdi",
                            "arguments": args,
                            "reason": f"Phase 18: Form parameter '{param}' ({form_method}) → Command Injection test"
                        }

                # SQLi check
                if any(k in param_lower for k in ("id", "user", "name", "query", "cat", "search", "pass")) and self._tool_count(state, "sqli") < 6:
                    already_tested = self._is_attempted(
                        state, "sqli", action_url, param, form_method
                    )
                    if not already_tested:
                        args = {"url": action_url, "parameter": param, "method": form_method}
                        if form_method == "POST":
                            args["form_data"] = _build_form_data(form_params, param)
                        elif "?" not in action_url:
                            args["url"] = _build_get_url(action_url, form_params, param)
                        return {
                            "tool": "sqli",
                            "arguments": args,
                            "reason": f"Phase 18: Form parameter '{param}' ({form_method}) → SQL Injection test"
                        }

                # Blind SQLi check
                if any(k in param_lower for k in ("id", "user", "query", "cat", "search")) and self._tool_count(state, "blind_sqli") < 6:
                    already_tested = self._is_attempted(
                        state, "blind_sqli", action_url, param, form_method
                    )
                    if not already_tested:
                        args = {"url": action_url, "parameter": param, "method": form_method}
                        if form_method == "POST":
                            args["form_data"] = _build_form_data(form_params, param)
                        elif "?" not in action_url:
                            args["url"] = _build_get_url(action_url, form_params, param)
                        return {
                            "tool": "blind_sqli",
                            "arguments": args,
                            "reason": f"Phase 18: Form parameter '{param}' ({form_method}) → Blind SQLi test"
                        }

                # LFI check
                if any(k in param_lower for k in ("page", "file", "doc", "include", "dir", "path", "template", "view")) and self._tool_count(state, "lfi") < 6:
                    already_tested = self._is_attempted(
                        state, "lfi", action_url, param, form_method
                    )
                    if not already_tested:
                        args = {"url": action_url, "parameter": param, "method": form_method}
                        if form_method == "POST":
                            args["form_data"] = _build_form_data(form_params, param)
                        elif "?" not in action_url:
                            args["url"] = _build_get_url(action_url, form_params, param, "include.php")
                        return {
                            "tool": "lfi",
                            "arguments": args,
                            "reason": f"Phase 18: Form parameter '{param}' ({form_method}) → LFI test"
                        }

                # XSS check
                if self._tool_count(state, "xss") < 6:
                    already_xss = self._is_attempted(
                        state, "xss", action_url, param, form_method
                    )
                    if not already_xss:
                        args = {"url": action_url, "parameter": param, "method": form_method}
                        if form_method == "POST":
                            args["form_data"] = _build_form_data(form_params, param)
                        elif "?" not in action_url:
                            args["url"] = _build_get_url(action_url, form_params, param, "test")
                        return {
                            "tool": "xss",
                            "arguments": args,
                            "reason": f"Phase 18: Form parameter '{param}' ({form_method}) → XSS test"
                        }

        # -------------------------------------------------
        # PHASE 19: DISCOVERED QUERY PARAMETER TESTING
        # Test pages that were crawled with query params
        # -------------------------------------------------

        for page in pages:
            if not isinstance(page, dict):
                continue
            page_url = page.get("url", "")
            if "?" not in page_url:
                continue
            from urllib.parse import urlparse as _urlparse, parse_qsl as _parse_qsl
            _parsed = _urlparse(page_url)
            _params = dict(_parse_qsl(_parsed.query, keep_blank_values=True))
            for p_name in _params:
                if p_name.lower() in NON_INJECTABLE:
                    continue
                if any(k in p_name.lower() for k in ("page", "file", "include", "doc", "path")):
                    already = self._is_attempted(state, "lfi", page_url, p_name)
                    if not already:
                        return {
                            "tool": "lfi",
                            "arguments": {"url": page_url, "parameter": p_name},
                            "reason": f"Phase 19: Query parameter '{p_name}' on {page_url} → LFI test"
                        }

        # -------------------------------------------------
        # PHASE 20: VALIDATION SUMMARY
        # -------------------------------------------------

        validation_done = (
            self._is_attempted(state, "validate", state.target)
            or self._is_tool_done(state, "validate")
        )

        if not validation_done:
            return {
                "tool": "validate",
                "arguments": {
                    "mode": "summarize"
                },
                "reason": (
                    "Phase 20: Summarize collected "
                    "observations"
                )
            }

        # -------------------------------------------------
        # PHASE 20.5: API INVENTORY TESTING
        # XSS and SQLi on crawler-discovered API params
        # -------------------------------------------------

        api_inventory = surface.get(
            "api_inventory", []
        )

        # XSS on API params
        xss_priority = (
            "q", "search", "query",
            "name", "term"
        )

        for preferred in xss_priority:
            for api in api_inventory:
                if not isinstance(api, dict):
                    continue
                url = api.get("url")
                if not url:
                    continue
                parameters = set(
                    api.get(
                        "query_parameters", []
                    )
                )
                if preferred not in parameters:
                    continue
                if self._is_attempted(state, "xss", url, preferred):
                    continue

                return {
                    "tool": "xss",
                    "arguments": {
                        "url": url,
                        "parameter": preferred,
                        "javascript_sources": list(
                            surface.get(
                                "javascript_sources",
                                {}
                            ).values()
                        )
                    },
                    "reason": (
                        "Phase 20.5: XSS on discovered "
                        "API query parameter"
                    )
                }

        # SQLi on API params
        sqli_priority = (
            "id", "category", "q",
            "search", "query", "name"
        )

        for preferred in sqli_priority:
            for api in api_inventory:
                if not isinstance(api, dict):
                    continue
                url = api.get("url")
                if not url:
                    continue
                parameters = set(
                    api.get(
                        "query_parameters", []
                    )
                )
                if preferred not in parameters:
                    continue
                if self._is_attempted(state, "sqli", url, preferred):
                    continue

                return {
                    "tool": "sqli",
                    "arguments": {
                        "url": url,
                        "parameter": preferred
                    },
                    "reason": (
                        "Phase 20.5: SQLi on discovered "
                        "API query parameter"
                    )
                }

        # -------------------------------------------------
        # PHASE 21: EXHAUSTIVE COVERAGE
        # Run every tool at least once on a relevant endpoint
        # -------------------------------------------------

        form_targets = {}
        for form in forms:
            if not isinstance(form, dict):
                continue
            action = form.get("action", state.target)
            method = form.get("method", "GET").upper()
            params = form.get("parameters", [])
            injectable = [p for p in params if p.lower() not in NON_INJECTABLE]
            if injectable:
                form_targets[action] = {
                    "method": method,
                    "params": params,
                    "injectable": injectable,
                }

        vuln_tools = [
            # Tools that may not have been triggered yet
            ("analyze", None),
            ("nuclei", None),
            # Recon / fingerprinting (URL-level, no param needed)
            ("fingerprint", None),
            ("subdomain", None),
            # WAF/security-control probe — learns a bypass and primes the scope
            # (bypass_headers / evasion) so later tools get past the control.
            ("waf", None),
            # URL-level vulnerability checks
            ("cors", None),
            ("clickjacking", None),
            ("host_header", None),
            ("graphql", None),
            ("secrets", None),
            ("xxe", None),
            ("deserialization", None),
            ("rate_limit", None),
            ("mass_assignment", None),
            ("cve_scan", None),
            ("vuln_db", None),
            # Tools that earlier phases may have skipped (hardcoded SPA
            # targets, form-gating, or LLM short-circuiting).  Including
            # them here guarantees at-least-once execution on any target.
            ("dom_xss", None),
            ("business_logic", None),
            ("jwt_analyzer", None),
            ("cmdi", "cmd"),
            ("lfi", "file"),
            # Injection tools that were previously missing from this
            # catch-all list.  Earlier phases gate them behind forms /
            # api_inventory / hardcoded SPA URLs, so targets that match
            # none of those conditions never got XSS / blind-SQLi / SQLi
            # coverage.  Adding them here guarantees at-least-once.
            ("xss", "q"),
            ("blind_sqli", "id"),
            ("sqli", "id"),
            # Basic HTTP probe — ensures at least one http_request runs
            # even when api_inventory is empty and SPA probes don't apply.
            ("http_request", None),
            # Systematic remaining coverage (parameter-based)
            ("nosqli", "id"),
            ("ssti", "name"),
            ("ssrf", "url"),
            ("idor", "id"),
            ("xpath", "id"),
            ("ldap", "user"),
            ("crlf", "url"),
            ("prototype_pollution", "q"),
        ]

        for t_name, default_param in vuln_tools:
            already_run = self._is_tool_done(state, t_name)
            if not already_run:
                target_url = state.target
                param_name = None
                matched_finfo = None

                for furl, finfo in form_targets.items():
                    if "vulnerabilities" in furl or len(form_targets) == 1:
                        target_url = furl
                        matched_finfo = finfo
                        if finfo["injectable"]:
                            param_name = finfo["injectable"][0]
                        break

                if not param_name:
                    param_name = default_param

                args = {"url": target_url}
                if param_name:
                    args["parameter"] = param_name
                    if matched_finfo and matched_finfo.get("method") == "POST":
                        args["method"] = "POST"
                        args["form_data"] = _build_form_data(
                            matched_finfo["params"], param_name
                        )

                # XSS needs javascript_sources context for DOM analysis
                if t_name == "xss":
                    args["javascript_sources"] = list(
                        surface.get("javascript_sources", {}).values()
                    )

                return {
                    "tool": t_name,
                    "arguments": args,
                    "reason": f"Phase 21: Coverage — {t_name} has not yet executed"
                }

        # -------------------------------------------------
        # PHASE 21.5: SPEC IMPORT — auto-probe common spec URLs
        # Try well-known OpenAPI / Swagger / Postman spec paths.
        # Non-destructive: spec_import gracefully fails if none exist.
        # -------------------------------------------------
        if not self._is_tool_done(state, "spec_import"):
            common_spec_paths = [
                "/swagger.json", "/openapi.json", "/api-docs",
                "/v2/api-docs", "/v3/api-docs",
                "/swagger/v1/swagger.json",
                "/openapi/v1.json", "/api/swagger.json",
                "/docs/openapi.json",
            ]
            # Check if any spec path was already discovered by the crawler
            discovered_endpoints = set(surface.get("endpoints", []))
            spec_url = None
            for sp in common_spec_paths:
                full = f"{state.target}{sp}"
                if full in discovered_endpoints or sp in discovered_endpoints:
                    spec_url = full
                    break
            # If nothing was discovered, try the most common one
            if not spec_url:
                spec_url = f"{state.target}/swagger.json"
            return {
                "tool": "spec_import",
                "arguments": {"url": spec_url},
                "reason": "Phase 21.5: Coverage — auto-probe for OpenAPI/Swagger spec"
            }

        # -------------------------------------------------
        # PHASE 21.5: SAST — static analysis (only for local targets)
        # SAST requires a local filesystem path; skip gracefully
        # for remote-only (http/https) targets.
        # -------------------------------------------------
        if not self._is_tool_done(state, "sast"):
            if not state.target.startswith(("http://", "https://")):
                # Target looks like a local path — run SAST on it
                return {
                    "tool": "sast",
                    "arguments": {"path": state.target},
                    "reason": "Phase 21.5: Coverage — SAST on local codebase"
                }
            else:
                # Remote target — mark as done so we don't loop
                self._stuck_tools.add("sast")

        # -------------------------------------------------
        # PHASE 22: FINAL COMPREHENSIVE SCAN (NIKTO)
        # Run Nikto as the absolute final web server vulnerability
        # scan before concluding the assessment.
        # -------------------------------------------------
        if not self._is_tool_done(state, "nikto"):
            return {
                "tool": "nikto",
                "arguments": {"url": state.target},
                "reason": "Phase 22: Final web server scan with Nikto before completion"
            }

        # -------------------------------------------------
        # PHASE 23: FINISH
        # -------------------------------------------------
        return None


