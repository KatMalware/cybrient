import asyncio
import json
import os
from datetime import datetime

from agent.state import AgentState
from agent.planner import Planner
from agent.findings import Finding


class PentestAgent:

    # Outer per-tool execution timeout (seconds). A safety net above each
    # tool's own internal timeout so one slow/hung tool can never freeze the
    # whole scan at a step. External scanners get higher caps.
    _DEFAULT_TOOL_TIMEOUT = 60
    _TOOL_TIMEOUTS = {
        "nikto": 200,
        "ffuf": 200,
        "cve_scan": 260,
        "vuln_db": 130,
        "nuclei": 140,
        "sqli": 95,
        "blind_sqli": 95,
        "browser": 45,
        "crawl": 60,
        "http_smuggling": 30,
        "dom_xss": 45,
        "sast": 120,
    }

    def __init__(
        self,
        target: str,
        tools,
        config=None,
        llm_provider=None,
        run_name=None,
        resume=False,
        scope=None
    ):

        self.target = target
        self.tools = tools
        self.config = config
        self.llm_provider = llm_provider
        # Shared scope (for checkpoint/coverage-ledger access to discovered API
        # URLs etc.). Fall back to a registered tool's scope if not passed.
        self.scope = scope
        if self.scope is None and tools is not None:
            try:
                for _n in tools.list_tools():
                    _t = tools.get(_n)
                    if getattr(_t, "scope", None) is not None:
                        self.scope = _t.scope
                        break
            except Exception:
                self.scope = None
        # Resumable named workspace: a stable run dir + checkpoint for --resume.
        self._run_name = run_name
        self._resume = bool(resume)

        self.state = AgentState(
            target
        )

        # Determine max steps from scan mode
        scan_mode = "standard"
        if config:
            scan_mode = getattr(
                config, "scan_mode", "standard"
            )

        self._scan_mode = scan_mode
        mode_default = {
            "quick": 10,
            "standard": 80,
            "deep": 150
        }.get(scan_mode, 80)
        self._max_steps = mode_default

        # Only an EXPLICIT --max-steps overrides the scan-mode budget. The
        # config default (50) must NOT cap deep(150)/standard(80) — otherwise
        # the scan runs out of steps before the Phase-21 coverage sweep and
        # most tools never execute. (50 is the settings default = "not set".)
        cfg_steps = getattr(config, "max_steps", None) if config else None
        _CONFIG_DEFAULT = 50
        if cfg_steps and cfg_steps != _CONFIG_DEFAULT:
            self._max_steps = cfg_steps

        # Create planner
        self.planner = Planner(
            llm_provider=llm_provider,
            tool_registry=tools
        )

        # AI Response Analyzer for accuracy verification
        from tools.ai_analyzer import AIResponseAnalyzer
        self.ai_analyzer = AIResponseAnalyzer(llm_provider=llm_provider)

        # Run directory for state persistence
        self._run_dir = None

        # Per-tool consecutive execution-error counter. A tool that keeps
        # raising (e.g. missing required args) is recorded as attempted and,
        # past the threshold, marked "stuck" so neither the planner nor the
        # fallback keeps re-selecting it — otherwise a crashing tool burns the
        # whole step budget in an invisible loop (never hits state.actions).
        self._tool_error_counts = {}
        self._TOOL_ERROR_STUCK_THRESHOLD = 2

    async def run(self):

        print("[*] Agent started")
        print(f"[*] Target: {self.target}")

        max_steps = self._max_steps

        # Create run directory — a STABLE named workspace when --run-name is
        # given (so --resume can find it), else a timestamp.
        self._run_dir = os.path.join(
            "cybrient_runs",
            self._run_name or datetime.now().strftime("%Y%m%d_%H%M%S")
        )
        os.makedirs(
            self._run_dir,
            exist_ok=True
        )

        # Resume: reload a prior checkpoint so already-attempted tasks are
        # skipped and prior findings/attack-surface carry forward.
        start_step = 0
        if self._resume:
            try:
                from core.checkpoint import load_checkpoint, restore_into
                _ckpt = load_checkpoint(self._run_dir)
                if _ckpt:
                    _r = restore_into(self.state, _ckpt, self.scope)
                    start_step = int(_ckpt.get("step", 0))
                    print(f"[*] Resuming '{self._run_name}' from step {start_step}: "
                          f"restored {_r['findings']} finding(s), {_r['attempted']} "
                          f"attempted task(s), {_r['endpoints']} endpoint(s)")
                else:
                    print(f"[*] --resume: no checkpoint in {self._run_dir}; starting fresh")
            except Exception as _rexc:
                print(f"[!] Resume skipped: {_rexc}")

        for step in range(start_step, max_steps):

            # Periodic checkpoint for crash/kill recovery (resume to within a
            # few steps). Atomic write — never a half-written file.
            if step and step % 3 == 0:
                try:
                    from core.checkpoint import save_checkpoint
                    save_checkpoint(self.state, self._run_dir, self.scope,
                                    status="running", step=step)
                except Exception:
                    pass

            print(
                f"\n[*] ===== Step {step + 1} ====="
            )

            # =================================================
            # PLANNER
            # =================================================

            try:
                action = await self.planner.choose_action(
                    self.state
                )

            except Exception as exc:

                print(
                    f"[!] Planner error: {exc}"
                )

                break

            print(
                f"[*] Planner action: {action}"
            )

            if not action:

                print(
                    "[*] Agent has no more actions."
                )

                break

            # =================================================
            # ACTION
            # =================================================

            tool_name = action.get(
                "tool"
            )

            arguments = (
                action.get(
                    "arguments"
                )
                or {}
            )

            if not tool_name:

                print(
                    "[!] Planner returned no tool — skipping step."
                )

                continue

            # =================================================
            # LAST-RESORT LOOP BREAKER
            # If the same tool+args appears 3+ times in a row,
            # skip it — the planner is stuck.
            # =================================================

            import json as _json
            action_key = (tool_name, _json.dumps(arguments, sort_keys=True, default=str))
            consecutive = 0
            for prev_action in reversed(self.state.actions):
                prev_key = (
                    prev_action.get("tool"),
                    _json.dumps(prev_action.get("arguments", {}), sort_keys=True, default=str)
                )
                if prev_key == action_key:
                    consecutive += 1
                else:
                    break

            if consecutive >= 3:
                print(f"[!] LOOP BREAKER: {tool_name} repeated {consecutive}x. Marking stuck, skipping.")
                self.planner._stuck_tools.add(tool_name)
                continue

            # =================================================
            # ARGUMENT NORMALIZATION
            # =================================================

            if tool_name == "crawl":

                arguments.setdefault(
                    "url",
                    self.target
                )

            elif tool_name == "browser":

                arguments.setdefault(
                    "url",
                    self.target
                )

            elif tool_name == "analyze":

                arguments.setdefault(
                    "url",
                    self.target
                )

            elif tool_name == "http_request":

                arguments.setdefault(
                    "url",
                    self.target
                )

                arguments.setdefault(
                    "method",
                    "GET"
                )

            elif tool_name == "validate":

                arguments.setdefault(
                    "mode",
                    "summarize"
                )

            elif tool_name == "xss":

                if not arguments.get("url"):
                    arguments["url"] = self.target

                if not arguments.get(
                    "parameter"
                ):
                    print(
                        "[!] XSS tool requires parameter — skipping."
                    )
                    continue

                arguments.setdefault(
                    "javascript_sources",
                    []
                )

            elif tool_name in (
                "sqli", "ssrf", "cmdi",
                "ssti", "idor",
                "blind_sqli", "nosqli", "lfi"
            ):
                arguments.setdefault(
                    "url",
                    self.target
                )

            elif tool_name in (
                "csrf", "headers", "auth",
                "http_smuggling",
                "open_redirect", "info_disclosure",
                "business_logic", "jwt_analyzer",
                "file_upload", "dom_xss",
            ):
                arguments.setdefault(
                    "url",
                    self.target
                )

            elif tool_name in ("nuclei", "nikto"):
                arguments.setdefault(
                    "url",
                    self.target
                )

            elif tool_name == "finish":
                print(
                    "[*] Agent received finish signal."
                )
                break

            else:
                # Unknown tool — try anyway
                arguments.setdefault(
                    "url",
                    self.target
                )

            # =================================================
            # TOOL LOOKUP
            # =================================================

            tool = self.tools.get(
                tool_name
            )

            if tool is None:

                print(
                    f"[!] Tool not found: {tool_name} — marking stuck, skipping."
                )

                # Mark as stuck so planner never returns this tool again
                self.planner._stuck_tools.add(tool_name)

                self.state.add_observation({
                    "type": "tool_not_found",
                    "tool": tool_name,
                    "arguments": arguments
                })

                # Also record as action so loop breaker can detect repeats
                self.state.add_action({
                    "tool": tool_name,
                    "arguments": arguments,
                    "reason": f"SKIPPED: tool '{tool_name}' not found"
                })

                continue

            print(
                f"[*] Selected tool: {tool_name}"
            )

            print(
                f"[*] Arguments: {self._safe_arguments(arguments)}"
            )

            # =================================================
            # EXECUTE
            # =================================================

            try:

                print(
                    f"[*] Executing tool: {tool_name}"
                )

                import inspect
                sig = inspect.signature(tool.execute)
                valid_params = set(sig.parameters.keys())
                has_kwargs = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD
                    for p in sig.parameters.values()
                )
                if not has_kwargs:
                    filtered_args = {
                        k: v for k, v in arguments.items()
                        if k in valid_params
                    }
                else:
                    filtered_args = arguments

                _tool_timeout = self._TOOL_TIMEOUTS.get(
                    tool_name, self._DEFAULT_TOOL_TIMEOUT
                )
                result = await asyncio.wait_for(
                    tool.execute(**filtered_args),
                    timeout=_tool_timeout,
                )

            except asyncio.TimeoutError:

                print(
                    f"[!] Tool '{tool_name}' timed out after "
                    f"{_tool_timeout}s — skipping step."
                )

                self.state.add_observation({
                    "type": "tool_error",
                    "tool": tool_name,
                    "arguments": arguments,
                    "error": f"timed out after {_tool_timeout}s",
                })

                self._note_tool_failure(
                    tool_name, arguments,
                    f"timed out after {_tool_timeout}s", action
                )

                continue

            except Exception as exc:

                print(
                    f"[!] Tool execution error: {exc}"
                )

                self.state.add_observation({
                    "type": "tool_error",
                    "tool": tool_name,
                    "arguments": arguments,
                    "error": str(exc)
                })

                self._note_tool_failure(
                    tool_name, arguments, str(exc), action
                )

                continue

            # =================================================
            # SAVE ACTION
            # =================================================

            self.state.add_action({
                "tool": tool_name,
                "arguments": arguments,
                "reason": action.get("reason", "")
            })

            # ── Record as attempted for monotonic progress ──
            self.state.mark_attempted(
                tool=tool_name,
                url=arguments.get("url", self.target),
                parameter=arguments.get("parameter", "-"),
                method=arguments.get("method", "GET"),
                phase=action.get("reason", "unknown"),
            )

            # =================================================
            # SAVE OBSERVATION
            # =================================================

            self.state.add_observation({
                "type": "tool_result",
                "tool": tool_name,
                "arguments": arguments,
                "result": result
            })

            # ── Task-routed LLM verification (false-positive control) ──
            # When a DISTINCT verify-task model is configured, run a second
            # opinion on 'suspected' results. It can only keep or DOWNGRADE the
            # verdict — never upgrade to confirmed (that needs tool evidence).
            tl = getattr(self.planner, "_task_llm", None)
            if (tl is not None and isinstance(result, dict)
                    and result.get("verification") == "suspected"
                    and tl.has_distinct_verify()):
                try:
                    ev = result.get("evidence")
                    summary = (ev.get("response_snippet") if isinstance(ev, dict)
                               else result.get("reason", ""))
                    newv = await tl.verify_finding("suspected", str(summary)[:600])
                    if newv and newv != "suspected":
                        print(f"[*] Verify-model second opinion: suspected → {newv}")
                        result["verification"] = newv
                except Exception:
                    pass

            # ── Adaptive planning feedback ──
            # If this action came from the hypothesis-driven planning engine,
            # feed the result back so the engine updates confidence/status and
            # re-plans (confirmed/suspected/refuted) instead of blindly retrying.
            hyp_id = action.get("_hyp_id")
            if hyp_id and hasattr(self.planner, "record_engine_result"):
                self.planner.record_engine_result(hyp_id, result)

            # =================================================
            # SECURITY RESULT
            # =================================================

            if tool_name == "xss":

                self.state.add_security_result(
                    result
                )

                self._process_xss_result(
                    result
                )

            # Handle other vuln tool results
            elif tool_name in (
                "sqli", "ssrf", "cmdi",
                "ssti", "idor", "csrf",
                "headers", "auth",
                "blind_sqli", "nosqli",
                "lfi", "http_smuggling",
                "open_redirect", "info_disclosure",
                "business_logic", "jwt_analyzer",
                "dom_xss", "file_upload",
                "nuclei", "nikto",
                # Previously missing — findings from these
                # tools were silently dropped:
                "cors", "clickjacking", "host_header",
                "xxe", "deserialization", "rate_limit",
                "mass_assignment", "cve_scan", "vuln_db",
                "crlf", "xpath", "ldap",
                "prototype_pollution", "graphql",
                "secrets", "sast", "bola", "workflow_bola",
            ):
                if isinstance(result, dict):
                    self.state.add_security_result(
                        result
                    )
                    self._process_generic_result(
                        tool_name,
                        result
                    )

            # Save state to run directory after every step
            if self._run_dir:
                self._save_state()

            # =================================================
            # COMPACT RESULT OUTPUT
            # =================================================

            print(
                "[*] Result:"
            )

            self._print_compact_result(
                tool_name,
                result
            )

            # =================================================
            # COMPACT ATTACK SURFACE
            # =================================================

            surface = (
                self.state.attack_surface.summary()
            )

            print(
                "\n[*] Attack Surface:"
            )

            print({
                "pages": len(
                    surface.get(
                        "pages",
                        []
                    )
                ),

                "endpoints": len(
                    surface.get(
                        "endpoints",
                        []
                    )
                ),

                "parameters": surface.get(
                    "parameters",
                    []
                ),

                "javascript": len(
                    surface.get(
                        "javascript",
                        []
                    )
                ),

                "api_endpoints": len(
                    surface.get(
                        "api_endpoints",
                        []
                    )
                ),

                "network_requests": len(
                    surface.get(
                        "network_requests",
                        []
                    )
                ),

                "api_inventory": len(
                    surface.get(
                        "api_inventory",
                        []
                    )
                ),

                "javascript_sources": len(
                    surface.get(
                        "javascript_sources",
                        {}
                    )
                )
            })

            # =================================================
            # FINDINGS
            # =================================================

            print(
                "\n[*] Findings:"
            )

            print(
                self.state.finding_count()
            )

            print(
                "\n" + "=" * 60
            )

        # =====================================================
        # FINISH
        # =====================================================

        print(
            "\n[*] Agent finished."
        )

        print(
            f"[*] Total findings: "
            f"{self.state.finding_count()}"
        )

        # Coverage summary
        registered = set(
            self.tools.list_tools()
        )
        executed = set(
            a.get("tool")
            for a in self.state.actions
        )
        not_executed = registered - executed
        print(
            f"\n[*] Coverage: "
            f"{len(executed)}/{len(registered)} "
            f"tools executed"
        )
        if not_executed:
            print(
                f"[*] Not executed: "
                f"{sorted(not_executed)}"
            )

        # Planner distribution
        tool_counts = {}
        for a in self.state.actions:
            t = a.get("tool", "?")
            tool_counts[t] = (
                tool_counts.get(t, 0) + 1
            )
        print("\n[*] Tool distribution:")
        for t, c in sorted(
            tool_counts.items(),
            key=lambda x: -x[1]
        ):
            print(f"    {t}: {c}")

        # Reconcile duplicate / corroborating findings across tools BEFORE
        # scoring, so each real issue is a single finding with the combined
        # evidence and a corroboration-boosted confidence (deterministic, offline).
        try:
            from agents.reconciler import Reconciler
            _before = len(self.state.findings)
            self.state.findings = Reconciler().reconcile(self.state.findings)
            if _before != len(self.state.findings):
                print(f"[*] Reconciliation: merged {_before} → "
                      f"{len(self.state.findings)} finding(s) (cross-tool dedup)")
        except Exception as _rexc:
            print(f"[!] Reconciliation skipped: {_rexc}")

        # Independent re-test verification (FindingVerifier): each finding is
        # re-tested with bounded, scope-guarded confirmation requests before
        # scoring. Verdicts downgrade false positives BEFORE they reach the
        # report — the single biggest accuracy control in the pipeline.
        # Previously this layer existed (agents/verifier.py) but was never
        # wired into the scan path.
        try:
            from agents.verifier import FindingVerifier
            _verifier = FindingVerifier(
                self.scope,
                tool_registry=self.tools,
                llm_provider=self.llm_provider,
            )
            _v_confirmed = _v_fp = 0
            for _f in self.state.findings:
                # Already proven by tool evidence — the PoC tier handles these.
                if getattr(_f, "status", "") == "exploited":
                    continue
                _vr = await _verifier.verify(_f)
                _verdict = _vr.get("verdict")
                _f.verification_detail = _vr.get("detail", "")
                if _verdict == "confirmed":
                    _f.verification = "confirmed"
                    _f.confidence = "high"
                    _v_confirmed += 1
                elif _verdict == "unconfirmed":
                    # Re-test did not reproduce the condition — likely a
                    # false positive. Keep it visible but clearly downgraded.
                    _f.verification = "unconfirmed"
                    _f.confidence = "low"
                    _v_fp += 1
                elif getattr(_f, "verification", "unverified") == "unverified":
                    _f.verification = "suspected"
            if self.state.findings:
                print(f"[*] Verification pass: {_v_confirmed} re-test confirmed, "
                      f"{_v_fp} unconfirmed (likely false positives), "
                      f"{len(self.state.findings) - _v_confirmed - _v_fp} inconclusive")
        except Exception as _vexc:
            print(f"[!] Verification pass skipped: {_vexc}")

        # PoC validation tier (Shannon-style "No Exploit, No Report"): classify
        # each finding into exploited / validated / suspected from the evidence
        # already captured. Deterministic, launches no new attacks. Done here so
        # every downstream artifact (state.json, reports, dashboard) is consistent.
        try:
            from agents.poc_validator import PoCValidator
            n_exploited = PoCValidator().validate(self.state.findings)
            if self.state.findings:
                print(f"[*] PoC validation: {n_exploited} of "
                      f"{len(self.state.findings)} finding(s) demonstrated impact "
                      f"(status=exploited); rest validated/suspected")
        except Exception as _pexc:
            print(f"[!] PoC validation skipped: {_pexc}")

        # Active PoC-chaining: for tool-confirmed-but-unproven findings in SAFE
        # read-only categories (open_redirect/lfi/crlf), send ONE bounded,
        # scope-guarded confirmation request and promote to 'exploited' on live
        # proof. Also attaches a reproducible curl PoC to every finding.
        try:
            from agents.exploiter import Exploiter
            n_chained = await Exploiter(self.scope).chain(self.state.findings)
            if n_chained:
                print(f"[*] Exploitation: {n_chained} finding(s) confirmed live "
                      f"(promoted to status=exploited with a reproducible PoC)")
        except Exception as _exexc:
            print(f"[!] Exploitation chaining skipped: {_exexc}")

        # Build the prioritised exploitation queue from the scored findings
        # (exploited → validated → suspected, then severity/confidence).
        try:
            from agents.reconciler import Reconciler
            self.state.exploitation_queue = Reconciler().build_queue(self.state.findings)
            _top = self.state.exploitation_queue[:3]
            if _top:
                print("[*] Exploitation queue (top priorities):")
                for _it in _top:
                    print(f"    #{_it['rank']} [{_it['status']}/{_it['severity']}] "
                          f"{_it['title']} — {_it['reason']}")
        except Exception as _qexc:
            print(f"[!] Queue build skipped: {_qexc}")

        # Per-endpoint coverage ledger — honest accountability for what was
        # tested, confirmed, inconclusive, or left untested (and why).
        try:
            from agents.coverage_ledger import build_ledger, render_ledger
            self.state.coverage_ledger = build_ledger(self.state, self.scope)
            _cs = self.state.coverage_ledger["summary"]
            print(f"[*] Coverage ledger: {_cs['endpoints_total']} endpoint(s) — "
                  f"{_cs['confirmed']} confirmed, {_cs['inconclusive']} inconclusive, "
                  f"{_cs['tested']} tested-clean, {_cs['untested']} untested "
                  f"({_cs['coverage_pct']}% exercised)")
            if _cs["untested"]:
                print(render_ledger(self.state.coverage_ledger, limit_untested=5))
        except Exception as _lexc:
            print(f"[!] Coverage ledger skipped: {_lexc}")

        # Save state to run directory
        if self._run_dir:
            self._save_state()
            try:
                from core.checkpoint import save_checkpoint
                save_checkpoint(self.state, self._run_dir, self.scope,
                                status="complete", step=self._max_steps)
            except Exception:
                pass

        return self.state

    # =========================================================
    # STATE PERSISTENCE
    # =========================================================

    def _note_tool_failure(self, tool_name, arguments, error_desc, action):
        """Record a crashed/timed-out tool call so the planner's guards can
        see it. Without this the exception path skips add_action/mark_attempted,
        leaving the call invisible to the loop-breaker and monotonic guard — so
        a tool that always raises (e.g. missing required args) gets re-selected
        forever and burns the whole step budget."""

        # Record the call so _is_attempted() and the loop-breaker treat this
        # (tool,url,param,method) as already-tried and won't re-pick it.
        try:
            self.state.add_action({
                "tool": tool_name,
                "arguments": arguments,
                "reason": (action or {}).get("reason", "") + " [FAILED]",
            })
            self.state.mark_attempted(
                tool=tool_name,
                url=arguments.get("url", self.target),
                parameter=arguments.get("parameter", "-"),
                method=arguments.get("method", "GET"),
                phase="tool_error",
            )
        except Exception:
            pass

        # After repeated failures, mark the tool stuck so the fallback pipeline
        # and the LLM path both stop offering it (it crashes on every arg set,
        # not just this URL, so per-arg dedup alone is not enough).
        self._tool_error_counts[tool_name] = (
            self._tool_error_counts.get(tool_name, 0) + 1
        )
        if (self._tool_error_counts[tool_name]
                >= self._TOOL_ERROR_STUCK_THRESHOLD):
            try:
                self.planner._stuck_tools.add(tool_name)
                print(
                    f"[!] '{tool_name}' failed "
                    f"{self._tool_error_counts[tool_name]}x — marking stuck; "
                    f"planner will stop selecting it."
                )
            except Exception:
                pass

    def _save_state(self):
        """Save scan state to run directory."""

        try:
            state_data = self.state.summary()
            state_path = os.path.join(
                self._run_dir,
                "state.json"
            )
            with open(state_path, "w") as f:
                json.dump(
                    state_data,
                    f,
                    indent=2,
                    default=str
                )
        except Exception as exc:
            print(
                f"[!] State save error: {exc}"
            )

    # =========================================================
    # LOCAL DEEP-LEARNING CORROBORATION
    # =========================================================

    def _dl_classify(self, result):
        """Run the local from-scratch DL classifier (char-CNN, falls back to
        sklearn) on a representative attack string from a tool result. Offline,
        no LLM. Returns {category, confidence, engine} or None."""
        try:
            from ml.classifier import classify, is_available
            if not is_available():
                return None
        except Exception:
            return None

        text = result.get("payload")
        if not text:
            ev = result.get("evidence")
            if isinstance(ev, list) and ev:
                e0 = ev[0]
                if isinstance(e0, dict):
                    text = e0.get("payload") or e0.get("signature") or e0.get("snippet")
                elif isinstance(e0, str):
                    text = e0
        if not text:
            tests = result.get("tests") or result.get("canary_tests") or result.get("boolean_tests")
            if isinstance(tests, list) and tests and isinstance(tests[0], dict):
                text = tests[0].get("payload") or tests[0].get("canary")
        if not text:
            text = result.get("parameter")
        if not text:
            return None
        try:
            r = classify(str(text))
            return r if r.get("category") else None
        except Exception:
            return None

    # =========================================================
    # GENERIC VULNERABILITY RESULT PROCESSING
    # =========================================================

    def _process_generic_result(
        self,
        tool_name,
        result
    ):
        """Process results from vulnerability tools
        and create findings for candidates."""

        if not isinstance(result, dict):
            return

        candidate = result.get(
            "candidate", False
        )
        validated = result.get(
            "validated", False
        )

        if not candidate and not validated:
            # Check for tool-specific signals
            if tool_name == "headers":
                missing = result.get(
                    "missing_headers", []
                )
                # Only report genuinely important missing headers
                # (high/medium severity). Low/info headers like
                # Permissions-Policy or X-XSS-Protection missing
                # on their own are not actionable findings.
                important_missing = [
                    h for h in missing
                    if isinstance(h, dict)
                    and h.get("severity") in ("high", "medium")
                ]
                if important_missing:
                    # Dedupe: one "Missing security headers" finding per host.
                    # A site serves the same headers on every path, so a row per
                    # endpoint is noise (inflated findings on SPA/catch-all paths).
                    from urllib.parse import urlparse as _up
                    _host = (_up(result.get("url", self.target)).hostname or "")
                    if any(getattr(f, "category", "") == "headers"
                           and (_up(getattr(f, "url", "") or "").hostname or "") == _host
                           for f in self.state.findings):
                        return
                    # Severity = worst missing header
                    worst = "medium"
                    if any(h.get("severity") == "high" for h in important_missing):
                        worst = "high"
                    finding = Finding(
                        title=(
                            "Missing security headers"
                        ),
                        category="headers",
                        severity=worst,
                        confidence="high",
                        url=result.get(
                            "url", self.target
                        ),
                        description=(
                            f"Missing headers: "
                            f"{', '.join(h.get('header', h) if isinstance(h, dict) else str(h) for h in important_missing[:5])}"
                        ),
                        remediation=(
                            "Add appropriate security "
                            "headers to all responses."
                        )
                    )
                    self.state.add_finding(finding)
            return

        # Special handler for multi-finding tools: Nikto and Nuclei
        if tool_name == "nikto":
            for nf in result.get("findings", []):
                sev = nf.get("severity", "info")
                if sev in ("medium", "high", "critical"):
                    finding = Finding(
                        title=f"Nikto: {nf.get('description', 'Server Misconfiguration')[:80]}",
                        category="nikto",
                        severity=sev,
                        confidence="high" if sev in ("high", "critical") else "medium",
                        url=nf.get("uri", result.get("url", self.target)),
                        description=nf.get("description", ""),
                        remediation="Review web server configuration and apply recommended hardening.",
                        evidence=[{"type": "nikto", "details": nf}],
                    )
                    self.state.add_finding(finding)
            return

        if tool_name == "nuclei":
            for nf in result.get("findings", []):
                finding = Finding(
                    title=f"Nuclei: {nf.get('template_id', 'Vulnerability')}",
                    category="nuclei",
                    severity=nf.get("severity", "medium"),
                    confidence="high",
                    url=nf.get("matched_at", result.get("url", self.target)),
                    description=nf.get("description", "") or str(nf.get("template_id", "")),
                    remediation="Apply vendor patch or mitigate template-identified vulnerability.",
                    evidence=[{"type": "nuclei", "details": nf}],
                )
                self.state.add_finding(finding)
            return

        # Multi-finding handler: known-CVE scanners (native vuln_db + nuclei cve feed)
        if tool_name in ("vuln_db", "cve_scan"):
            for cve in result.get("cve_findings", []):
                cve_id = cve.get("cve_id", "CVE")
                sev = str(cve.get("severity", "high")).lower()
                if sev not in ("critical", "high", "medium", "low", "info"):
                    sev = "high"
                validated = bool(cve.get("validated"))
                detection = cve.get("detection", "")
                conf = cve.get("confidence") or ("high" if validated else "medium")
                qualifier = "" if validated else " (potential — "
                if not validated:
                    qualifier += ("version in affected range"
                                  if detection == "version"
                                  else "surface exposure") + ")"
                title = f"{cve_id} — {cve.get('name', '')}".strip(" —") + qualifier
                finding = Finding(
                    title=title,
                    category="cve",
                    severity=sev,
                    confidence=conf,
                    url=cve.get("matched_at") or result.get("url", self.target),
                    parameter=cve_id,  # keep each CVE distinct through dedup
                    description=(cve.get("description") or cve.get("name") or cve_id),
                    remediation="Patch or upgrade the affected component to a fixed version.",
                    evidence=[{"type": "known_cve", "details": cve}],
                )
                refs = cve.get("reference") or []
                finding.poc = (refs[0] if isinstance(refs, list) and refs
                               else cve.get("matched_at", self.target))
                self.state.add_finding(finding)
            return

        # Create finding for validated candidates
        severity_map = {
            "sqli": "high",
            "blind_sqli": "high",
            "nosqli": "high",
            "cmdi": "critical",
            "ssrf": "high",
            "ssti": "critical",
            "lfi": "high",
            "idor": "high",
            "csrf": "medium",
            "auth": "high",
            "http_smuggling": "critical",
            "business_logic": "high",
            "jwt": "critical",
            "dom_xss": "high",
            "file_upload": "high",
            # Previously missing tools:
            "cors": "high",
            "clickjacking": "medium",
            "host_header": "medium",
            "xxe": "critical",
            "deserialization": "critical",
            "rate_limit": "medium",
            "mass_assignment": "high",
            "crlf": "medium",
            "xpath": "high",
            "ldap": "high",
            "prototype_pollution": "high",
            "graphql": "medium",
            "secrets": "critical",
            "sast": "high",
            "bola": "high",
            "workflow_bola": "high",
        }

        title_map = {
            "sqli": "SQL Injection detected",
            "blind_sqli": "Blind SQL Injection detected",
            "nosqli": "NoSQL Injection detected",
            "cmdi": "Command Injection detected",
            "ssrf": "Server-Side Request Forgery",
            "ssti": "Template Injection detected",
            "lfi": "Local File Inclusion detected",
            "idor": "Insecure Direct Object Reference",
            "csrf": "Cross-Site Request Forgery",
            "auth": "Authentication vulnerability",
            "http_smuggling": "HTTP Request Smuggling",
            "business_logic": "Business Logic Flaw",
            "jwt": "JWT Security Weakness",
            "dom_xss": "DOM-Based XSS Risk",
            "file_upload": "File Upload Vulnerability",
            # Previously missing tools:
            "cors": "CORS Misconfiguration",
            "clickjacking": "Clickjacking Vulnerability",
            "host_header": "Host Header Injection",
            "xxe": "XML External Entity Injection",
            "deserialization": "Insecure Deserialization",
            "rate_limit": "Missing Rate Limiting",
            "mass_assignment": "Mass Assignment Vulnerability",
            "crlf": "CRLF Injection",
            "xpath": "XPath Injection",
            "ldap": "LDAP Injection",
            "prototype_pollution": "Prototype Pollution",
            "graphql": "GraphQL Security Issue",
            "secrets": "Exposed Secrets/Credentials",
            "sast": "Static Analysis Finding",
            "bola": "Broken Object Level Authorization (BOLA/IDOR)",
            "workflow_bola": "Broken Object Level Authorization (workflow / create→read)",
        }

        # Evidence-based verification status: a tool that reports validated=True
        # has reproducible proof (confirmed); a candidate-only signal is
        # suspected and needs manual confirmation. Pull any request/response
        # evidence the tool captured so the finding is reproducible.
        _ev = result.get("evidence") if isinstance(result.get("evidence"), dict) else {}
        finding = Finding(
            title=title_map.get(
                tool_name,
                f"{tool_name} finding"
            ),
            category=tool_name,
            severity=severity_map.get(
                tool_name, "medium"
            ),
            confidence=(
                "high" if validated
                else "medium"
            ),
            verification=("confirmed" if validated else "suspected"),
            url=result.get(
                "url", self.target
            ),
            parameter=result.get(
                "parameter"
            ),
            description=result.get(
                "reason",
                f"{tool_name} candidate detected"
            ),
            request_data=(_ev.get("request") or ""),
            response_data=(_ev.get("response_snippet") or ""),
            evidence=[
                {
                    "type": tool_name,
                    "details": {
                        k: v
                        for k, v in result.items()
                        if k in (
                            "technique",
                            "payload",
                            "evidence",
                            "database_type",
                            "engine",
                            "forms",
                            "missing_headers",
                            "findings",
                            "flows",
                            "token_header",
                            "token_payload",
                            "tested_endpoints",
                            "disclosures",
                            "sqlmap",
                            "whitewidow",
                            "path_idor",
                            "list_exposure",
                            "api_exposures",
                        )
                    }
                }
            ]
        )

        # Local deep-learning corroboration (char-CNN, offline).
        dl = self._dl_classify(result)
        if dl and dl.get("category"):
            finding.evidence.append({
                "type": "dl_model",
                "engine": dl.get("engine", "ml"),
                "predicted_category": dl["category"],
                "confidence": dl["confidence"],
            })

        self.state.add_finding(finding)

        print(
            f"[!] Finding created: "
            f"{finding.title}"
        )
        if dl and dl.get("category"):
            agree = "✓ matches tool" if dl["category"] == tool_name else "≈ differs"
            print(
                f"[*] DL model ({dl.get('engine', 'ml')}): payload classified as "
                f"'{dl['category']}' (conf {dl['confidence']}) — {agree}"
            )

        # ── Auth Token Extraction ──
        # When SQLi detects an auth bypass with a token,
        # inject it into scope so all tools switch to
        # authenticated scanning automatically.
        if (
            tool_name == "sqli"
            and result.get("database_type")
            == "Auth_Bypass"
        ):
            auth_token = result.get("auth_token")
            if auth_token:
                # Propagate the extracted token to every tool's scope so the
                # whole registry switches to authenticated scanning. Tools
                # normally share one scope object, but we set it on each one
                # we find rather than breaking after the first — if any tool
                # ever carries its own scope, it must not be silently skipped.
                updated = 0
                for t_name in self.tools.list_tools():
                    tool_obj = self.tools.get(t_name)
                    scope = getattr(tool_obj, "scope", None)
                    if scope is not None:
                        scope.cookie = f"Bearer {auth_token}"
                        scope.auth_header_name = "Authorization"
                        updated += 1
                print(
                    f"[!] Auth bypass detected! "
                    f"Token extracted, switching to "
                    f"authenticated scanning ({updated} tool scopes updated)"
                )

    # =========================================================
    # COMPACT ARGUMENT DISPLAY
    # =========================================================

    def _safe_arguments(
        self,
        arguments
    ):

        if not isinstance(
            arguments,
            dict
        ):
            return arguments

        safe = {}

        for key, value in arguments.items():

            # Never dump complete JS source
            if key == "javascript_sources":

                if isinstance(
                    value,
                    (list, tuple)
                ):
                    safe[key] = (
                        f"<{len(value)} JS sources>"
                    )

                elif isinstance(
                    value,
                    dict
                ):
                    safe[key] = (
                        f"<{len(value)} JS sources>"
                    )

                else:
                    safe[key] = "<JS sources>"

                continue

            safe[key] = value

        return safe

    # =========================================================
    # COMPACT RESULT DISPLAY
    # =========================================================

    def _print_compact_result(
        self,
        tool_name,
        result
    ):

        if not isinstance(
            result,
            dict
        ):

            print(result)

            return

        # -----------------------------------------------------
        # CRAWLER
        # -----------------------------------------------------

        if tool_name == "crawl":

            print({
                "success": result.get(
                    "success"
                ),

                "pages_crawled": result.get(
                    "pages_crawled",
                    0
                ),

                "endpoints": len(
                    result.get(
                        "endpoints",
                        []
                    )
                ),

                "parameters": len(
                    result.get(
                        "parameters",
                        []
                    )
                ),

                "javascript": len(
                    result.get(
                        "javascript",
                        []
                    )
                ),

                "api_endpoints": len(
                    result.get(
                        "api_endpoints",
                        []
                    )
                ),

                "javascript_sources": len(
                    result.get(
                        "javascript_sources",
                        {}
                    )
                )
            })

            return

        # -----------------------------------------------------
        # BROWSER
        # -----------------------------------------------------

        if tool_name == "browser":

            print({
                "success": result.get(
                    "success"
                ),

                "url": result.get(
                    "url"
                ),

                "title": result.get(
                    "title"
                ),

                "links_found": len(
                    result.get(
                        "links",
                        []
                    )
                ),

                "network_requests": len(
                    result.get(
                        "network_requests",
                        []
                    )
                ),

                "api_endpoints": len(
                    result.get(
                        "api_inventory",
                        []
                    )
                ),

                "javascript_sources": len(
                    result.get(
                        "javascript_sources",
                        {}
                    )
                )
            })

            return

        # -----------------------------------------------------
        # HTTP
        # -----------------------------------------------------

        if tool_name == "http_request":

            print({
                "success": result.get(
                    "success"
                ),

                "url": result.get(
                    "url"
                ),

                "method": result.get(
                    "method"
                ),

                "status_code": result.get(
                    "status_code"
                ),

                "content_type": result.get(
                    "content_type"
                ),

                "content_length": result.get(
                    "content_length"
                )
            })

            return

        # -----------------------------------------------------
        # ANALYZE
        # -----------------------------------------------------

        if tool_name == "analyze":

            print({
                "success": result.get(
                    "success"
                ),

                "url": result.get(
                    "url"
                ),

                "status_code": result.get(
                    "status_code"
                ),

                "urls_found": len(
                    result.get(
                        "urls",
                        []
                    )
                ),

                "api_endpoints": len(
                    result.get(
                        "api_endpoints",
                        []
                    )
                ),

                "patterns": result.get(
                    "interesting_patterns",
                    []
                )
            })

            return

        # -----------------------------------------------------
        # XSS
        # -----------------------------------------------------

        if tool_name == "xss":

            reflection = result.get(
                "reflection",
                {}
            )

            dom = result.get(
                "dom",
                {}
            )

            print({
                "success": result.get(
                    "success"
                ),

                "candidate": result.get(
                    "candidate"
                ),

                "validated": result.get(
                    "validated"
                ),

                "parameter": result.get(
                    "parameter"
                ),

                "reflected": reflection.get(
                    "any_reflected"
                ),

                "dom_candidate": dom.get(
                    "candidate"
                ),

                "reason": result.get(
                    "reason"
                )
            })

            return

        # -----------------------------------------------------
        # VALIDATOR
        # -----------------------------------------------------

        if tool_name == "validate":

            print({
                "success": result.get(
                    "success"
                ),

                "type": result.get(
                    "type"
                ),

                "summary": result.get(
                    "summary"
                ),

                "candidate": result.get(
                    "candidate"
                )
            })

            return

        # -----------------------------------------------------
        # FALLBACK
        # -----------------------------------------------------

        compact = dict(result)

        # Remove huge fields
        compact.pop(
            "body_preview",
            None
        )

        compact.pop(
            "network_requests",
            None
        )

        compact.pop(
            "javascript_sources",
            None
        )

        compact.pop(
            "api_inventory",
            None
        )

        print(compact)

    # =========================================================
    # XSS RESULT PROCESSING
    # =========================================================

    def _process_xss_result(
        self,
        result
    ):

        if not isinstance(
            result,
            dict
        ):
            return

        if not result.get(
            "candidate"
        ):
            return

        result.get(
            "validated",
            False
        )

        url = result.get(
            "url",
            ""
        )

        parameter = result.get(
            "parameter"
        )

        evidence_data = result.get(
            "evidence",
            {}
        )

        # -----------------------------------------------------
        # Evidence-based gating (reduces false positives)
        #
        # Reflection ALONE is NOT proof of XSS. We only raise a finding when
        # there is a browser-executable signal:
        #   * payload_validated → the tool reflected a real payload unencoded in
        #     an HTML parsing context  ⇒ CONFIRMED.
        #   * canary reflected into a <script> block or an on* event handler
        #     ⇒ SUSPECTED (interesting context, but not a working payload).
        # Plain html_text / html_attribute / json_value reflection of a marker
        # is dropped — that was the previous false-positive source.
        # -----------------------------------------------------

        reflection = result.get("reflection", {})
        payload_validated = evidence_data.get("payload_validated", False)
        script_ctx = reflection.get("script_context", False)
        event_ctx = reflection.get("event_handler", False)
        executable_context = script_ctx or event_ctx

        if payload_validated:
            verification = "confirmed"
            confidence = "high"
            severity = "high" if script_ctx else "medium"
            title = "Reflected XSS (validated payload)"
            description = (
                "A crafted XSS payload reflected unencoded in a browser-"
                "executable HTML context, confirming the parameter is injectable."
            )
        elif executable_context:
            verification = "suspected"
            confidence = "medium"
            severity = "medium"
            where = "a <script> block" if script_ctx else "an event handler"
            title = "Suspected reflected XSS (executable context)"
            description = (
                f"The input marker reflected inside {where}. No working payload "
                "was confirmed; manual verification is required."
            )
        else:
            print(
                "[*] XSS candidate rejected: reflection without an executable "
                "context is not evidence of XSS (likely a benign echo)."
            )
            return

        successful_payload = evidence_data.get("successful_payload")
        req_data = evidence_data.get("request") or ""
        resp_data = evidence_data.get("response_snippet") or ""

        repro = []
        if req_data:
            repro.append(f"Send: {req_data}")
            repro.append(
                "Observe the payload reflected unencoded in the HTML response "
                "(see response evidence); load the URL in a browser to execute."
            )

        finding = Finding(
            title=title,
            category="xss",
            severity=severity,
            confidence=confidence,
            verification=verification,
            url=url,
            parameter=parameter,
            description=description,
            request_data=req_data,
            response_data=resp_data,
            reproduction_steps=repro,
            evidence=[
                {
                    "type": "xss_validation",
                    "url": url,
                    "parameter": parameter,
                    "verification": verification,
                    "successful_payload": successful_payload,
                    "executable_context": {
                        "script_context": script_ctx,
                        "event_handler": event_ctx,
                    },
                    "request": req_data,
                    "response_snippet": resp_data,
                    "details": evidence_data,
                }
            ],
            remediation=(
                "Apply context-aware output encoding (HTML-entity-encode in HTML "
                "text, attribute-encode in attributes) and validate/sanitize "
                "untrusted input. Add a Content-Security-Policy as defense in depth."
            ),
        )

        self.state.add_finding(finding)

        print(f"[!] Finding created: {title} [{verification}]")
