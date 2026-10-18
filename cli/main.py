import sys
import os
import time
import asyncio
from urllib.parse import urlparse

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from config.settings import CybrientConfig

console = Console()


@click.group()
@click.version_option(version="1.0.0")
def cli():
    """Cybrient — Autonomous AI Penetration Testing Agent"""
    pass


# =============================================================
# SCAN COMMAND
# =============================================================

@cli.command()
@click.option(
    "--target", "-t",
    multiple=True,
    help="Target URL, directory, or repo (repeatable)"
)
@click.option(
    "--target-list",
    type=click.Path(exists=True),
    help="File with one target per line"
)
@click.option(
    "--instruction",
    default=None,
    help="Natural language scan instructions"
)
@click.option(
    "--instruction-file",
    type=click.Path(exists=True),
    default=None,
    help="Markdown file with scan instructions"
)
@click.option(
    "--scan-mode", "-m",
    type=click.Choice(
        ["quick", "standard", "deep"],
        case_sensitive=False
    ),
    default="standard",
    help="Scan depth"
)
@click.option(
    "--scope-mode",
    type=click.Choice(
        ["auto", "diff", "full"],
        case_sensitive=False
    ),
    default="auto",
    help="Scope narrowing mode"
)
@click.option(
    "--diff-base",
    default=None,
    help="Git base branch for diff scope"
)
@click.option(
    "--non-interactive", "-n",
    is_flag=True,
    help="Headless mode for CI/CD"
)
@click.option(
    "--fail-on",
    type=click.Choice(["any", "exploited", "none"], case_sensitive=False),
    default="any",
    help="CI exit-code policy (with -n): 'any' = exit 2 on any finding "
         "(default); 'exploited' = exit 2 only when a finding has a demonstrated "
         "PoC (status=exploited); 'none' = always exit 0 (report only).",
)
@click.option(
    "--report",
    type=click.Choice(
        ["json", "html", "md", "pdf", "sarif", "junit"],
        case_sensitive=False
    ),
    default=None,
    help="Generate report in format"
)
@click.option(
    "--max-steps",
    type=int,
    default=None,
    help="Maximum agent steps"
)
@click.option(
    "--max-budget",
    type=float,
    default=None,
    help="Maximum LLM spending budget"
)
@click.option(
    "--cookie", "-c",
    default=None,
    help="Custom HTTP Cookie string for authenticated scanning (e.g. PHPSESSID=123; security=low)"
)
@click.option(
    "--login-url",
    "login_url",
    default=None,
    help="Active login: POST credentials to this endpoint, capture the live "
         "session (Set-Cookie or bearer token), verify it, and scan behind the "
         "login wall. Credentials come from --login-user + an interactive "
         "password prompt (or the CYBRIENT_AUTH_PASS env var), never argv."
)
@click.option(
    "--login-user",
    "login_user",
    default=None,
    envvar="CYBRIENT_AUTH_USER",
    help="Username/email for --login-url (or set CYBRIENT_AUTH_USER)."
)
@click.option(
    "--login-pass",
    "login_pass",
    default=None,
    envvar="CYBRIENT_AUTH_PASS",
    help="Password for --login-url. Prefer the interactive prompt or "
         "CYBRIENT_AUTH_PASS env var — passing it here exposes it in the "
         "process list."
)
@click.option(
    "--login-format",
    "login_format",
    type=click.Choice(["json", "form"]),
    default="json",
    show_default=True,
    help="Request body encoding for --login-url (json API vs HTML form POST)."
)
@click.option(
    "--login-user-field",
    "login_user_field",
    default=None,
    help="Body field name for the username (default: 'email'; WebGoat/forms "
         "usually need 'username')."
)
@click.option(
    "--login-pass-field",
    "login_pass_field",
    default=None,
    help="Body field name for the password (default: 'password')."
)
@click.option(
    "--login-verify-url",
    "login_verify_url",
    default=None,
    help="Authenticated URL used to confirm the captured session really works "
         "(a failure downgrades to an unauthenticated scan instead of firing "
         "a dead session)."
)
@click.option(
    "--login-otp-secret",
    "login_otp_secret",
    default=None,
    envvar="CYBRIENT_AUTH_OTP_SECRET",
    help="Base32 TOTP seed for 2FA logins (RFC-6238, computed in-process). "
         "Prefer CYBRIENT_AUTH_OTP_SECRET over argv."
)
@click.option(
    "--login-otp-field",
    "login_otp_field",
    default="totpToken",
    show_default=True,
    help="Body field name carrying the OTP code (only used with "
         "--login-otp-secret)."
)
@click.option(
    "--model", "-l",
    default=None,
    help="LLM model (e.g. ollama/qwen2.5:7b, gemini/gemini-2.0-flash)"
)
@click.option(
    "--api-key", "-k",
    default=None,
    help="LLM API key (e.g. for Grok, OpenAI, Gemini)"
)
@click.option(
    "--api-base",
    default=None,
    help="Custom API base URL (e.g. http://localhost:11434 for Ollama)"
)
@click.option(
    "--run-name",
    default=None,
    help="Named workspace for this scan (default: timestamp). Reuse the same "
         "name with --resume to continue a dead scan."
)
@click.option(
    "--resume",
    "resume",
    is_flag=True,
    default=False,
    help="Resume a prior scan from its --run-name workspace checkpoint: skip "
         "already-attempted tasks and carry forward prior findings."
)
@click.option(
    "--import-spec",
    "import_spec_source",
    default=None,
    help="Seed the attack surface from an OpenAPI/Swagger/Postman spec "
         "(local .json/.yaml path or http(s) URL)"
)
@click.option(
    "--code",
    "code_path",
    default=None,
    help="Run static analysis (SAST) on a local source directory or file; "
         "findings are merged into the same report"
)
@click.option(
    "--evasion",
    is_flag=True,
    default=False,
    help="Expand each injection payload into WAF-bypass variants "
         "(case/comment/encoding tamper transforms). More requests per test."
)
@click.option(
    "--dry-run",
    "dry_run",
    is_flag=True,
    default=False,
    help="Recon only (crawl + ffuf), then print the context-aware per-endpoint "
         "test plan and exit WITHOUT sending any attack requests."
)
@click.option(
    "--no-memory",
    "no_memory",
    is_flag=True,
    default=False,
    help="Disable persistent per-target memory for this scan (do not read "
         "learned priors or write outcomes)."
)
@click.option(
    "--workflow-optin",
    "workflow_optin",
    is_flag=True,
    default=False,
    help="Opt in to multi-step, STATE-CHANGING workflow tests (e.g. create an "
         "object as identity A then read it as identity B for BOLA). Requires "
         "two authorized identities (CYBRIENT_ID1_*/ID2_*). Off by default."
)
@click.option(
    "--request-budget",
    "request_budget",
    type=int,
    default=None,
    help="Safety: hard cap on the TOTAL number of network requests (incl. "
         "redirects) across the whole scan. Enforced at the network boundary; "
         "once hit, the scan winds down. Unlimited by default."
)
@click.option(
    "--max-duration",
    "max_duration",
    type=int,
    default=None,
    help="Safety: wall-clock deadline in SECONDS; after it, every further "
         "network request is refused and the scan winds down. Off by default."
)
@click.option(
    "--rate",
    "rate",
    type=float,
    default=None,
    help="Safety: global rate limit in requests/second across the whole scan "
         "(e.g. 5 = at most 5 req/s). Off (full speed) by default."
)
@click.option(
    "--oast-url",
    "oast_url",
    default=None,
    help="OAST collaborator base URL for out-of-band confirmation of BLIND "
         "SSRF/RCE/XXE (e.g. http://collab.example:8081). The target must be "
         "able to reach it. Also read from CYBRIENT_OAST_URL. Run one with "
         "`cybrient oast-server`."
)
def scan(
    target, target_list, instruction,
    instruction_file, scan_mode, scope_mode,
    diff_base, non_interactive, fail_on, report,
    max_steps, max_budget, cookie,
    login_url, login_user, login_pass, login_format, login_user_field,
    login_pass_field, login_verify_url, login_otp_secret, login_otp_field,
    model, api_key, api_base, run_name,
    import_spec_source, code_path, evasion, dry_run, no_memory, workflow_optin,
    request_budget, max_duration, rate, oast_url, resume
):
    """Run a security scan against targets."""

    # ---------------------------------------------------------
    # COLLECT TARGETS
    # ---------------------------------------------------------

    targets = list(target)

    if target_list:
        with open(target_list) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)

    if not targets:
        console.print(
            "[red]Error:[/red] "
            "No targets specified. "
            "Use --target or --target-list"
        )
        sys.exit(2)

    # Normalize targets to ensure proper URL format (http/https)
    normalized_targets = []
    for t in targets:
        t = t.strip()
        if not t.startswith("http://") and not t.startswith("https://"):
            t = f"https://{t}"
        normalized_targets.append(t)
    targets = normalized_targets

    # ---------------------------------------------------------
    # CONFIG
    # ---------------------------------------------------------

    # =========================================================================
    # [FUTURE API KEY CONFIGURATION]
    # Uncomment and paste your API key below when you want to use a cloud LLM:
    # =========================================================================
    # # For Grok (xAI):
    # os.environ["GROK_API_KEY"] = "xai-your-grok-api-key-here"
    # os.environ["CYBRIENT_LLM"] = "xai/grok-2-latest"
    #
    # # For OpenAI:
    # os.environ["OPENAI_API_KEY"] = "sk-your-openai-api-key-here"
    # os.environ["CYBRIENT_LLM"] = "openai/gpt-4o"
    #
    # # For Google Gemini:
    # os.environ["GEMINI_API_KEY"] = "your-gemini-api-key-here"
    # os.environ["CYBRIENT_LLM"] = "gemini/gemini-2.0-flash"
    #
    # # For Anthropic (Claude):
    # os.environ["ANTHROPIC_API_KEY"] = "your-anthropic-api-key-here"
    # os.environ["CYBRIENT_LLM"] = "anthropic/claude-3-5-sonnet-20241022"
    # =========================================================================

    config = CybrientConfig.from_env()
    config.scan_mode = scan_mode

    if api_key:
        config.api_key = api_key
    if model:
        config.llm_model = model
    if api_base:
        config.api_base = api_base
    if max_steps:
        config.max_steps = max_steps
    if max_budget:
        config.max_budget = max_budget

    # ---------------------------------------------------------
    # INSTRUCTIONS
    # ---------------------------------------------------------

    scan_instruction = instruction
    if instruction_file:
        with open(instruction_file) as f:
            scan_instruction = f.read()

    # ---------------------------------------------------------
    # BANNER
    # ---------------------------------------------------------

    console.print(Panel(
        "[bold cyan]CYBRIENT[/bold cyan] "
        "[dim]Autonomous AI Pentesting Agent[/dim]",
        border_style="cyan"
    ))

    console.print(
        f"[cyan]Target(s):[/cyan] "
        f"{', '.join(targets)}"
    )
    console.print(
        f"[cyan]Scan mode:[/cyan] {scan_mode}"
    )
    console.print(
        f"[cyan]LLM:[/cyan] {config.llm_model}"
    )

    if scan_instruction:
        console.print(
            f"[cyan]Instruction:[/cyan] "
            f"{scan_instruction[:100]}..."
        )

    console.print()

    # ---------------------------------------------------------
    # ACTIVE LOGIN (optional)
    # Translate the --login-* flags into the CYBRIENT_AUTH_* env schema that
    # auth.login.establish_all_sessions() (already wired inside _run_scan)
    # consumes. The engine performs the real login, captures + verifies a live
    # session, and materialises it so every tool authenticates. The password is
    # taken from the prompt / env — never read back from argv for logging.
    # ---------------------------------------------------------
    if login_url:
        os.environ["CYBRIENT_AUTH_KIND"] = "login"
        os.environ["CYBRIENT_AUTH_LOGIN_URL"] = login_url
        os.environ["CYBRIENT_AUTH_LOGIN_FORMAT"] = login_format
        if login_user:
            os.environ["CYBRIENT_AUTH_USER"] = login_user
        if login_user_field:
            os.environ["CYBRIENT_AUTH_LOGIN_USER_FIELD"] = login_user_field
        if login_pass_field:
            os.environ["CYBRIENT_AUTH_LOGIN_PASS_FIELD"] = login_pass_field
        if login_verify_url:
            os.environ["CYBRIENT_AUTH_VERIFY_URL"] = login_verify_url

        pw = login_pass or os.environ.get("CYBRIENT_AUTH_PASS", "")
        if not pw and not non_interactive:
            pw = click.prompt(
                "Login password", hide_input=True, default="", show_default=False
            )
        if pw:
            os.environ["CYBRIENT_AUTH_PASS"] = pw
        else:
            console.print(
                "[yellow]Active login:[/yellow] no password supplied — the "
                "login will be skipped (use --login-pass / CYBRIENT_AUTH_PASS "
                "or run interactively). Scan continues unauthenticated."
            )

        if not login_user:
            console.print(
                "[yellow]Active login:[/yellow] --login-user not set "
                "(set it or CYBRIENT_AUTH_USER)."
            )

        if login_otp_secret:
            os.environ["CYBRIENT_AUTH_OTP_PROVIDER"] = "totp"
            os.environ["CYBRIENT_AUTH_OTP_SECRET"] = login_otp_secret
            os.environ["CYBRIENT_AUTH_OTP_FIELD"] = login_otp_field or "totpToken"

        console.print(
            f"[cyan]Active login:[/cyan] will authenticate via {login_url} "
            f"({login_format}) before scanning"
        )
        console.print()

    # ---------------------------------------------------------
    # RUN SCAN
    # ---------------------------------------------------------

    # Use an explicit loop with a short drain step so subprocess transports
    # (nikto/sqlmap/nuclei/ssrfmap) close *before* the loop is torn down —
    # otherwise their __del__ fires on a dead loop and prints a noisy
    # "RuntimeError: Event loop is closed" traceback after the results.
    _loop = asyncio.new_event_loop()
    try:
        asyncio.set_event_loop(_loop)
        _loop.run_until_complete(
            _run_scan(
                targets=targets,
                config=config,
                scan_mode=scan_mode,
                instruction=scan_instruction,
                non_interactive=non_interactive,
                fail_on=fail_on,
                report_format=report,
                cookie=cookie,
                run_name=run_name,
                import_spec_source=import_spec_source,
                code_path=code_path,
                evasion=evasion,
                dry_run=dry_run,
                no_memory=no_memory,
                workflow_optin=workflow_optin,
                request_budget=request_budget,
                max_duration=max_duration,
                rate=rate,
                oast_url=oast_url,
                resume=resume
            )
        )
        # Let pending transport close callbacks run while the loop is alive.
        _loop.run_until_complete(asyncio.sleep(0.1))
        # Force-collect orphaned subprocess transports NOW, while the loop is
        # still alive, so their __del__ -> close() schedules on this live loop
        # (safe) rather than firing later on a closed loop (the noisy error).
        import gc
        gc.collect()
        _loop.run_until_complete(asyncio.sleep(0))
        _loop.run_until_complete(_loop.shutdown_asyncgens())
    finally:
        asyncio.set_event_loop(None)
        _loop.close()


async def _run_scan(
    targets, config, scan_mode,
    instruction, non_interactive, report_format,
    fail_on="any", cookie=None, run_name=None,
    import_spec_source=None, code_path=None, evasion=False, dry_run=False,
    no_memory=False, workflow_optin=False,
    request_budget=None, max_duration=None, rate=None, oast_url=None,
    resume=False
):
    """Execute the penetration test scan."""

    from scope.manager import ScopeManager
    from tools.registry import ToolRegistry
    from agent.agent import PentestAgent

    # ---------------------------------------------------------
    # SCOPE
    # ---------------------------------------------------------

    allowed_hosts = []

    for t in targets:
        t_clean = t.strip()
        if "://" not in t_clean:
            t_clean = "http://" + t_clean
        parsed = urlparse(t_clean)
        host = parsed.hostname
        if host:
            allowed_hosts.append(host)
        else:
            raw_host = t.strip().split("/")[0].split(":")[0]
            if raw_host:
                allowed_hosts.append(raw_host)

    scope = ScopeManager(
        allowed_hosts=allowed_hosts,
        cookie=cookie,
        evasion=evasion,
        scan_mode=scan_mode,
        request_budget=request_budget,
        max_duration=max_duration,
        min_interval=(1.0 / rate) if rate and rate > 0 else 0.0,
    )
    if request_budget or max_duration or (rate and rate > 0):
        console.print(
            f"[green]Safety governor:[/green] "
            f"budget={request_budget or '∞'} req, "
            f"deadline={str(max_duration) + 's' if max_duration else 'none'}, "
            f"rate={str(rate) + ' req/s' if rate else 'full'}"
        )

    # OAST collaborator for out-of-band blind-vuln confirmation (opt-in).
    _oast_url = oast_url or os.environ.get("CYBRIENT_OAST_URL", "")
    if _oast_url:
        from oast import OASTClient
        scope.oast = OASTClient(base_url=_oast_url)
        console.print(f"[green]OAST:[/green] out-of-band confirmation via {_oast_url}")

    # ---------------------------------------------------------
    # AUTHENTICATION PROFILES (cookie-free by default)
    # Load from env; apply the primary profile to the shared scope so every
    # tool authenticates. An explicit --cookie always wins. ID1/ID2 feed the
    # two-identity BOLA executor. Credentials are never logged (redacted).
    # ---------------------------------------------------------
    # Active login flows (CYBRIENT_*_KIND=login): perform the login, capture a
    # live session (bearer token or Set-Cookie), verify it, and materialise it
    # into the env schema below so the whole fleet + the 2-identity BOLA
    # executor authenticate. Safe: a failed login downgrades to unauthenticated.
    try:
        from auth.login import establish_all_sessions
        await establish_all_sessions(
            skip_primary=bool(cookie),
            log=lambda m: console.print(f"[green]Login:[/green] {m}"),
        )
    except Exception as _login_exc:
        console.print(f"[yellow]Login flow skipped:[/yellow] {_login_exc}")

    from auth.profiles import load_profiles_from_env
    _primary_profile, _identities = load_profiles_from_env()
    if _primary_profile.authenticated and not cookie:
        _primary_profile.apply_to_scope(scope)
        console.print(f"[green]Auth:[/green] {_primary_profile.redacted()}")
    elif cookie:
        console.print("[green]Auth:[/green] cookie/session supplied via --cookie")
    else:
        console.print("[dim]Auth: unauthenticated pass (no Cookie header sent)[/dim]")
    for _idp in _identities:
        console.print(f"[dim]Identity configured → {_idp.redacted()}[/dim]")

    # ---------------------------------------------------------
    # TOOLS
    # ---------------------------------------------------------

    registry = ToolRegistry.register_all_defaults(scope)

    # Bridge in any configured external MCP server tools (best-effort).
    _mcp_clients = []
    try:
        from tools.mcp_bridge import register_mcp_tools
        _mcp_clients = await register_mcp_tools(registry, scope=scope)
    except Exception as _mcp_exc:
        console.print(f"[yellow]MCP bridge skipped:[/yellow] {_mcp_exc}")

    console.print(
        f"[green]Tools loaded:[/green] "
        f"{registry.list_tools()}"
    )

    # ---------------------------------------------------------
    # WAF / SECURITY-CONTROL PROBE (prime the scope before scanning)
    # ---------------------------------------------------------
    # If a control is dropping attack traffic, learn a bypass up front so every
    # tool inherits it (scope.bypass_headers / scope.evasion). Authorized only.
    try:
        _primary = targets[0] if isinstance(targets, (list, tuple)) and targets else targets
        _waf_tool = registry.get("waf")
        if _waf_tool and _primary:
            _wr = await _waf_tool.execute(url=_primary)
            if isinstance(_wr, dict):
                if _wr.get("attacks_blocked"):
                    _name = _wr.get("waf") or "A security control"
                    if _wr.get("bypass_found"):
                        console.print(
                            f"[yellow]WAF:[/yellow] {_name} is blocking attacks — "
                            f"bypassed at {_wr.get('bypass_level')} level via "
                            f"{_wr.get('technique')}; evasion enabled.")
                    else:
                        console.print(
                            f"[red]WAF:[/red] {_name} is blocking attacks and no "
                            f"automatic bypass was found — results may be limited. "
                            f"Ask the client to whitelist the tester / relax the WAF.")
                elif _wr.get("waf"):
                    console.print(f"[green]WAF:[/green] {_wr['waf']} fingerprinted "
                                  f"but not blocking attack traffic.")
    except Exception as _waf_exc:
        console.print(f"[yellow]WAF probe skipped:[/yellow] {_waf_exc}")

    # ---------------------------------------------------------
    # LLM PROVIDER
    # ---------------------------------------------------------

    llm_provider = None

    # Task-specific model routing: one model for everything by default, or a
    # per-task model via CYBRIENT_MODEL_<TASK> env vars (see llm/router.py).
    try:
        from llm.router import ModelRouter
        _router = ModelRouter.from_env(
            default_model=config.llm_model,
            api_key=config.api_key,
            api_base=config.api_base,
        )
        _ok, _msgs = _router.validate()
        if _router.overrides:
            console.print(f"[green]Model routing:[/green] "
                          f"{len(set(_router.routing_table().values()))} distinct model(s)")
            for _m in _msgs:
                console.print(f"[yellow]  {_m}[/yellow]")
    except Exception:
        _router = None

    try:
        from llm.provider import LLMProvider
        # Use the 'plan' task's model for the agent's planner LLM calls.
        if _router is not None and _router.model_for("plan"):
            llm_provider = _router.provider_for("plan")
            llm_provider.reasoning_effort = config.reasoning_effort
        else:
            llm_provider = LLMProvider(
                model=config.llm_model,
                api_key=config.api_key,
                api_base=config.api_base,
                reasoning_effort=config.reasoning_effort
            )
        # Provider capability diagnostics (tool-calling, context window, source).
        try:
            if getattr(llm_provider, "capabilities", None):
                console.print(f"[green]Provider caps:[/green] "
                              f"{llm_provider.capability_summary()}")
        except Exception:
            pass
        if llm_provider._is_ollama:
            import httpx
            try:
                with httpx.Client(timeout=1.0) as client:
                    res = client.get(f"{llm_provider.api_base}/api/version")
                    if res.status_code != 200:
                        raise Exception(f"HTTP {res.status_code}")
                console.print(
                    f"[green]LLM provider:[/green] "
                    f"{config.llm_model} (Ollama active)"
                )
            except Exception:
                console.print(
                    f"[yellow]Notice:[/yellow] Ollama is not running at {llm_provider.api_base}. "
                    "Running with deterministic planner (start with 'ollama serve' or pass --api-key for LLM mode)."
                )
                llm_provider = None
        else:
            console.print(
                f"[green]LLM provider:[/green] "
                f"{config.llm_model}"
            )
    except Exception as exc:
        console.print(
            f"[yellow]LLM init warning:[/yellow] "
            f"{exc}. Using deterministic planner."
        )

    # ---------------------------------------------------------
    # AGENT
    # ---------------------------------------------------------

    primary_target = targets[0]

    # Sanitize target URL: strip fragments and trailing slashes
    # SPAs like Juice Shop add /#/... which breaks API calls
    if "#" in primary_target:
        primary_target = primary_target[:primary_target.index("#")]
    if "?" in primary_target:
        primary_target = primary_target[:primary_target.index("?")]
    primary_target = primary_target.rstrip("/")

    agent = PentestAgent(
        target=primary_target,
        tools=registry,
        config=config,
        llm_provider=llm_provider,
        run_name=run_name,
        resume=resume,
        scope=scope
    )

    # Tell the planner how many authorized identities exist so the context-aware
    # policy only plans two-identity authorization (BOLA) tests when it can
    # actually run them.
    # Task-routed LLM dispatcher: lets per-task models (classify/verify/…) be
    # used where configured; no-ops when the router is absent or single-model.
    try:
        if _router is not None:
            from llm.tasks import TaskLLM
            agent.planner._task_llm = TaskLLM(_router)
    except Exception:
        pass

    try:
        agent.planner._identities = len(_identities)
        agent.planner._workflow_optin = workflow_optin
        if workflow_optin:
            os.environ["CYBRIENT_WORKFLOW_OPTIN"] = "1"  # the tool reads this
            if len(_identities) < 2:
                console.print("[yellow]--workflow-optin set but <2 identities "
                              "configured; workflow tests will be skipped.[/yellow]")
    except Exception:
        pass

    # Persistent per-target memory: learned priors nudge test prioritisation.
    _memory = None
    try:
        from memory.store import ScanMemory
        _memory = ScanMemory(enabled=not no_memory)
        if _memory.enabled:
            agent.planner._memory = _memory
            _info = _memory.inspect(primary_target)
            console.print(f"[green]Memory:[/green] {_memory.db_path} "
                          f"(prior outcomes for this target: {_info.get('test_outcomes', 0)})")
        else:
            console.print("[dim]Memory: disabled[/dim]")
    except Exception as _mexc:
        console.print(f"[yellow]Memory unavailable: {_mexc}[/yellow]")
        _memory = None

    # Seed the attack surface from an API spec before the agent loop runs.
    if import_spec_source:
        spec_tool = registry.get("spec_import")
        if spec_tool:
            spec_res = await spec_tool.execute(url=import_spec_source)
            if spec_res.get("success"):
                agent.state.attack_surface.update(spec_res)
                console.print(
                    f"[green]Imported[/green] {spec_res.get('operation_count', 0)} "
                    f"operations from {spec_res.get('source_type')} spec "
                    f"({len(spec_res.get('parameters', []))} parameters)"
                )
            else:
                console.print(
                    f"[yellow]Spec import skipped:[/yellow] "
                    f"{spec_res.get('reason') or spec_res.get('error')}"
                )

    # -----------------------------------------------------------------
    # DRY RUN — recon only, then print the context-aware plan and exit.
    # No attack requests are sent.
    # -----------------------------------------------------------------
    if dry_run:
        from agent.endpoint_inventory import build_inventory
        from agent.applicability import plan_report
        console.print("[cyan]Dry run:[/cyan] recon only (crawl + ffuf), no attacks sent.\n")
        for tname in ("crawl", "ffuf"):
            tool = registry.get(tname)
            if not tool:
                continue
            try:
                res = await tool.execute(url=primary_target)
                if isinstance(res, dict):
                    agent.state.attack_surface.update(res)
                    console.print(f"[dim]{tname}: {res.get('reason', 'done')}[/dim]")
            except Exception as exc:
                console.print(f"[yellow]{tname} skipped: {exc}[/yellow]")
        surface = agent.state.attack_surface.summary()
        inventory = build_inventory(surface, primary_target)
        print("\n" + plan_report(inventory, len(_identities)))

        # Adaptive planning engine view: ranked hypotheses + estimated cost.
        from agent.planning_engine import PlanningEngine
        _budget = getattr(config, "max_requests", None) or 200
        engine = PlanningEngine(primary_target, identities=len(_identities),
                                max_requests=_budget)
        engine.ingest(surface)
        print("\n" + engine.plan_report())

        # Application model: relationships + multi-step (workflow) scenarios.
        from agent.knowledge_graph import build_application_model
        model = build_application_model(surface, primary_target)
        print("\n" + model.describe())
        return 0

    scan_start = time.time()
    state = await agent.run()
    scan_duration = time.time() - scan_start
    # (PoC validation tier runs inside agent.run() before state is saved, so
    # state.json, reports and the dashboard all share the exploited/validated/
    # suspected status.)

    # Persist this run's learned outcomes to per-target memory (metadata only).
    if _memory is not None and _memory.enabled:
        try:
            engine = getattr(agent.planner, "_engine", None)
            if engine is not None:
                n = engine.persist(_memory)
                console.print(f"[dim]Memory: saved {n} test outcome(s) for next time[/dim]")
            _memory.record_scan(primary_target,
                                run_name or time.strftime("%Y%m%d_%H%M%S"),
                                tool_count=len(set(a.get("tool") for a in state.actions)),
                                finding_count=state.finding_count())
            _memory.close()
        except Exception as _pexc:
            console.print(f"[yellow]Memory save skipped: {_pexc}[/yellow]")

    # Close any MCP server connections now that the scan is done.
    if _mcp_clients:
        try:
            from tools.mcp_bridge import close_mcp_clients
            await close_mcp_clients(_mcp_clients)
        except Exception:
            pass

    # ---------------------------------------------------------
    # STATIC ANALYSIS (SAST) — merge into the same findings set
    # ---------------------------------------------------------

    if code_path:
        from tools.sast import scan_path, to_findings
        sast_result = await asyncio.to_thread(scan_path, code_path)
        if sast_result.get("success"):
            sast_findings = to_findings(sast_result)
            for f in sast_findings:
                state.add_finding(f)
            console.print(
                f"[green]SAST:[/green] scanned "
                f"{sast_result.get('scanned_files', 0)} files, "
                f"{len(sast_findings)} static findings merged"
            )
        else:
            console.print(
                f"[yellow]SAST skipped:[/yellow] "
                f"{sast_result.get('error', 'unknown error')}"
            )

    # ---------------------------------------------------------
    # RESULTS
    # ---------------------------------------------------------

    finding_count = state.finding_count()

    console.print()

    if finding_count > 0:
        table = Table(
            title="Security Findings",
            border_style="red"
        )
        table.add_column("Severity", style="bold")
        table.add_column("Title")
        table.add_column("URL")
        table.add_column("Parameter")

        for finding in state.findings:
            sev_color = {
                "critical": "red",
                "high": "yellow",
                "medium": "cyan",
                "low": "blue",
                "info": "dim"
            }.get(finding.severity, "white")

            table.add_row(
                f"[{sev_color}]{finding.severity}[/{sev_color}]",
                finding.title,
                finding.url[:60],
                finding.parameter or "-"
            )

        console.print(table)
    else:
        console.print(
            "[green]No vulnerabilities found.[/green]"
        )

    # ---------------------------------------------------------
    # REPORT
    # ---------------------------------------------------------

    if report_format:
        try:
            from reporting.generator import ReportGenerator
            gen = ReportGenerator(
                findings=state.findings,
                target=primary_target,
                scan_duration=scan_duration,
                scan_mode=scan_mode
            )
            output_path = f"cybrient_report.{report_format}"

            if report_format == "json":
                gen.generate_json(output_path)
            elif report_format == "html":
                gen.generate_html(output_path)
            elif report_format == "md":
                gen.generate_markdown(output_path)
            elif report_format == "pdf":
                from reporting.pdf_report import PDFReportGenerator
                pdf_gen = PDFReportGenerator(
                    findings=state.findings,
                    target=primary_target,
                    scan_duration=scan_duration,
                    scan_mode=scan_mode
                )
                pdf_gen.generate(output_path)
            elif report_format == "sarif":
                from reporting.sarif import generate_sarif
                generate_sarif(
                    findings=state.findings,
                    target=primary_target,
                    scan_mode=scan_mode,
                    output_path=output_path,
                )
            elif report_format == "junit":
                from reporting.junit import generate_junit
                output_path = "cybrient_report.xml"
                generate_junit(
                    findings=state.findings,
                    target=primary_target,
                    output_path=output_path,
                )

            console.print(
                f"[green]Report saved:[/green] "
                f"{output_path}"
            )
        except Exception as exc:
            console.print(
                f"[red]Report error:[/red] {exc}"
            )

    # ---------------------------------------------------------
    # EXIT CODE (Strix-compatible)
    # 0 = clean (no findings)
    # 1 = error (scan failed)
    # 2 = vulnerabilities found
    # ---------------------------------------------------------

    if non_interactive:
        policy = (fail_on or "any").lower()
        exploited_count = sum(
            1 for f in state.findings if getattr(f, "status", "") == "exploited"
        )
        if policy == "none":
            pass  # report-only: always exit 0
        elif policy == "exploited":
            if exploited_count > 0:
                console.print(
                    f"[red]CI gate:[/red] {exploited_count} exploited finding(s) "
                    f"(--fail-on exploited) → exit 2"
                )
                sys.exit(2)
            elif finding_count > 0:
                console.print(
                    f"[green]CI gate:[/green] {finding_count} finding(s) but none "
                    f"with a demonstrated PoC (--fail-on exploited) → exit 0"
                )
        elif finding_count > 0:  # policy == "any" (default)
            sys.exit(2)




# =============================================================
# VIEW COMMAND
# =============================================================

@cli.group()
def memory():
    """Inspect, export, or clear persistent per-target scan memory."""


@memory.command("show")
@click.argument("target", required=False)
def memory_show(target):
    """Show stored knowledge (optionally for one TARGET host)."""
    from memory.store import ScanMemory
    mem = ScanMemory()
    if not mem.enabled:
        console.print("[yellow]Memory is disabled (CYBRIENT_MEMORY=off).[/yellow]")
        return
    info = mem.inspect(target)
    console.print(Panel.fit(
        "\n".join(f"{k}: {v}" for k, v in info.items()),
        title=f"Cybrient memory — {info.get('target')}"))
    mem.close()


@memory.command("export")
@click.argument("target", required=False)
@click.option("--out", default=None, help="Write JSON to this file instead of stdout")
def memory_export(target, out):
    """Export stored knowledge as JSON (metadata only; no secrets stored)."""
    from memory.store import ScanMemory
    mem = ScanMemory()
    data = mem.export_json(target)
    if out:
        with open(out, "w") as f:
            f.write(data)
        console.print(f"[green]Exported to {out}[/green]")
    else:
        print(data)
    mem.close()


@memory.command("clear")
@click.argument("target", required=False)
@click.option("--yes", is_flag=True, help="Skip confirmation")
def memory_clear(target, yes):
    """Delete stored knowledge (all, or just one TARGET host)."""
    from memory.store import ScanMemory
    mem = ScanMemory()
    if not mem.enabled:
        console.print("[yellow]Memory is disabled.[/yellow]")
        return
    scope_desc = f"target '{target}'" if target else "ALL targets"
    if not yes and not click.confirm(f"Delete stored memory for {scope_desc}?"):
        console.print("Aborted.")
        return
    n = mem.clear(target)
    console.print(f"[green]Cleared {n} row(s) for {scope_desc}.[/green]")
    mem.close()


@cli.command()
@click.option(
    "--host",
    default="127.0.0.1",
    help="Bind host"
)
@click.option(
    "--port",
    default=8080,
    type=int,
    help="Bind port"
)
@click.option(
    "--no-open",
    is_flag=True,
    help="Don't auto-open browser"
)
@click.argument(
    "run_name",
    required=False
)
def view(host, port, no_open, run_name):
    """Launch local scan results dashboard."""

    try:
        from viewer.server import start_viewer
        start_viewer(
            run_dir=run_name,
            host=host,
            port=port,
            no_open=no_open
        )
    except ImportError:
        console.print(
            "[red]Viewer not available.[/red] "
            "Install with: pip install -e .[viewer]"
        )


# =============================================================
# OWASP COVERAGE COMMAND
# =============================================================

@cli.command()
def coverage():
    """Show the OWASP Top 10 (2021) detection-coverage matrix.

    Traceable to the live tool registry: labels each category tested / partial /
    blind-spot and states what is needed to CONFIRM (not just signal) a finding.
    """
    from scope.manager import ScopeManager
    from tools.registry import ToolRegistry
    from core.owasp_coverage import render
    registry = ToolRegistry.register_all_defaults(ScopeManager(allowed_hosts=["coverage.local"]))
    console.print(render(registry.list_tools()))


# =============================================================
# OAST SERVER COMMAND
# =============================================================

@cli.command(name="oast-server")
@click.option("--host", default="0.0.0.0", help="Bind host (0.0.0.0 to be reachable by remote targets).")
@click.option("--port", default=8081, type=int, help="Bind port.")
def oast_server(host, port):
    """Run a standalone OAST collaborator to confirm BLIND SSRF/RCE/XXE.

    Point a scan at it with --oast-url http://<this-host>:<port> (or the
    CYBRIENT_OAST_URL env var). The target must be able to reach this address,
    so for remote targets run it on a publicly reachable host.
    """
    import time as _time
    from oast import OASTServer
    srv = OASTServer(host=host, port=port).start()
    console.print(f"[green]OAST collaborator listening:[/green] {srv.base_url}")
    console.print("[dim]Use --oast-url with this address. Ctrl-C to stop.[/dim]")
    try:
        while True:
            _time.sleep(3600)
    except KeyboardInterrupt:
        srv.stop()
        console.print("\n[dim]OAST collaborator stopped.[/dim]")


# =============================================================
# BENCHMARK COMMAND
# =============================================================

@cli.command()
def benchmark():
    """Measure detection accuracy against a labelled local corpus.

    Runs the real detection tools against an in-process vulnerable app + a
    hardened control app (offline, deterministic) and prints precision, recall,
    false-positive rate and F1 — real numbers, not a guess.
    """
    import asyncio
    from benchmark.harness import run_benchmark, render_report
    result = asyncio.run(run_benchmark())
    console.print(render_report(result))


# =============================================================
# CONFIG COMMAND
# =============================================================

@cli.group()
def config():
    """Manage Cybrient configuration."""
    pass


@config.command("show")
def config_show():
    """Show current configuration."""

    cfg = CybrientConfig.from_env()

    table = Table(
        title="Configuration",
        border_style="cyan"
    )
    table.add_column("Key", style="bold")
    table.add_column("Value")

    table.add_row("LLM Model", cfg.llm_model)
    table.add_row(
        "API Key",
        cfg.api_key[:8] + "***" if cfg.api_key else "(not set)"
    )
    table.add_row("API Base", cfg.api_base or "(default)")
    table.add_row("Reasoning Effort", cfg.reasoning_effort)
    table.add_row("Scan Mode", cfg.scan_mode)
    table.add_row("Max Steps", str(cfg.max_steps))
    table.add_row("Max Budget", f"${cfg.max_budget}")

    console.print(table)


@config.command("set")
@click.argument("key")
@click.argument("value")
def config_set(key, value):
    """Set a configuration value."""

    cfg = CybrientConfig.from_env()

    if hasattr(cfg, key):
        field_type = type(
            getattr(cfg, key)
        )
        setattr(cfg, key, field_type(value))
        cfg.save()
        console.print(
            f"[green]Set {key}={value}[/green]"
        )
    else:
        console.print(
            f"[red]Unknown key: {key}[/red]"
        )


# =============================================================
# DIFF COMMAND  (CI regression gating)
# =============================================================

@cli.command()
@click.argument("old_report")
@click.argument("new_report")
@click.option("--fail-on-new", is_flag=True,
              help="Exit with code 2 if new findings appear (CI gate)")
def diff(old_report, new_report, fail_on_new):
    """Diff two JSON scan reports: NEW / FIXED / REGRESSED."""
    import sys as _sys
    from rich.console import Console
    _c = Console()
    try:
        from reporting.diff import diff_reports, render_diff
        result = diff_reports(old_report, new_report)
    except Exception as exc:
        _c.print(f"[red]Diff error:[/red] {exc}")
        _sys.exit(1)
    _c.print(render_diff(result))
    if fail_on_new and result["summary"]["new"] > 0:
        _c.print(f"[red]{result['summary']['new']} new finding(s) — failing gate.[/red]")
        _sys.exit(2)


if __name__ == "__main__":
    cli()
