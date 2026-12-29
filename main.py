import asyncio
import os
import re
import httpx
from agent.agent import PentestAgent
from scope.manager import ScopeManager
from tools.registry import ToolRegistry
from config.settings import CybrientConfig
from llm.provider import LLMProvider


async def detect_target(target: str) -> str:
    """Detect what application is running on the target.

    NOTE: intentionally uses a raw httpx client (NOT
    core.safe_http.make_client): this runs before the ScopeManager
    exists — the target URL was supplied directly by the user and is
    in-scope by construction."""
    try:
        async with httpx.AsyncClient(
            follow_redirects=True, timeout=10
        ) as client:
            resp = await client.get(target)
            body = resp.text.lower()
            if "damn vulnerable web application" in body or "dvwa" in body:
                # Extract version from title
                import re as _re
                ver = _re.search(r'DVWA\)?\s*(v[\d.]+[^<]*)', resp.text)
                version = ver.group(1).strip() if ver else "unknown"
                print("[*] Detected application: DVWA")
                print(f"[*] Version/title: {version}")
                return "dvwa"
            elif "juice shop" in body or "owasp juice" in body:
                print("[*] Detected application: Juice Shop")
                return "juice_shop"
            else:
                title_match = re.search(r'<title>(.*?)</title>', resp.text, re.IGNORECASE)
                title = title_match.group(1) if title_match else "unknown"
                print("[*] Detected application: UNKNOWN")
                print(f"[*] Title: {title}")
                return "unknown"
    except Exception as exc:
        print(f"[!] Target detection failed: {exc}")
        return "unknown"


async def dvwa_setup(target: str, client: httpx.AsyncClient):
    """Run DVWA database setup if needed."""
    print("[*] Checking if DVWA setup is required...")

    setup_page = await client.get(f"{target}/setup.php")
    if setup_page.status_code != 200:
        print("[*] Setup page not accessible, skipping.")
        return

    # Extract CSRF token from setup page
    token_match = re.search(
        r"name='user_token' value='([^']+)'",
        setup_page.text
    )
    token = token_match.group(1) if token_match else ""

    # Create/reset database
    setup_resp = await client.post(
        f"{target}/setup.php",
        data={
            "create_db": "Create / Reset Database",
            "user_token": token,
        }
    )
    print(f"[*] DVWA DB setup: status={setup_resp.status_code}")


async def dvwa_login(target: str) -> str:
    """Login to DVWA and return session cookie string.

    Handles: setup always, login, security=low, verification.
    Avoids httpx CookieConflict by manually building cookie string.
    """

    print("[*] DVWA Auto-Login...")

    # NOTE: raw httpx client is deliberate — the ScopeManager is only
    # created AFTER login (it carries the session cookie obtained here),
    # and this flow talks exclusively to the user-supplied target.
    async with httpx.AsyncClient(
        follow_redirects=True,
        timeout=10
    ) as client:

        # Step 1: ALWAYS run DB setup first (critical fix)
        # DVWA may silently fail login if DB tables are missing,
        # without redirecting to setup.php
        print("[*] Forcing DVWA DB setup...")
        await dvwa_setup(target, client)

        # Step 2: Get login page and extract CSRF token
        login_check = await client.get(
            f"{target}/login.php"
        )

        token_match = re.search(
            r"name='user_token' value='([^']+)'",
            login_check.text
        )
        token = (
            token_match.group(1)
            if token_match else ""
        )

        # Step 3: Login with default DVWA creds
        login_resp = await client.post(
            f"{target}/login.php",
            data={
                "username": "admin",
                "password": "password",
                "Login": "Login",
                "user_token": token,
            }
        )

        # Step 4: Check login success by URL
        # Successful login redirects to index.php, failed stays on login.php
        if "login.php" in str(login_resp.url):
            print("[!] DVWA login failed — still on login page")
            print("[*] Retrying after fresh DB setup...")
            # Retry: setup again with fresh tokens
            await dvwa_setup(target, client)
            login_check2 = await client.get(f"{target}/login.php")
            token2_match = re.search(
                r"name='user_token' value='([^']+)'",
                login_check2.text
            )
            token2 = token2_match.group(1) if token2_match else ""
            login_resp = await client.post(
                f"{target}/login.php",
                data={
                    "username": "admin",
                    "password": "password",
                    "Login": "Login",
                    "user_token": token2,
                }
            )
            if "login.php" in str(login_resp.url):
                print("[!] DVWA login failed after retry")
                return None

        # Step 5: Extract PHPSESSID (avoid CookieConflict)
        phpsessid = None
        for name, value in client.cookies.items():
            if name == "PHPSESSID":
                phpsessid = value
                break

        if not phpsessid:
            print("[!] DVWA login failed - no session cookie")
            return None

        # Step 6: Build cookie string with security=low
        cookie = f"PHPSESSID={phpsessid}; security=low"

        # Step 7: Verify authenticated access using raw headers
        # Check that we can reach a vulnerability page (not get redirected to login)
        verify_resp = await client.get(
            f"{target}/vulnerabilities/sqli/",
            headers={"Cookie": cookie}
        )

        # Real verification: check URL is NOT login.php AND page has vuln content
        verify_url = str(verify_resp.url)
        is_on_vuln_page = (
            "login.php" not in verify_url
            and verify_resp.status_code == 200
        )
        has_vuln_content = (
            "user id" in verify_resp.text.lower()
            or "vulnerability" in verify_resp.text.lower()
        )

        if is_on_vuln_page and has_vuln_content:
            print("[*] DVWA login successful")
            print(f"[*] Session cookie: {cookie}")
            print(f"[*] Verified: /vulnerabilities/sqli/ accessible (len={len(verify_resp.text)})")
            return cookie
        else:
            print("[!] DVWA login verification failed")
            print(f"[!]   URL: {verify_url}")
            print(f"[!]   Status: {verify_resp.status_code}")
            print(f"[!]   Page length: {len(verify_resp.text)}")
            return cookie
async def juice_shop_login(target: str) -> str:
    """Login to OWASP Juice Shop and return auth header string.

    Juice Shop uses JWT tokens via REST API, not cookies.
    We store the Bearer token in scope.cookie so all tools
    propagate it via headers (same mechanism as DVWA cookie).
    """

    print("[*] Juice Shop Auto-Login...")

    # NOTE: raw httpx client is deliberate — same pre-scope bootstrap
    # case as dvwa_login: the session token produced here is what the
    # ScopeManager is built around; only the user-supplied target is hit.
    async with httpx.AsyncClient(
        follow_redirects=True,
        timeout=15
    ) as client:

        # Step 1: Try registering a test user
        print("[*] Registering test user...")
        try:
            # First get security question
            sq_resp = await client.get(f"{target}/api/SecurityQuestions/")
            sec_questions = []
            if sq_resp.status_code == 200:
                sec_questions = sq_resp.json().get("data", [])

            sq_id = sec_questions[0]["id"] if sec_questions else 1

            reg_resp = await client.post(
                f"{target}/api/Users/",
                json={
                    "email": "cybrient@test.com",
                    "password": "Cybrient123!",
                    "passwordRepeat": "Cybrient123!",
                    "securityQuestion": {
                        "id": sq_id,
                        "question": "test"
                    },
                    "securityAnswer": "test"
                }
            )
            if reg_resp.status_code == 201:
                print("[*] Test user registered")
            else:
                print(f"[*] Registration: {reg_resp.status_code} (user may already exist)")
        except Exception as exc:
            print(f"[*] Registration skipped: {exc}")

        # Step 2: Login
        print("[*] Logging in...")
        login_resp = await client.post(
            f"{target}/rest/user/login",
            json={
                "email": "cybrient@test.com",
                "password": "Cybrient123!"
            }
        )

        if login_resp.status_code != 200:
            print(f"[!] Juice Shop login failed: {login_resp.status_code}")
            # Try admin login as fallback
            login_resp = await client.post(
                f"{target}/rest/user/login",
                json={
                    "email": "admin@juice-sh.op",
                    "password": "admin123"
                }
            )
            if login_resp.status_code != 200:
                print("[!] Admin login also failed")
                return None

        auth_data = login_resp.json().get("authentication", {})
        token = auth_data.get("token", "")

        if not token:
            print("[!] No JWT token received")
            return None

        print("[*] Juice Shop login successful")
        print(f"[*] JWT token: {token[:50]}...")

        # Step 3: Verify authenticated access
        verify_resp = await client.get(
            f"{target}/rest/basket/1",
            headers={"Authorization": f"Bearer {token}"}
        )
        print(f"[*] Auth verification: status={verify_resp.status_code}")

        # Return as Authorization header value
        # Tools will propagate this via scope.cookie → headers["Cookie"]
        # But for Juice Shop we need Authorization header, so we store
        # the full bearer string
        auth_header = f"Bearer {token}"
        print("[*] Auth header set")
        return auth_header


async def main():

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

    # -----------------------------------------
    # Load configuration (env vars / saved config)
    # -----------------------------------------

    config = CybrientConfig.from_env()
    print(f"[*] LLM model: {config.llm_model}")
    print(f"[*] Scan mode: {config.scan_mode}")
    print(f"[*] Max steps: {config.max_steps}")

    # Create LLM provider (None if no API key and Ollama unavailable)
    llm_provider = None
    try:
        llm_provider = LLMProvider(
            model=config.llm_model,
            api_key=config.api_key,
            api_base=config.api_base,
            reasoning_effort=config.reasoning_effort,
        )
        print(f"[*] LLM provider initialized: {config.llm_model}")
    except Exception as exc:
        print(f"[!] LLM provider init failed: {exc}")
        print("[*] Running in deterministic-only mode")

    # -----------------------------------------
    # Target configuration (CLI arg > env > default)
    # -----------------------------------------

    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TARGET", "http://127.0.0.1:3000")
    print(f"[*] Target set to: {target}")

    # -----------------------------------------
    # Auto-detect target application
    # -----------------------------------------

    app_type = await detect_target(target)

    # -----------------------------------------
    # Application-specific authentication
    # -----------------------------------------

    cookie = None
    auth_header_name = "Cookie"  # default for DVWA

    if app_type == "dvwa":
        cookie = await dvwa_login(target)
    elif app_type == "juice_shop":
        cookie = await juice_shop_login(target)
        auth_header_name = "Authorization"
    else:
        print("[*] Unknown application — proceeding without auth")

    # -----------------------------------------
    # Scope (with session cookie/token)
    # -----------------------------------------

    from urllib.parse import urlparse
    t_clean = target.strip()
    if "://" not in t_clean:
        t_clean = "http://" + t_clean
    parsed_host = urlparse(t_clean).hostname or target.split("/")[0].split(":")[0]

    scope = ScopeManager(
        allowed_hosts=[
            parsed_host
        ],
        cookie=cookie
    )
    # Store the header name so tools know which header to use
    scope.auth_header_name = auth_header_name

    # -----------------------------------------
    # Tool registry — register ALL tools
    # -----------------------------------------

    registry = ToolRegistry.register_all_defaults(
        scope
    )

    print("[*] Available tools:")
    print(registry.list_tools())

    # -----------------------------------------
    # Agent
    # -----------------------------------------

    agent = PentestAgent(
        target=target,
        tools=registry,
        config=config,
        llm_provider=llm_provider,
    )

    await agent.run()


if __name__ == "__main__":
    asyncio.run(main())
