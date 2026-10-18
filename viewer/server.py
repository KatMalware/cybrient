import os
import json
import glob
import socket
import webbrowser
import asyncio
import sys
from pathlib import Path
from fastapi import FastAPI, BackgroundTasks, Query
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
import uvicorn

app = FastAPI(title="Cybrient Enterprise Dashboard")

current_dir = Path(__file__).parent
static_dir = current_dir / "static"
if not static_dir.exists():
    static_dir.mkdir(parents=True)

RUNS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "cybrient_runs")
)
PROJECT_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..")
)

# Global Scan Status State
scan_state = {
    "status": "idle",  # idle | scanning | completed | error
    "target": "",
    "scan_mode": "standard",
    "message": "Ready to scan",
    "error": None
}

# Track the running scan subprocess so we can detect if it died
_scan_process: asyncio.subprocess.Process = None

# Live scan log (ring buffer) — every line the running scan emits, so the
# dashboard's Agent Activity view can stream each step in real time.
scan_log: list = []
SCAN_LOG_MAX = 800


class ScanRequest(BaseModel):
    target: str
    scan_mode: str = "standard"
    # Optional so the UI can send explicit null for empty cookie/model fields
    # (Pydantic v2 rejects null on a bare `str`, which caused a 422 "Could not
    # start scan: [object Object]" error).
    cookie: str | None = None
    model: str | None = None


def get_state_by_run_id(run_id: str = None):
    if not os.path.exists(RUNS_DIR):
        return None
    
    if run_id:
        run_path = os.path.join(RUNS_DIR, run_id)
        state_path = os.path.join(run_path, "state.json")
        if os.path.exists(state_path):
            try:
                with open(state_path, "r") as f:
                    return json.load(f)
            except Exception:
                pass

    # Fallback to latest run
    runs = sorted(glob.glob(os.path.join(RUNS_DIR, "*")))
    if not runs:
        return None
    latest_run = runs[-1]
    state_path = os.path.join(latest_run, "state.json")
    if os.path.exists(state_path):
        try:
            with open(state_path, "r") as f:
                return json.load(f)
        except Exception:
            return None
    return None


def get_all_runs():
    if not os.path.exists(RUNS_DIR):
        return []
    runs = sorted(glob.glob(os.path.join(RUNS_DIR, "*")), reverse=True)
    result = []
    for r in runs:
        state_path = os.path.join(r, "state.json")
        run_name = os.path.basename(r)
        findings_count = 0
        target = "Unknown"
        time_str = run_name
        if os.path.exists(state_path):
            try:
                with open(state_path) as f:
                    data = json.load(f)
                    findings_count = len(data.get("findings", []))
                    target = data.get("target", "Unknown")
            except Exception:
                pass
        result.append({
            "run": run_name,
            "target": target,
            "findings": findings_count,
            "time": time_str
        })
    return result


async def run_scan_process(target: str, scan_mode: str, cookie: str = None, model: str = None):
    global scan_state, _scan_process
    scan_state["status"] = "scanning"
    scan_state["target"] = target
    scan_state["scan_mode"] = scan_mode
    scan_state["message"] = f"Scanning {target} ({scan_mode} mode)..."
    scan_state["error"] = None
    scan_log.clear()
    scan_log.append(f"▶ Launching {scan_mode} scan on {target}")

    try:
        cmd = [
            sys.executable,
            os.path.join(PROJECT_ROOT, "cli", "main.py"),
            "scan",
            "--target", target,
            "--scan-mode", scan_mode,
            "--report", "html"
        ]

        if cookie and cookie.strip():
            cmd.extend(["--cookie", cookie.strip()])
        if model and model.strip():
            cmd.extend(["--model", model.strip()])

        env = os.environ.copy()
        # Only point the LLM at a local Ollama when an Ollama model is actually
        # selected. Forcing this base unconditionally hijacked OpenRouter /
        # OpenAI / etc. requests and sent them to localhost:11434 — the cause of
        # "Cannot connect to host localhost:11434" when a cloud key is configured.
        _m = (model or "").strip().lower()
        if _m.startswith("ollama") and "LLM_API_BASE" not in env \
                and "OLLAMA_API_BASE" not in env:
            env["LLM_API_BASE"] = "http://localhost:11434"
        # Ensure deep scans can decrypt the full payload DB: inject the key
        # from datasets/payload_db.key if it isn't already in the environment.
        if "CYBRIENT_PAYLOAD_KEY" not in env:
            key_path = os.path.join(PROJECT_ROOT, "datasets", "payload_db.key")
            if os.path.exists(key_path):
                try:
                    env["CYBRIENT_PAYLOAD_KEY"] = open(key_path).read().strip()
                except Exception:
                    pass

        # Snapshot existing runs so we can tell if THIS scan produced results,
        # regardless of the process exit code (see completion check below).
        import glob as _glob
        runs_before = set(_glob.glob(os.path.join(RUNS_DIR, "*"))) \
            if os.path.exists(RUNS_DIR) else set()

        process = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=PROJECT_ROOT,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        _scan_process = process

        # Stream stdout live to terminal
        while True:
            line = await process.stdout.readline()
            if not line:
                break
            line_str = line.decode('utf-8', errors='replace').rstrip()
            if line_str:
                print(f"[Scan Output] {line_str}", flush=True)
                scan_log.append(line_str)
                if len(scan_log) > SCAN_LOG_MAX:
                    del scan_log[: len(scan_log) - SCAN_LOG_MAX]

        stderr_bytes = await process.stderr.read()
        await process.wait()

        # Judge success by whether the scan actually produced a result, NOT purely
        # by exit code: the CLI can exit non-zero on a harmless litellm async
        # cleanup warning ("Task was destroyed but it is pending") even after a
        # fully successful scan that saved its state + report. Relying on the exit
        # code alone made every such scan show "Scan failed".
        runs_after = set(_glob.glob(os.path.join(RUNS_DIR, "*"))) \
            if os.path.exists(RUNS_DIR) else set()
        new_runs = [r for r in (runs_after - runs_before)
                    if os.path.exists(os.path.join(r, "state.json"))]
        produced = bool(new_runs)

        if process.returncode == 0 or produced:
            scan_state["status"] = "completed"
            note = "" if process.returncode == 0 else " (finished; ignored harmless cleanup warning)"
            scan_state["message"] = f"Scan completed for {target}!{note}"
            scan_state["error"] = None
        else:
            scan_state["status"] = "error"
            err_msg = stderr_bytes.decode('utf-8', errors='replace').strip()
            scan_state["message"] = "Scan failed — no results produced"
            scan_state["error"] = (err_msg[-400:] if err_msg
                                   else "Scan process exited with no results. "
                                        "Check the target is reachable and in scope.")

    except Exception as e:
        scan_state["status"] = "error"
        scan_state["message"] = f"Error launching scan: {str(e)}"
        scan_state["error"] = str(e)
    finally:
        _scan_process = None


@app.get("/")
async def root():
    return FileResponse(static_dir / "index.html")


@app.post("/api/scan/start")
async def start_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    global scan_state, _scan_process

    # Auto-recover from stuck "scanning" state:
    # If the process reference is gone or the process has exited,
    # the state is stale — reset it so a new scan can start.
    if scan_state["status"] == "scanning":
        if _scan_process is None or _scan_process.returncode is not None:
            print("[*] Resetting stale scan state (process no longer running)")
            scan_state["status"] = "idle"
            scan_state["message"] = "Ready to scan"
            scan_state["error"] = None
            _scan_process = None
        else:
            return {"status": "error", "message": "A scan is already in progress!"}

    target = req.target.strip()
    import re
    target = re.sub(r'^[^\w/]*', '', target)  # remove leading non-word chars like (
    if "http://" in target and not target.startswith("http://") and not target.startswith("https://"):
        target = target[target.find("http://"):]
    elif "https://" in target and not target.startswith("http://") and not target.startswith("https://"):
        target = target[target.find("https://"):]
    elif not target.startswith("http://") and not target.startswith("https://"):
        target = "http://" + target

    # Strip URL fragment (#...) — SPAs like Juice Shop add
    # fragments like /#/login which break API endpoint construction
    if "#" in target:
        target = target[:target.index("#")]

    # Strip trailing query strings from base target
    if "?" in target:
        target = target[:target.index("?")]

    target = target.rstrip('/')

    background_tasks.add_task(run_scan_process, target, req.scan_mode, req.cookie, req.model)
    return {"status": "ok", "message": f"Scan started for {target}"}


@app.post("/api/scan/cancel")
async def cancel_scan():
    """Force-cancel a running or stuck scan."""
    global scan_state, _scan_process

    if _scan_process is not None and _scan_process.returncode is None:
        try:
            _scan_process.terminate()
            await asyncio.wait_for(_scan_process.wait(), timeout=5)
        except Exception:
            try:
                _scan_process.kill()
            except Exception:
                pass

    _scan_process = None
    scan_state["status"] = "idle"
    scan_state["target"] = ""
    scan_state["message"] = "Scan cancelled"
    scan_state["error"] = None
    return {"status": "ok", "message": "Scan cancelled"}


DASHBOARD_BUILD = "2026-10-12.3"  # bump when server/UI changes, for verifying a fresh load


@app.get("/api/health")
async def get_health():
    """Quick way to confirm which build is actually running (vs a stale one)."""
    return {"ok": True, "build": DASHBOARD_BUILD, "status": scan_state.get("status", "idle")}


@app.get("/api/scan/status")
async def get_scan_status():
    return scan_state


@app.get("/api/profiles")
async def get_profiles():
    """Scan-mode tiers (payload breadth + premium features) for the UI,
    straight from config/scan_profiles.py so CLI and dashboard never drift."""
    try:
        from config.scan_profiles import SCAN_PROFILES, PROFILE_FEATURES
        return {
            "profiles": SCAN_PROFILES,
            "features": [
                {"key": k, "label": lbl, "tiers": tiers}
                for (k, lbl, tiers) in PROFILE_FEATURES
            ],
        }
    except Exception as e:
        return {"profiles": {}, "features": [], "error": str(e)}


@app.get("/api/scan/log")
async def get_scan_log(offset: int = 0):
    """Live scan output for the Agent Activity view. Pass the last `offset`
    (= previous total) to get only the new lines, so the UI can append."""
    total = len(scan_log)
    if offset < 0 or offset > total:
        offset = 0
    return {
        "lines": scan_log[offset:],
        "offset": total,
        "status": scan_state.get("status", "idle"),
    }


@app.get("/api/activity")
async def get_activity(run_id: str = Query(None)):
    """Structured, step-by-step timeline of everything the agent did on a run:
    every tool call, the task/reason behind it, its target + parameter, and
    whether that tool's category produced a finding."""
    state = get_state_by_run_id(run_id)
    if not state:
        return []
    actions = state.get("actions", []) or []
    findings = state.get("findings", []) or []
    from collections import Counter
    cat_counts = Counter((f.get("category") or "").lower() for f in findings)

    out = []
    for i, a in enumerate(actions):
        if not isinstance(a, dict):
            continue
        tool = (a.get("tool") or "").strip()
        args = a.get("arguments", {}) or {}
        target = args.get("url") or args.get("target") or args.get("endpoint") or ""
        param = args.get("parameter") or args.get("param") or ""
        out.append({
            "step": i + 1,
            "tool": tool,
            "task": a.get("reason") or a.get("thought") or "",
            "target": target,
            "parameter": param,
            "flagged": cat_counts.get(tool.lower(), 0) > 0,
        })
    return out


@app.get("/api/overview")
async def get_overview(run_id: str = Query(None)):
    state = get_state_by_run_id(run_id)
    if not state:
        return {
            "target": "No scans yet",
            "total_findings": 0,
            "severity_breakdown": {
                "critical": 0, "high": 0,
                "medium": 0, "low": 0, "info": 0
            },
            "actions_count": 0,
            "tools_used": []
        }

    findings = state.get("findings", [])
    breakdown = {
        "critical": 0, "high": 0,
        "medium": 0, "low": 0, "info": 0
    }
    for f in findings:
        sev = f.get("severity", "info").lower()
        if sev in breakdown:
            breakdown[sev] += 1

    actions = state.get("actions", [])
    tools_used = list(set(
        a.get("tool", "") for a in actions
        if a.get("tool")
    ))

    return {
        "target": state.get("target", "Unknown"),
        "total_findings": len(findings),
        "severity_breakdown": breakdown,
        "actions_count": len(actions),
        "tools_used": tools_used
    }


@app.get("/api/findings")
async def get_findings(run_id: str = Query(None)):
    state = get_state_by_run_id(run_id)
    if not state:
        return []
    return state.get("findings", [])


@app.get("/api/thoughts")
async def get_thoughts(run_id: str = Query(None)):
    state = get_state_by_run_id(run_id)
    if not state:
        return []
    return state.get("thoughts", [])


@app.get("/api/graph")
async def get_graph(run_id: str = Query(None)):
    state = get_state_by_run_id(run_id)
    if not state:
        return {}
    return state.get("graph", {})


@app.get("/api/attack-matrix")
async def get_attack_matrix(run_id: str = Query(None)):
    ALL_ATTACKS = [
        {
            "name": "xss",
            "display_name": "Cross-Site Scripting (XSS)",
            "description": "Detects reflected and stored XSS by injecting canary values and checking for unescaped reflection in HTML responses.",
            "severity_if_found": "high",
            "solution": "Implement context-aware HTML output encoding and strict Content Security Policy."
        },
        {
            "name": "sqli",
            "display_name": "SQL Injection",
            "description": "Detects error-based and time-based SQL injection by injecting syntax-breaking characters and analyzing database error messages.",
            "severity_if_found": "critical",
            "solution": "Use parameterized queries / prepared statements for all database operations."
        },
        {
            "name": "blind_sqli",
            "display_name": "Blind SQL Injection",
            "description": "Detects boolean-based and time-based blind SQLi by comparing response differences between true/false conditions.",
            "severity_if_found": "critical",
            "solution": "Use parameterized queries. Never concatenate user input into SQL strings."
        },
        {
            "name": "nosqli",
            "display_name": "NoSQL Injection",
            "description": "Detects MongoDB-style operator injection ($ne, $gt, $regex) by analyzing behavioral response differences.",
            "severity_if_found": "high",
            "solution": "Sanitize inputs. Use ODM libraries with schema validation. Never pass raw user input to query operators."
        },
        {
            "name": "ssrf",
            "display_name": "Server-Side Request Forgery (SSRF)",
            "description": "Detects SSRF by injecting internal IPs and cloud metadata URLs into URL-accepting parameters.",
            "severity_if_found": "high",
            "solution": "Implement strict URL allowlists and restrict outgoing network requests from server."
        },
        {
            "name": "csrf",
            "display_name": "Cross-Site Request Forgery (CSRF)",
            "description": "Checks POST forms for missing anti-CSRF tokens and cookie SameSite attributes.",
            "severity_if_found": "medium",
            "solution": "Implement anti-CSRF tokens for all state-changing endpoints. Set SameSite cookie attribute."
        },
        {
            "name": "idor",
            "display_name": "Insecure Direct Object Reference (IDOR)",
            "description": "Tests ID parameters with sequential values to detect unauthorized access to other users' data.",
            "severity_if_found": "high",
            "solution": "Enforce strict object-level access control checks on the server side."
        },
        {
            "name": "cmdi",
            "display_name": "OS Command Injection",
            "description": "Detects command injection using time-delay and canary-echo techniques to identify shell execution.",
            "severity_if_found": "critical",
            "solution": "Avoid shell execution functions. Use parameterized APIs that do not invoke a shell."
        },
        {
            "name": "ssti",
            "display_name": "Server-Side Template Injection (SSTI)",
            "description": "Detects template injection using math expression canaries (e.g. {{7*7}}=49) and engine fingerprinting.",
            "severity_if_found": "critical",
            "solution": "Sanitize input before passing to templates or use logic-less template engines."
        },
        {
            "name": "lfi",
            "display_name": "Local File Inclusion (LFI)",
            "description": "Detects path traversal and file inclusion via canary paths (../../etc/passwd) and PHP wrapper analysis.",
            "severity_if_found": "high",
            "solution": "Never pass user input to file system functions. Use allowlists of permitted files."
        },
        {
            "name": "http_smuggling",
            "display_name": "HTTP Request Smuggling",
            "description": "Detects CL.TE and TE.CL smuggling by sending ambiguous Content-Length + Transfer-Encoding headers.",
            "severity_if_found": "critical",
            "solution": "Normalize HTTP parsing between front-end and back-end servers. Use HTTP/2 end-to-end."
        },
        {
            "name": "headers",
            "display_name": "Security Headers Analysis",
            "description": "Checks for missing CSP, HSTS, X-Frame-Options, X-Content-Type-Options, CORS misconfiguration, and cookie flags.",
            "severity_if_found": "medium",
            "solution": "Add CSP, HSTS, X-Frame-Options, X-Content-Type-Options headers. Set HttpOnly and Secure cookie flags."
        },
        {
            "name": "auth",
            "display_name": "Authentication & Rate Limiting",
            "description": "Tests auth endpoints for missing rate limiting, username enumeration, and weak session management.",
            "severity_if_found": "high",
            "solution": "Implement account lockout, IP rate limiting, and robust authentication mechanisms."
        },
        {
            "name": "business_logic",
            "display_name": "Business Logic Flaws",
            "description": "Probes REST API endpoints for quantity manipulation, price tampering, and privilege escalation.",
            "severity_if_found": "high",
            "solution": "Enforce strict server-side validation of pricing, quantities, and role permissions."
        },
        {
            "name": "dom_xss",
            "display_name": "DOM-Based XSS",
            "description": "Performs static JavaScript analysis to trace untrusted sources into dangerous execution sinks.",
            "severity_if_found": "high",
            "solution": "Sanitize dynamic inputs before passing them to innerHTML, eval, or document.write."
        },
        {
            "name": "jwt_analyzer",
            "display_name": "JWT Security Analysis",
            "description": "Analyzes JSON Web Tokens for weak secrets, algorithm confusion ('none'), and missing claims.",
            "severity_if_found": "critical",
            "solution": "Enforce strong signing keys, enforce RS256/HS256 algorithms, and validate expiration/claims."
        },
        {
            "name": "file_upload",
            "display_name": "File Upload Vulnerabilities",
            "description": "Tests upload endpoints for executable extension bypasses, MIME spoofing, and path traversal.",
            "severity_if_found": "critical",
            "solution": "Validate extension allowlists, inspect file headers, and store uploads outside the web root."
        },
        {
            "name": "open_redirect",
            "display_name": "Open Redirect",
            "description": "Checks redirect parameters for unvalidated external domain redirection.",
            "severity_if_found": "medium",
            "solution": "Use explicit relative path redirects or restrict target URLs to an allowlist."
        },
        {
            "name": "info_disclosure",
            "display_name": "Information Disclosure",
            "description": "Scans for sensitive exposed files (.env, .git, backup archives, stack traces).",
            "severity_if_found": "medium",
            "solution": "Restrict public access to sensitive system files and disable verbose error pages in production."
        },
    ]

    state = get_state_by_run_id(run_id)
    tested_tools = set()
    found_categories = set()

    if state:
        actions = state.get("actions", [])
        for a in actions:
            tool = a.get("tool", "")
            if tool:
                tested_tools.add(tool.lower())

        findings = state.get("findings", [])
        for f in findings:
            cat = f.get("category", "").lower()
            if cat:
                found_categories.add(cat)

    result = []
    for attack in ALL_ATTACKS:
        name = attack["name"].lower()
        tested = name in tested_tools
        found = name in found_categories

        result.append({
            **attack,
            "tested": tested,
            "found": found
        })

    return result


@app.get("/api/history")
async def get_history():
    return get_all_runs()


# Mount static LAST to avoid overriding API routes
app.mount(
    "/",
    StaticFiles(directory=str(static_dir), html=True),
    name="static"
)


def get_free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _port_in_use(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host if host not in ("0.0.0.0", "") else "", int(port)))
        return False
    except OSError:
        return True
    finally:
        s.close()


def start_viewer(
    run_dir=None, host='127.0.0.1',
    port=0, no_open=False
):
    if port == 0:
        port = get_free_port()
    elif _port_in_use(host, port):
        # Don't crash when the requested port is taken (e.g. an older dashboard
        # still running) — fall back to a free port so `cybrient view` always
        # comes up, and tell the user exactly where it is.
        new_port = get_free_port()
        print(f"[!] Port {port} is already in use (another dashboard?) — using {new_port} instead.")
        port = new_port

    url = f"http://{host}:{port}/"
    print("=" * 60)
    print("  Cybrient Dashboard is running at:")
    print(f"      {url}")
    print("  Open THIS url in your browser (Ctrl+C here to stop).")
    print("=" * 60)

    if not no_open:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    uvicorn.run(app, host=host, port=port, access_log=False)
