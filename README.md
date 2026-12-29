# 🛡️ Cybrient — Autonomous AI Penetration Testing Agent

**Cybrient** is an AI-powered, autonomous web application security assessment framework. It uses a Large Language Model (LLM) as its central planner to dynamically orchestrate scanning tasks, analyze server responses, identify vulnerabilities, and generate professional security reports.

---

## ✨ Features

- **LLM-Driven Planning** — Uses AI to decide which tests to run, in what order, and how to interpret results
- **49 Security Modules** — XSS, SQLi, Blind SQLi, NoSQLi, SSRF, CSRF, IDOR, Command Injection, SSTI, LFI, XXE, Insecure Deserialization, Prototype Pollution, Mass Assignment, Rate-Limit/Brute-Force, HTTP Smuggling, JWT Analysis, File Upload, Business Logic, GraphQL, CORS, and more
- **External Tool Integration** — Nikto web server scanner, Nuclei vulnerability scanner
- **API Spec Import** — Seed the attack surface directly from OpenAPI 3.x / Swagger 2.0 / Postman collections (every documented endpoint + parameter tested, no crawling needed)
- **Static Analysis (SAST)** — Scan a local source tree/file for dangerous sinks (command/SQL/code injection, deserialization, path traversal, XSS, SSTI, SSRF, weak crypto, hardcoded secrets) across Python/JS/TS/PHP/Java/Ruby/Go; findings merge into the same report (grey-box DAST + SAST)
- **Recon & OSINT** — Technology fingerprinting (server/language/framework/CMS/CDN/frontend from headers, cookies & body) and subdomain enumeration (passive crt.sh + active DNS brute-force with wildcard-DNS guard)
- **Resilient LLM layer** — Per-request timeout + automatic model fallback chain (survives rate limits, daily quota caps, and upstream overloads; configurable via `CYBRIENT_LLM_FALLBACKS`)
- **Local ML + RAG** — Offline attack-category classifier (works without an LLM) and a TF-IDF knowledge base (attack techniques + CVEs) that grounds the planner and auto-generates fix patches
- **MCP integration** — Connect external MCP servers (stdio) and expose their tools to the agent; configure in `config/mcp_servers.json` (see `config/mcp_servers.example.json`), with optional `allowed_tools` filtering
- **Multi-Provider LLM Support** — Groq, OpenAI, Google Gemini, Anthropic Claude, xAI Grok, local Ollama
- **Smart Target Detection** — Automatically identifies DVWA, OWASP Juice Shop, and other test environments
- **Professional Reports** — JSON, Markdown, HTML (dark-themed), and PDF output formats
- **Real-Time Dashboard** — FastAPI-powered web viewer for live scan monitoring
- **CI/CD Ready** — Non-interactive mode with structured exit codes (0=clean, 2=findings)
- **Scope Enforcement** — Strict host-based scoping to prevent out-of-scope requests

---

## 📦 Installation

### Prerequisites

- Python 3.11+
- An LLM API key (Groq, OpenAI, Gemini, Anthropic, or local Ollama)

### Setup

```bash
# Clone the repository
git clone https://github.com/your-org/cybrient-pentesting-agent.git
cd cybrient-pentesting-agent

# Create virtual environment
python -m venv .venv
source .venv/bin/activate

# Install the package
pip install -e .

# Install optional dependencies
pip install -e ".[dev]"       # Development tools (pytest, ruff, mypy)
pip install -e ".[reports]"   # PDF report generation (reportlab)

# Install Playwright browsers (for DOM-based testing)
playwright install chromium
```

### Configure LLM

Copy the example environment file and add your API key:

```bash
cp .env.example .env
```

Edit `.env` and uncomment the provider you want to use:

```bash
# Groq (recommended for free tier)
GROQ_API_KEY=gsk_your_key_here
CYBRIENT_LLM=groq/qwen/qwen3.8-27b

# OpenAI
# OPENAI_API_KEY=sk-your-key-here
# CYBRIENT_LLM=openai/gpt-4o

# Google Gemini
# GEMINI_API_KEY=your-key-here
# CYBRIENT_LLM=gemini/gemini-2.0-flash

# Local Ollama (no API key needed)
# CYBRIENT_LLM=ollama/llama3.2:latest
```

### Docker

```bash
# Build both images (agent + tool-execution sandbox)
docker compose build

# Run a scan (API keys come from your .env)
docker compose run --rm cybrient scan --target http://target.local

# Target on the Docker host (DVWA, Juice Shop, ...):
docker compose run --rm cybrient scan --target http://host.docker.internal:8080
```

Reports and scan state persist in `./data` (mounted at `/data`). The agent
spawns sandboxed tool containers through the host Docker socket; without
that mount it falls back to unsandboxed local execution.

---

## 🚀 Usage

### Basic Scan

```bash
cybrient scan --target http://localhost:8080
```

### Scan Modes

```bash
# Quick scan (10 steps max)
cybrient scan -t http://target.local -m quick

# Standard scan (80 steps, default)
cybrient scan -t http://target.local -m standard

# Deep scan (150 steps)
cybrient scan -t http://target.local -m deep
```

### Authenticated Scanning

```bash
cybrient scan -t http://target.local --cookie "PHPSESSID=abc123; security=low"
```

### Scan from an API Specification

Seed the attack surface from an OpenAPI/Swagger/Postman spec — every documented
endpoint and parameter is imported and tested, no crawling required:

```bash
# OpenAPI 3.x / Swagger 2.0 (JSON or YAML), local file or URL
cybrient scan -t https://api.target.local --import-spec ./openapi.yaml
cybrient scan -t https://api.target.local --import-spec https://api.target.local/openapi.json

# Postman collection (export to a .json file first)
cybrient scan -t https://api.target.local --import-spec ./collection.json
```

### Static Analysis (SAST) + Live Scan (grey-box)

Scan the running app and its source code in one run — static findings merge
into the same report:

```bash
cybrient scan -t http://app.local --code ./path/to/source --report sarif
```

### Generate Reports

```bash
# HTML report (dark-themed, self-contained)
cybrient scan -t http://target.local --report html

# Markdown report
cybrient scan -t http://target.local --report md

# JSON report (machine-readable)
cybrient scan -t http://target.local --report json

# PDF report (requires reportlab)
cybrient scan -t http://target.local --report pdf
```

### Override LLM at Runtime

```bash
cybrient scan -t http://target.local --model gemini/gemini-2.0-flash --api-key YOUR_KEY
```

### CI/CD Non-Interactive Mode

```bash
cybrient scan -t http://target.local -n --report json
# Exit code 0 = no findings, 2 = vulnerabilities found
```

### View Results Dashboard

```bash
cybrient view
# Opens browser at http://127.0.0.1:8080
```

### Manage Configuration

```bash
# Show current config
cybrient config show

# Set a config value
cybrient config set scan_mode deep
```

---

## 🏗️ Architecture

```
cybrient-pentesting-agent/
├── agent/              # Core agent loop, planner, state machine
│   ├── agent.py        # Main PentestAgent orchestrator
│   ├── planner.py      # LLM-based scan planning
│   ├── state.py        # Scan state tracking
│   ├── findings.py     # Finding data model
│   └── prompts/        # System prompts for the LLM
├── cli/                # Click-based CLI interface
│   └── main.py         # scan, view, config commands
├── config/             # Configuration management
│   └── settings.py     # Environment + persistent config
├── llm/                # LLM provider abstraction
│   └── provider.py     # LiteLLM-based multi-provider wrapper
├── tools/              # Security testing modules
│   ├── registry.py     # Tool registration & discovery
│   ├── xss.py          # Cross-Site Scripting detection
│   ├── sqli.py         # SQL Injection (+ sqlmap integration)
│   ├── blind_sqli.py   # Blind SQL Injection
│   ├── nosql.py        # NoSQL Injection
│   ├── ssrf.py         # Server-Side Request Forgery
│   ├── csrf.py         # Cross-Site Request Forgery
│   ├── cmdi.py         # OS Command Injection
│   ├── ssti.py         # Server-Side Template Injection
│   ├── lfi.py          # Local File Inclusion
│   ├── idor.py         # Insecure Direct Object Reference
│   ├── headers.py      # Security Headers Audit
│   ├── auth.py         # Authentication Testing
│   ├── jwt_analyzer.py # JWT Token Analysis
│   ├── file_upload.py  # File Upload Testing
│   ├── dom_xss.py      # DOM-based XSS
│   ├── open_redirect.py # Open Redirect
│   ├── info_disclosure.py # Information Disclosure
│   ├── business_logic.py  # Business Logic Flaws
│   ├── http_smuggling.py  # HTTP Request Smuggling
│   ├── nikto_scanner.py   # Nikto integration
│   └── nuclei_runner.py   # Nuclei integration
├── recon/              # Reconnaissance modules
│   └── crawler.py      # Web crawler / spider
├── scope/              # Scope enforcement
│   └── manager.py      # Host-based scope manager
├── reporting/          # Report generation
│   ├── generator.py    # JSON, Markdown, HTML reports
│   ├── pdf_report.py   # PDF report (reportlab/fpdf)
│   ├── cvss.py         # CVSS score estimation
│   ├── poc_generator.py # PoC / remediation templates
│   └── sarif.py        # SARIF format output
├── viewer/             # Web dashboard
│   ├── server.py       # FastAPI dashboard server
│   └── static/         # Frontend assets
├── tests/              # Test suite
├── .env                # Environment configuration
└── pyproject.toml      # Project metadata & dependencies
```

---

## 🔧 Supported Security Tests

| Module | Category | Description |
|--------|----------|-------------|
| `xss` | Injection | Reflected & stored XSS detection |
| `dom_xss` | Injection | DOM-based XSS via Playwright |
| `sqli` | Injection | SQL injection with sqlmap integration |
| `blind_sqli` | Injection | Boolean & time-based blind SQLi |
| `nosqli` | Injection | MongoDB NoSQL injection |
| `cmdi` | Injection | OS command injection |
| `ssti` | Injection | Server-side template injection |
| `lfi` | Inclusion | Local file inclusion / path traversal |
| `xxe` | Server-Side | XML external entity injection / file disclosure |
| `deserialization` | Server-Side | Insecure deserialization surface detection |
| `prototype_pollution` | Client-Side | Server-side prototype pollution via `__proto__` |
| `mass_assignment` | API | Privileged field auto-binding / over-posting |
| `rate_limit` | API | Missing rate limiting / brute-force exposure |
| `ssrf` | Server-Side | Server-side request forgery detection |
| `csrf` | Session | Cross-site request forgery |
| `idor` | Access Control | Insecure direct object references |
| `auth` | Authentication | Brute force, credential testing |
| `jwt_analyzer` | Token | JWT weakness analysis |
| `file_upload` | Upload | Unrestricted file upload testing |
| `headers` | Config | Security header audit |
| `http_smuggling` | Protocol | HTTP request smuggling |
| `open_redirect` | Redirect | Open redirect detection |
| `info_disclosure` | Leakage | Sensitive information exposure |
| `business_logic` | Logic | Business logic flaw detection |
| `nikto` | Scanner | Nikto web server scanner |
| `nuclei` | Scanner | Nuclei vulnerability scanner |

---

## 📄 License

Apache License 2.0 — see [LICENSE](LICENSE) for details.
