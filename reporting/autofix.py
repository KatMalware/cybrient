"""Auto-fix / remediation patch generator.

Turns a Finding into a concrete, copy-paste-ready fix. Config-level issues
(security headers, CORS, clickjacking, cookies) get exact snippets for common
stacks; code-level issues (sqli, xss, ...) get a short secure-coding patch
template. All deterministic and offline — no LLM required. An optional LLM
path (generate_fix_llm) can produce a tailored patch when a provider is free.

    from reporting.autofix import generate_fix
    generate_fix(finding)  # -> {"kind", "language", "patch", "note"}
"""
from __future__ import annotations

# --- Config-level fixes ----------------------------------------------------

_SECURITY_HEADERS_SNIPPET = """\
# ── Vercel (vercel.json) ──
{
  "headers": [{
    "source": "/(.*)",
    "headers": [
      { "key": "Content-Security-Policy", "value": "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'" },
      { "key": "X-Frame-Options", "value": "DENY" },
      { "key": "X-Content-Type-Options", "value": "nosniff" },
      { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
      { "key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains; preload" },
      { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }
    ]
  }]
}

# ── Next.js (next.config.js) ──
const securityHeaders = [
  { key: 'Content-Security-Policy', value: "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'" },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
];
module.exports = {
  async headers() { return [{ source: '/:path*', headers: securityHeaders }]; },
};

# ── nginx ──
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
"""

_CORS_SNIPPET = """\
# Replace the wildcard `Access-Control-Allow-Origin: *` with a strict allowlist.
# Never combine a wildcard origin with credentials.

# ── Express / Node ──
const cors = require('cors');
const ALLOWED = ['https://app.example.com', 'https://admin.example.com'];
app.use(cors({
  origin: (origin, cb) => cb(null, !origin || ALLOWED.includes(origin)),
  credentials: true,
}));

# ── Vercel (vercel.json) — set an explicit origin, not * ──
{ "key": "Access-Control-Allow-Origin", "value": "https://app.example.com" }
"""

_CLICKJACKING_SNIPPET = """\
# Prevent the page from being framed (clickjacking).
# Send BOTH for coverage across browsers:
X-Frame-Options: DENY
Content-Security-Policy: frame-ancestors 'none'
# (use frame-ancestors 'self' if you legitimately frame your own pages)
"""

_CSRF_SNIPPET = """\
# Protect state-changing endpoints against CSRF.
# 1) SameSite cookies:
Set-Cookie: session=...; SameSite=Lax; Secure; HttpOnly
# 2) Per-request anti-CSRF token (Express example):
const csrf = require('csurf');
app.use(csrf({ cookie: { sameSite: 'lax', secure: true, httpOnly: true } }));
# then send res.locals.csrfToken in forms / as the X-CSRF-Token header.
# 3) For JSON APIs: require a custom header + reject cross-origin requests
#    (do NOT rely on wildcard CORS).
"""

_COOKIE_SNIPPET = """\
# Harden session cookies:
Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax; Path=/
"""

# --- Code-level secure-coding templates ------------------------------------

_CODE_TEMPLATES = {
    "sqli": ("python", """\
# Use parameterized queries — never string-concatenate SQL.
# BAD:  cursor.execute("SELECT * FROM users WHERE id=" + user_id)
# GOOD:
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
"""),
    "blind_sqli": ("python", """\
# Same fix as SQLi: bind parameters; never concatenate.
cursor.execute("SELECT * FROM t WHERE name = %s", (name,))
"""),
    "nosqli": ("javascript", """\
// Validate/cast types and reject query operators from user input.
// BAD:  db.users.find({ email: req.body.email })   // {$ne:""} bypass
// GOOD:
const email = String(req.body.email || "");
db.users.find({ email });
"""),
    "xss": ("javascript", """\
// Never write untrusted data into HTML. Use safe APIs + output encoding.
// BAD:  el.innerHTML = userInput;
// GOOD:
el.textContent = userInput;                 // or framework auto-escaping
// If HTML is required, sanitize: DOMPurify.sanitize(userInput)
"""),
    "dom_xss": ("javascript", """\
// Avoid dangerous sinks with untrusted sources.
// BAD:  document.write(location.hash)
// GOOD: use textContent / setAttribute; sanitize with DOMPurify if needed.
"""),
    "cmdi": ("python", """\
# Never pass user input to a shell. Use an argv list + shell=False.
# BAD:  os.system("ping " + host)
# GOOD:
import subprocess
subprocess.run(["ping", "-c", "3", host], shell=False, check=True)
"""),
    "ssti": ("python", """\
# Never render user input as a template. Pass it as data.
# BAD:  render_template_string("Hello " + name)
# GOOD:
render_template("hello.html", name=name)    # name is escaped context data
"""),
    "lfi": ("python", """\
# Constrain file access to a fixed base dir; reject traversal.
import os
base = "/var/app/safe"
path = os.path.realpath(os.path.join(base, user_path))
if not path.startswith(base + os.sep):
    raise ValueError("path traversal blocked")
"""),
    "ssrf": ("python", """\
# Validate the destination host against an allowlist; block internal ranges.
from urllib.parse import urlparse
host = urlparse(url).hostname
if host not in ALLOWED_HOSTS or is_private_ip(host):
    raise ValueError("SSRF blocked")
"""),
    "xxe": ("python", """\
# Disable DTDs / external entities in the XML parser.
from lxml import etree
parser = etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False)
tree = etree.fromstring(data, parser)
"""),
    "deserialization": ("python", """\
# Never deserialize untrusted data with native formats (pickle/yaml.load).
# Use a safe, schema-validated format.
import json
obj = json.loads(data)          # not pickle.loads / yaml.load
"""),
    "mass_assignment": ("python", """\
# Bind only an explicit allowlist of fields — never the whole request body.
ALLOWED = {"name", "email"}
data = {k: v for k, v in request.json.items() if k in ALLOWED}
"""),
    "prototype_pollution": ("javascript", """\
// Reject __proto__ / constructor / prototype keys; freeze Object.prototype.
const BAD = new Set(["__proto__", "constructor", "prototype"]);
for (const k of Object.keys(input)) if (BAD.has(k)) delete input[k];
"""),
    "open_redirect": ("python", """\
# Only redirect to allowlisted internal paths.
if not target.startswith("/") or target.startswith("//"):
    target = "/"            # reject absolute / protocol-relative URLs
"""),
    "jwt_analyzer": ("text", """\
# Enforce a strong signing alg; reject 'none'; verify signature + exp/aud/iss.
# jwt.decode(token, key, algorithms=["RS256"])   # never allow "none"
"""),
}

_CONFIG_BY_CATEGORY = {
    "headers": ("config", "security-headers", _SECURITY_HEADERS_SNIPPET),
    "cors": ("config", "cors", _CORS_SNIPPET),
    "clickjacking": ("config", "http-headers", _CLICKJACKING_SNIPPET),
    "csrf": ("config", "csrf", _CSRF_SNIPPET),
    "secrets": ("guidance", "text",
                "# Remove the secret from source/responses and ROTATE it now.\n"
                "# Load secrets from environment variables or a secrets manager."),
    "info_disclosure": ("guidance", "text",
                        "# Remove exposed files/paths from the web root and disable\n"
                        "# directory listing + verbose error output in production."),
}


def generate_fix(finding) -> dict:
    """Return a concrete fix for a Finding. Always returns a dict."""
    category = (getattr(finding, "category", "") or "").lower()

    if category in _CONFIG_BY_CATEGORY:
        kind, lang, patch = _CONFIG_BY_CATEGORY[category]
        return {"kind": kind, "language": lang, "patch": patch.strip(),
                "note": "Deterministic config fix."}

    if category in _CODE_TEMPLATES:
        lang, patch = _CODE_TEMPLATES[category]
        return {"kind": "code", "language": lang, "patch": patch.strip(),
                "note": "Secure-coding template — adapt to your codebase."}

    # Fallback: use the finding's own remediation text, if any.
    remediation = getattr(finding, "remediation", "") or ""
    return {"kind": "guidance", "language": "text",
            "patch": remediation.strip() or "Apply standard remediation for this issue.",
            "note": "No specific template; see remediation guidance."}


async def generate_fix_llm(finding, llm_provider) -> dict:
    """Optional: ask the LLM for a tailored patch (falls back to deterministic).

    Grounds the request with the retrieved KB remediation when available.
    """
    base = generate_fix(finding)
    if not llm_provider:
        return base
    try:
        from rag.retriever import remediation_for
        kb = remediation_for(getattr(finding, "category", "")) or ""
    except Exception:
        kb = ""
    prompt = (
        "Produce a concise, correct code/config patch to fix this web security "
        "finding. Output only the patch with a one-line comment.\n\n"
        f"Category: {getattr(finding, 'category', '')}\n"
        f"Title: {getattr(finding, 'title', '')}\n"
        f"URL/locator: {getattr(finding, 'url', '')}\n"
        f"Known remediation: {kb or getattr(finding, 'remediation', '')}\n"
    )
    try:
        resp = await llm_provider.chat(messages=[
            {"role": "system", "content": "You are a secure-coding assistant. Output only a short patch."},
            {"role": "user", "content": prompt},
        ])
        content = (resp.get("content") or "").strip()
        if content:
            return {"kind": "code", "language": base["language"], "patch": content,
                    "note": "LLM-generated patch."}
    except Exception:
        pass
    return base
