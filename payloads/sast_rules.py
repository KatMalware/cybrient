"""Static analysis (SAST) rule set.

High-signal, language-aware regex rules for dangerous sinks and patterns. Each
rule is intentionally conservative to keep false positives low — they flag the
classic injectable sinks, not every call. Tuned for triage, not proof.

Rule fields:
    id, category, severity, cwe, exts (file extensions), pattern (regex),
    message, remediation
"""
import re

# Directories never worth scanning.
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build",
    "__pycache__", ".venv", "venv", "env", ".env", "site-packages",
    ".idea", ".vscode", "target", ".next", ".nuxt", "coverage", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "bower_components", "migrations",
}

# Only scan these source extensions.
SOURCE_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".php", ".java", ".rb", ".go", ".cs", ".html", ".ejs",
}

MAX_FILE_BYTES = 1_500_000  # skip very large files

# (compiled lazily in scanner) — kept as raw strings here.
RULES = [
    # ---------------- Command injection ----------------
    {"id": "py-cmdi-os-system", "category": "cmdi", "severity": "critical", "cwe": "CWE-78",
     "exts": [".py"], "pattern": r"\bos\.system\s*\(",
     "message": "os.system() with a dynamic argument → OS command injection",
     "remediation": "Use subprocess with a list of args and shell=False; never build shell strings."},
    {"id": "py-cmdi-subprocess-shell", "category": "cmdi", "severity": "critical", "cwe": "CWE-78",
     "exts": [".py"], "pattern": r"subprocess\.(?:call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True",
     "message": "subprocess with shell=True → OS command injection if input is untrusted",
     "remediation": "Pass args as a list and shell=False."},
    {"id": "js-cmdi-exec", "category": "cmdi", "severity": "critical", "cwe": "CWE-78",
     "exts": [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"], "pattern": r"child_process.*\.exec\s*\(|\bexec\s*\(\s*[`\"']",
     "message": "child_process.exec() → OS command injection",
     "remediation": "Use execFile/spawn with an args array instead of exec()."},
    {"id": "php-cmdi", "category": "cmdi", "severity": "critical", "cwe": "CWE-78",
     "exts": [".php"], "pattern": r"\b(?:system|exec|passthru|shell_exec|popen|proc_open)\s*\(",
     "message": "PHP shell execution sink → command injection",
     "remediation": "Avoid shell calls with user input; use escapeshellarg() or native APIs."},
    {"id": "rb-cmdi", "category": "cmdi", "severity": "critical", "cwe": "CWE-78",
     "exts": [".rb"], "pattern": r"(?:`[^`]*#\{|system\s*\(|%x\[)",
     "message": "Ruby backticks/system with interpolation → command injection",
     "remediation": "Use system([...]) array form; never interpolate input into shell strings."},
    {"id": "go-cmdi", "category": "cmdi", "severity": "high", "cwe": "CWE-78",
     "exts": [".go"], "pattern": r"exec\.Command\s*\(\s*\"(?:sh|bash|cmd)\"",
     "message": "exec.Command invoking a shell → command injection risk",
     "remediation": "Call the binary directly with discrete args, not via a shell."},

    # ---------------- Code evaluation ----------------
    {"id": "py-eval", "category": "code_injection", "severity": "critical", "cwe": "CWE-95",
     "exts": [".py"], "pattern": r"\b(?:eval|exec)\s*\(",
     "message": "eval()/exec() on dynamic input → arbitrary code execution",
     "remediation": "Remove eval/exec; use ast.literal_eval or explicit dispatch."},
    {"id": "js-eval", "category": "code_injection", "severity": "critical", "cwe": "CWE-95",
     "exts": [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"],
     "pattern": r"\beval\s*\(|new\s+Function\s*\(",
     "message": "eval()/new Function() → arbitrary code execution",
     "remediation": "Avoid eval/Function; parse data with JSON.parse."},
    {"id": "php-eval", "category": "code_injection", "severity": "critical", "cwe": "CWE-95",
     "exts": [".php"], "pattern": r"\beval\s*\(|\bassert\s*\(\s*\$",
     "message": "eval()/assert() on input → code execution",
     "remediation": "Never eval request data."},

    # ---------------- SQL injection ----------------
    {"id": "py-sqli-concat", "category": "sqli", "severity": "high", "cwe": "CWE-89",
     "exts": [".py"],
     "pattern": r"(?:execute|executemany)\s*\(\s*f?[\"'].*(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE).*(?:\{|[\"']\s*(?:\+|%|\.format))",
     "message": "SQL built with string formatting/concatenation → SQL injection",
     "remediation": "Use parameterized queries (cursor.execute(sql, params))."},
    {"id": "js-sqli-concat", "category": "sqli", "severity": "high", "cwe": "CWE-89",
     "exts": [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"],
     "pattern": r"(?:query|execute)\s*\(\s*[`\"'].*(?:SELECT|INSERT|UPDATE|DELETE).*(?:\$\{|\"\s*\+|`\s*\+)",
     "message": "SQL built via template literal/concatenation → SQL injection",
     "remediation": "Use parameterized queries / prepared statements ('?' placeholders)."},
    {"id": "php-sqli", "category": "sqli", "severity": "high", "cwe": "CWE-89",
     "exts": [".php"], "pattern": r"(?:mysqli_query|->query|->exec)\s*\(.*\$_(?:GET|POST|REQUEST)",
     "message": "Request data concatenated into SQL query → SQL injection",
     "remediation": "Use prepared statements (PDO/mysqli bind_param)."},

    # ---------------- Deserialization ----------------
    {"id": "py-pickle", "category": "deserialization", "severity": "critical", "cwe": "CWE-502",
     "exts": [".py"], "pattern": r"\b(?:pickle|cPickle|_pickle|dill|yaml)\.(?:load|loads)\s*\(",
     "message": "pickle/yaml.load on untrusted data → insecure deserialization / RCE",
     "remediation": "Use yaml.safe_load and avoid pickle for untrusted input."},
    {"id": "php-unserialize", "category": "deserialization", "severity": "high", "cwe": "CWE-502",
     "exts": [".php"], "pattern": r"\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)",
     "message": "unserialize() on request data → object injection",
     "remediation": "Use json_decode; never unserialize client data."},
    {"id": "java-deser", "category": "deserialization", "severity": "high", "cwe": "CWE-502",
     "exts": [".java"], "pattern": r"new\s+ObjectInputStream\s*\(",
     "message": "Java ObjectInputStream → insecure deserialization",
     "remediation": "Avoid native serialization; use JSON with a type allowlist."},

    # ---------------- Path traversal / LFI ----------------
    {"id": "py-pathtrav", "category": "lfi", "severity": "high", "cwe": "CWE-22",
     "exts": [".py"], "pattern": r"open\s*\(\s*(?:.*\+|f[\"'].*\{).*(?:request|input|argv|params)",
     "message": "File path built from user input → path traversal",
     "remediation": "Resolve against a fixed base and validate with os.path.realpath()."},
    {"id": "php-include", "category": "lfi", "severity": "high", "cwe": "CWE-98",
     "exts": [".php"], "pattern": r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST)",
     "message": "Dynamic include() from request → LFI/RFI",
     "remediation": "Map input to an allowlist of file names; never include raw input."},

    # ---------------- XSS / template ----------------
    {"id": "js-xss-innerhtml", "category": "xss", "severity": "medium", "cwe": "CWE-79",
     "exts": [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".ejs"],
     "pattern": r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(",
     "message": "Unescaped DOM sink (innerHTML/document.write) → DOM XSS",
     "remediation": "Use textContent / framework escaping; sanitize HTML with DOMPurify."},
    {"id": "py-ssti", "category": "ssti", "severity": "high", "cwe": "CWE-94",
     "exts": [".py"], "pattern": r"render_template_string\s*\(|Template\s*\(\s*(?:.*\+|f[\"'])",
     "message": "Template built from input → server-side template injection",
     "remediation": "Render static templates with a context dict; never template raw input."},

    # ---------------- SSRF ----------------
    {"id": "py-ssrf", "category": "ssrf", "severity": "high", "cwe": "CWE-918",
     "exts": [".py"], "pattern": r"requests\.(?:get|post|put|request)\s*\(\s*(?:.*\+|f[\"'].*\{).*(?:request|input|params|argv)",
     "message": "Outbound request to a user-controlled URL → SSRF",
     "remediation": "Validate the host against an allowlist before fetching."},

    # ---------------- Weak crypto / hashing ----------------
    {"id": "weak-hash", "category": "weak_crypto", "severity": "medium", "cwe": "CWE-327",
     "exts": [".py", ".js", ".ts", ".php", ".java", ".rb", ".go"],
     "pattern": r"\b(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\"",
     "message": "Weak hash (MD5/SHA-1) — unfit for passwords or integrity",
     "remediation": "Use SHA-256+ for integrity and bcrypt/argon2/scrypt for passwords."},
    {"id": "weak-random", "category": "weak_crypto", "severity": "low", "cwe": "CWE-338",
     "exts": [".py", ".js", ".ts", ".php", ".java"],
     "pattern": r"\bMath\.random\s*\(|\brandom\.random\s*\(|new\s+Random\s*\(",
     "message": "Non-cryptographic RNG used — unsafe for tokens/secrets",
     "remediation": "Use secrets (Py) / crypto.randomBytes (Node) / SecureRandom (Java)."},
]

# Hardcoded-secret rules run on every source file regardless of extension.
SECRET_RULES = [
    {"id": "secret-aws-key", "category": "secrets", "severity": "high", "cwe": "CWE-798",
     "pattern": r"AKIA[0-9A-Z]{16}", "message": "Hardcoded AWS access key id",
     "remediation": "Move secrets to env vars / a secrets manager and rotate the key."},
    {"id": "secret-private-key", "category": "secrets", "severity": "high", "cwe": "CWE-798",
     "pattern": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
     "message": "Hardcoded private key material",
     "remediation": "Remove the key from source and rotate it."},
    {"id": "secret-generic-assign", "category": "secrets", "severity": "medium", "cwe": "CWE-798",
     "pattern": r"(?i)(?:api[_-]?key|secret|passwd|password|token)\s*[:=]\s*[\"'][A-Za-z0-9_\-/+]{16,}[\"']",
     "message": "Hardcoded credential/secret assigned in source",
     "remediation": "Load secrets from the environment, not source code."},
    {"id": "secret-slack-token", "category": "secrets", "severity": "high", "cwe": "CWE-798",
     "pattern": r"xox[baprs]-[0-9A-Za-z-]{10,}", "message": "Hardcoded Slack token",
     "remediation": "Revoke the token and move it to a secret store."},
]


def compile_rules():
    """Return (compiled_rules, compiled_secret_rules) with precompiled regexes."""
    def _c(rules):
        out = []
        for r in rules:
            try:
                rx = re.compile(r["pattern"])
            except re.error:
                continue
            out.append({**r, "_rx": rx})
        return out
    return _c(RULES), _c(SECRET_RULES)
