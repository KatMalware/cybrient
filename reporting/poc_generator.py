from agent.findings import Finding


def generate_curl_poc(finding: Finding) -> str:
    """Generate a curl command reproducing the finding."""
    if finding.parameter:
        return f"curl -g -v '{finding.url}&{finding.parameter}=CANARY_PAYLOAD'"
    return f"curl -g -v '{finding.url}'"


def generate_python_poc(finding: Finding) -> str:
    """Generate Python requests script reproducing the finding."""
    return f"""import requests

url = "{finding.url}"
response = requests.get(url)
print(f"Status: {{response.status_code}}")
print(response.text[:500])
"""


def generate_remediation(finding: Finding) -> str:
    """Generate remediation guidance based on category."""
    remediations = {
        "xss": "Implement context-aware HTML output encoding and strict Content Security Policy.",
        "sqli": "Use parameterized queries / prepared statements for all database operations.",
        "blind_sqli": "Use parameterized queries / prepared statements. Avoid concatenating user input into SQL strings.",
        "nosqli": "Sanitize and validate all user inputs. Use MongoDB query operators only server-side, never from user input. Use ODM libraries with schema validation.",
        "ssrf": "Implement strict URL allowlists and restrict outgoing network requests from server.",
        "cmdi": "Avoid shell execution functions. Use parameterized APIs that do not invoke a shell.",
        "ssti": "Sanitize input before passing to templates or use logic-less template engines.",
        "lfi": "Never pass user input directly to file system functions. Use an allowlist of permitted files. Disable PHP wrappers in production.",
        "csrf": "Implement Anti-CSRF tokens for all state-changing POST/PUT/DELETE endpoints.",
        "idor": "Enforce strict object-level access control checks on the server side.",
        "auth": "Implement account lockout, IP rate limiting, and robust authentication mechanisms.",
        "headers": "Configure missing security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options).",
        "http_smuggling": "Normalize HTTP parsing between front-end and back-end servers. Disable Transfer-Encoding chunked if not needed. Use HTTP/2 end-to-end.",
    }
    return remediations.get(finding.category.lower(), "Apply secure coding best practices and input validation.")
