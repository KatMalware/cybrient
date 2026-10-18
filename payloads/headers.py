"""
Security Headers Analysis Payload Dataset
For authorized security testing only.
"""

# Required security headers and their expected values
REQUIRED_HEADERS = {
    "Content-Security-Policy": {
        "severity": "high",
        "description": "Prevents XSS by restricting resource loading origins",
        "recommended": "default-src 'self'; script-src 'self'; style-src 'self'",
    },
    "Strict-Transport-Security": {
        "severity": "high",
        "description": "Enforces HTTPS connections",
        "recommended": "max-age=31536000; includeSubDomains; preload",
    },
    "X-Frame-Options": {
        "severity": "medium",
        "description": "Prevents clickjacking attacks",
        "recommended": "DENY or SAMEORIGIN",
    },
    "X-Content-Type-Options": {
        "severity": "medium",
        "description": "Prevents MIME type sniffing",
        "recommended": "nosniff",
    },
    "X-XSS-Protection": {
        "severity": "low",
        "description": "Browser XSS filter (deprecated but still useful)",
        "recommended": "1; mode=block",
    },
    "Referrer-Policy": {
        "severity": "low",
        "description": "Controls referrer information sent with requests",
        "recommended": "strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "severity": "low",
        "description": "Controls browser feature access",
        "recommended": "camera=(), microphone=(), geolocation=()",
    },
}

# Dangerous header values
DANGEROUS_VALUES = {
    "Access-Control-Allow-Origin": {
        "bad": ["*"],
        "severity": "high",
        "description": "Wildcard CORS allows any domain to read responses",
    },
    "Content-Security-Policy": {
        "bad": ["unsafe-inline", "unsafe-eval", "*"],
        "severity": "high",
        "description": "Weak CSP allows inline scripts or eval()",
    },
}

# Cookie security flags to check
COOKIE_FLAGS = {
    "HttpOnly": {
        "severity": "medium",
        "description": "Prevents JavaScript access to cookies",
    },
    "Secure": {
        "severity": "medium",
        "description": "Cookie only sent over HTTPS",
    },
    "SameSite": {
        "severity": "medium",
        "description": "CSRF protection via cookie scope",
        "bad_values": ["None"],
    },
}

# Headers that leak server information
LEAK_HEADERS = {
    "X-Powered-By": "high",
    "Server": "low",
    "X-AspNet-Version": "medium",
    "X-AspNetMvc-Version": "medium",
    "X-Generator": "low",
}
