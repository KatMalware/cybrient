"""Missing / weak rate-limiting detection signals.

Strategy: send a burst of identical requests to a sensitive endpoint and check
whether the server ever throttles (HTTP 429, Retry-After, lockout wording). If
a login-like endpoint absorbs the whole burst with 2xx/4xx and never throttles,
that's a credential-stuffing / brute-force exposure.
"""

# How many requests to fire in the burst, and the concurrency.
BURST = 18
CONCURRENCY = 6

# Endpoint path hints that make missing throttling high-impact.
SENSITIVE_HINTS = [
    "login", "signin", "sign-in", "auth", "token", "oauth",
    "password", "reset", "forgot", "otp", "verify", "2fa", "mfa",
    "register", "signup", "api/login", "sessions",
]

# A throttle response — any of these means rate limiting IS present.
THROTTLE_STATUS = {429, 503}

THROTTLE_SIGNATURES = [
    "too many requests",
    "rate limit",
    "rate-limit",
    "ratelimit",
    "slow down",
    "try again later",
    "temporarily locked",
    "account locked",
    "retry-after",
    "x-ratelimit",
]
