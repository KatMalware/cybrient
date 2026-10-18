"""Host header injection probes and the evil marker host."""

EVIL_HOST = "evil-cybrient-test.com"

# Request-header permutations to try (header_name -> value uses EVIL_HOST).
VECTORS = [
    {"Host": EVIL_HOST},
    {"X-Forwarded-Host": EVIL_HOST},
    {"X-Host": EVIL_HOST},
    {"X-Forwarded-Server": EVIL_HOST},
    {"Forwarded": "host=" + EVIL_HOST},
]
