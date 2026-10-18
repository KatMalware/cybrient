"""Clickjacking detection constants (framing-protection headers)."""

# A page is framable (clickjackable) if NONE of these protect it.
FRAME_PROTECT_HEADERS = ["x-frame-options", "content-security-policy"]

# CSP directive that provides framing protection.
CSP_FRAME_DIRECTIVE = "frame-ancestors"
