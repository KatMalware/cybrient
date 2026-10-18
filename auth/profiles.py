"""Authentication profiles — cookie-free by default, configured via env.

The scanner authenticates by setting two fields the whole tool fleet already
honours: ``scope.auth_header_name`` (the header) and ``scope.cookie`` (its
value). That one mechanism covers every scheme:

    bearer   → Authorization: Bearer <token>
    apikey   → <Header>: <key>           (e.g. X-API-Key)
    header   → <Header>: <value>         (arbitrary custom header)
    basic    → Authorization: Basic <base64(user:pass)>
    cookie   → Cookie: <value>           (opt-in; NOT the default)
    none     → no auth header at all     (the default pass)

Credentials come from environment variables only — never hardcoded, never
logged (see `redacted`). Two extra identity profiles (ID1/ID2) feed the
two-identity BOLA/IDOR executor.

Env schema (each identity shares the same field names under its prefix):

    primary identity → prefix CYBRIENT_AUTH
    identity #1      → prefix CYBRIENT_ID1
    identity #2      → prefix CYBRIENT_ID2

    <PREFIX>_KIND    = bearer|apikey|header|basic|cookie|none
    <PREFIX>_TOKEN   = <token>                 (bearer)
    <PREFIX>_HEADER  = <header name>           (apikey/header; default X-API-Key)
    <PREFIX>_VALUE   = <header value / api key>(apikey/header)
    <PREFIX>_COOKIE  = <cookie string>         (cookie)
    <PREFIX>_USER / <PREFIX>_PASS              (basic)
"""
from __future__ import annotations

import base64
import os
from dataclasses import dataclass


@dataclass
class AuthProfile:
    name: str = "unauthenticated"
    kind: str = "none"          # none|bearer|apikey|header|basic|cookie
    header_name: str = "Cookie"
    value: str = ""             # the full header value to send

    @property
    def authenticated(self) -> bool:
        return self.kind != "none" and bool(self.value)

    @property
    def uses_cookie(self) -> bool:
        return self.header_name.lower() == "cookie"

    def headers(self) -> dict:
        """Auth headers this profile contributes (empty when unauthenticated)."""
        return {self.header_name: self.value} if self.authenticated else {}

    def apply_to_scope(self, scope) -> None:
        """Wire this profile into the shared scope so every tool authenticates."""
        if not self.authenticated:
            return
        scope.cookie = self.value
        scope.auth_header_name = self.header_name

    def redacted(self) -> str:
        """Safe one-line description — never exposes the secret."""
        if not self.authenticated:
            return f"{self.name}: unauthenticated"
        v = self.value
        shown = v[-4:] if len(v) > 8 else ""
        masked = f"…{shown}" if shown else "<redacted>"
        return f"{self.name}: {self.kind} via {self.header_name} ({masked})"


def _profile_from_env(prefix: str, name: str) -> AuthProfile:
    kind = (os.environ.get(f"{prefix}_KIND", "") or "").strip().lower()
    if not kind or kind == "none":
        return AuthProfile(name=name, kind="none")

    if kind == "bearer":
        token = (os.environ.get(f"{prefix}_TOKEN", "") or "").strip()
        if not token:
            return AuthProfile(name=name, kind="none")
        return AuthProfile(name, "bearer", "Authorization", f"Bearer {token}")

    if kind in ("apikey", "header"):
        header = (os.environ.get(f"{prefix}_HEADER", "") or "X-API-Key").strip()
        value = (os.environ.get(f"{prefix}_VALUE", "") or "").strip()
        if not value:
            return AuthProfile(name=name, kind="none")
        return AuthProfile(name, kind, header, value)

    if kind == "basic":
        user = os.environ.get(f"{prefix}_USER", "") or ""
        pwd = os.environ.get(f"{prefix}_PASS", "") or ""
        if not user:
            return AuthProfile(name=name, kind="none")
        token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
        return AuthProfile(name, "basic", "Authorization", f"Basic {token}")

    if kind == "cookie":
        value = (os.environ.get(f"{prefix}_COOKIE", "") or "").strip()
        if not value:
            return AuthProfile(name=name, kind="none")
        return AuthProfile(name, "cookie", "Cookie", value)

    # Unknown kind → treat as unauthenticated (fail safe, never invent creds).
    return AuthProfile(name=name, kind="none")


def load_profiles_from_env():
    """Return (primary, identities) from environment variables.

    `identities` holds only the configured ID1/ID2 profiles (0, 1, or 2 of
    them) — the two-identity authorization executor needs 2.
    """
    primary = _profile_from_env("CYBRIENT_AUTH", "primary")
    identities = []
    for n in (1, 2):
        p = _profile_from_env(f"CYBRIENT_ID{n}", f"identity{n}")
        if p.authenticated:
            identities.append(p)
    return primary, identities
