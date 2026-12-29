"""Active login engine — performs the login flow and captures a live session.

Where ``auth/profiles.py`` consumes STATIC credentials (a token or cookie you
already hold), this module performs the actual authentication flow so the
scanner can reach behind the login wall on its own: it POSTs credentials to a
login endpoint, optionally answers a TOTP/2FA challenge, captures the session
material the server hands back (a ``Set-Cookie`` session *or* a JSON bearer
token), verifies it works, and returns a live :class:`AuthProfile` that the
whole tool fleet already honours via ``scope.cookie`` / ``scope.auth_header_name``.

The captured session is then *materialised back into the same environment
schema* ``auth/profiles.py`` reads (``CYBRIENT_AUTH_* / CYBRIENT_ID1_* /
CYBRIENT_ID2_*``), so every downstream ``load_profiles_from_env()`` — including
the two-identity BOLA executor — authenticates with zero extra wiring.

Design guarantees:
  * Credentials come from the environment only — never hardcoded, never passed
    on argv (which would leak via the process list), never logged.
  * The captured token/cookie and the OTP are redacted in all output.
  * Fail-safe: any failure returns an unauthenticated profile (never invents a
    session), so a broken login downgrades to an anonymous scan instead of
    firing garbage auth at the target.
  * Fully offline / stdlib: TOTP is RFC-6238 computed in-process (no pyotp dep).

Env schema (prefix = CYBRIENT_AUTH | CYBRIENT_ID1 | CYBRIENT_ID2):

    <PREFIX>_KIND          = login                 (enables this engine)
    <PREFIX>_LOGIN_URL     = https://host/api/auth/login
    <PREFIX>_LOGIN_FORMAT  = json | form           (default json)
    <PREFIX>_LOGIN_USER_FIELD = email              (default "email")
    <PREFIX>_LOGIN_PASS_FIELD = password           (default "password")
    <PREFIX>_USER          = <username/email>      (secret)
    <PREFIX>_PASS          = <password>            (secret)
    <PREFIX>_LOGIN_EXTRA   = k=v,k2=v2             (static extra body fields)
    <PREFIX>_TOKEN_PATH    = authentication.token  (dot-path; "" → auto / cookie)
    <PREFIX>_TOKEN_HEADER  = Authorization         (default)
    <PREFIX>_TOKEN_PREFIX  = "Bearer "             (default; prepended for Authorization)
    <PREFIX>_OTP_FIELD     = totpToken             (body field; "" → no 2FA)
    <PREFIX>_OTP_URL       = https://host/api/2fa  ("" → same login_url, single step)
    <PREFIX>_OTP_PROVIDER  = totp | static
    <PREFIX>_OTP_SECRET    = <base32 TOTP seed>    (secret; provider=totp)
    <PREFIX>_OTP_STATIC    = <fixed code>          (secret; provider=static)
    <PREFIX>_VERIFY_URL    = https://host/api/auth/me   ("" → skip verify)
    <PREFIX>_VERIFY_EXPECT = <substring expected in an authed response>
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

import httpx

from auth.profiles import AuthProfile

__all__ = [
    "compute_totp", "LoginConfig", "LoginOutcome", "perform_login",
    "login_config_from_env", "establish_all_sessions",
]


# ---------------------------------------------------------------------------
# TOTP (RFC 6238) — computed in-process; no third-party dependency.
# ---------------------------------------------------------------------------
_DIGEST = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


def _b32pad(secret: str) -> str:
    s = (secret or "").strip().replace(" ", "").upper()
    return s + "=" * ((8 - len(s) % 8) % 8)


def compute_totp(secret_b32: str, *, step: int = 30, digits: int = 6,
                 digest: str = "sha1", at: Optional[float] = None) -> str:
    """RFC-6238 TOTP for a base32 shared secret. Deterministic given ``at``."""
    key = base64.b32decode(_b32pad(secret_b32))
    counter = int((time.time() if at is None else at) // step)
    algo = _DIGEST.get((digest or "sha1").lower(), hashlib.sha1)
    mac = hmac.new(key, struct.pack(">Q", counter), algo).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


# ---------------------------------------------------------------------------
# Login recipe (non-secret shape) + credentials (secret, from env only).
# ---------------------------------------------------------------------------
@dataclass
class LoginConfig:
    name: str = "primary"
    login_url: str = ""
    fmt: str = "json"                 # json | form
    user_field: str = "email"
    pass_field: str = "password"
    username: str = ""                # secret
    password: str = ""                # secret
    extra_fields: dict = field(default_factory=dict)

    # where the session comes back
    token_path: str = ""              # dot-path into JSON → bearer token; "" → auto, else cookie
    token_header: str = "Authorization"
    token_prefix: str = "Bearer "

    # optional 2FA / OTP second factor
    otp_field: str = ""               # body field name for the OTP; "" → no OTP
    otp_url: str = ""                 # distinct 2nd-step endpoint; "" → same login_url (single step)
    otp_provider: str = ""            # totp | static
    otp_secret: str = ""              # secret (totp)
    otp_static: str = ""              # secret (static)

    # verification
    verify_url: str = ""
    verify_expect: str = ""           # optional substring expected in an authed response

    @property
    def configured(self) -> bool:
        return bool(self.login_url and self.username)


@dataclass
class LoginOutcome:
    profile: AuthProfile
    ok: bool
    summary: str                      # always redaction-safe to print


# A conservative set of common token keys used for auto-detection.
_TOKEN_KEYS = ("token", "access_token", "accessToken", "jwt", "id_token",
               "idToken", "authToken", "sessionToken")


def _dig(obj, path: str):
    """Walk a dot-path (``a.b.0.c``) into nested dict/list JSON; None if absent."""
    cur = obj
    for part in (path or "").split("."):
        if part == "":
            continue
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
                continue
            except (ValueError, IndexError):
                return None
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _auto_token(obj, _depth: int = 0):
    """Best-effort: find an obvious bearer token in a JSON object (one level deep)."""
    if not isinstance(obj, dict) or _depth > 2:
        return None
    for k in _TOKEN_KEYS:
        v = obj.get(k)
        if isinstance(v, str) and len(v) >= 8:
            return v
    for v in obj.values():
        if isinstance(v, dict):
            t = _auto_token(v, _depth + 1)
            if t:
                return t
    return None


def _resolve_otp(cfg: LoginConfig) -> str:
    prov = (cfg.otp_provider or "").lower()
    if prov == "totp" and cfg.otp_secret:
        return compute_totp(cfg.otp_secret)
    if prov == "static" and cfg.otp_static:
        return cfg.otp_static
    return ""


def _build_body(cfg: LoginConfig, otp: str = "") -> dict:
    body = {cfg.user_field: cfg.username, cfg.pass_field: cfg.password}
    body.update(cfg.extra_fields or {})
    if otp and cfg.otp_field:
        body[cfg.otp_field] = otp
    return body


async def _post(client: httpx.AsyncClient, cfg: LoginConfig, url: str, body: dict):
    headers = {"Accept": "application/json"}
    if (cfg.fmt or "json").lower() == "form":
        return await client.post(url, data=body, headers=headers)
    return await client.post(url, json=body, headers=headers)


def _profile_from_response(cfg: LoginConfig, resp, client) -> AuthProfile:
    """Turn a completed login flow into an AuthProfile (bearer / header / cookie),
    or an unauthenticated profile when nothing usable came back."""
    # 1) JSON bearer/API token (explicit dot-path, else auto-detect).
    body_json = None
    if "json" in (resp.headers.get("content-type", "") or "").lower():
        try:
            body_json = resp.json()
        except Exception:
            body_json = None
    token = None
    if body_json is not None:
        if cfg.token_path:
            v = _dig(body_json, cfg.token_path)
            token = v if isinstance(v, str) and v else None
        elif not cfg.token_path:
            token = _auto_token(body_json)
    if token:
        is_auth_header = cfg.token_header.lower() == "authorization"
        value = f"{cfg.token_prefix}{token}" if is_auth_header else token
        return AuthProfile(cfg.name, "bearer" if is_auth_header else "header",
                           cfg.token_header, value)

    # 2) Set-Cookie session (prefer the accumulated client jar across redirects).
    pairs = list(client.cookies.items()) or list(getattr(resp, "cookies", {}).items())
    if pairs:
        return AuthProfile(cfg.name, "cookie", "Cookie",
                           "; ".join(f"{k}={v}" for k, v in pairs))

    return AuthProfile(name=cfg.name, kind="none")


async def _verify(client: httpx.AsyncClient, cfg: LoginConfig, profile: AuthProfile) -> bool:
    """Confirm the captured session actually works against a known authed URL."""
    if not cfg.verify_url:
        return False
    try:
        r = await client.get(cfg.verify_url, headers=profile.headers())
    except Exception:
        return False
    if r.status_code // 100 != 2:
        return False
    if cfg.verify_expect and cfg.verify_expect not in r.text:
        return False
    return True


async def perform_login(cfg: LoginConfig, *, verify_tls: bool = False,
                        transport=None) -> LoginOutcome:
    """Run the login flow and return a :class:`LoginOutcome`.

    ``transport`` lets tests inject an ``httpx.MockTransport`` so the whole flow
    is exercised with no network. Never raises: every failure path returns an
    unauthenticated outcome with a redaction-safe summary.
    """
    if not cfg.configured:
        return LoginOutcome(AuthProfile(name=cfg.name, kind="none"), False,
                            f"{cfg.name}: login not configured (need LOGIN_URL + USER)")

    kwargs = dict(timeout=15, follow_redirects=True, verify=verify_tls)
    if transport is not None:
        kwargs["transport"] = transport
    # NOTE: raw httpx client is deliberate — the login flow bootstraps the
    # session that the ScopeManager is built around, so no scope exists yet;
    # it only ever contacts the configured login/OTP URLs on the target.
    try:
        async with httpx.AsyncClient(**kwargs) as client:
            otp = _resolve_otp(cfg)
            single_step_otp = bool(otp and cfg.otp_field and not cfg.otp_url)

            resp = await _post(client, cfg, cfg.login_url,
                               _build_body(cfg, otp if single_step_otp else ""))

            # Distinct second-step OTP endpoint (carries step-1 cookies via the jar).
            if otp and cfg.otp_field and cfg.otp_url:
                resp = await _post(client, cfg, cfg.otp_url, {cfg.otp_field: otp})

            profile = _profile_from_response(cfg, resp, client)
            if not profile.authenticated:
                return LoginOutcome(
                    AuthProfile(name=cfg.name, kind="none"), False,
                    f"{cfg.name}: login failed (HTTP {resp.status_code}; "
                    f"no token or session returned)")

            verified = await _verify(client, cfg, profile)
            if cfg.verify_url and not verified:
                return LoginOutcome(
                    AuthProfile(name=cfg.name, kind="none"), False,
                    f"{cfg.name}: captured a session but verification against "
                    f"{cfg.verify_url} failed → treating as unauthenticated")

            tail = " (verified)" if verified else ""
            return LoginOutcome(profile, True, f"{profile.redacted()}{tail}")
    except Exception as exc:
        return LoginOutcome(AuthProfile(name=cfg.name, kind="none"), False,
                            f"{cfg.name}: login error ({type(exc).__name__})")


# ---------------------------------------------------------------------------
# Env wiring — build a LoginConfig and materialise the captured session back
# into the static env schema the rest of the fleet reads.
# ---------------------------------------------------------------------------
def login_config_from_env(prefix: str, name: str) -> LoginConfig:
    def g(key: str, default: str = "") -> str:
        return (os.environ.get(f"{prefix}_{key}", "") or default)

    extra = {}
    for part in g("LOGIN_EXTRA").split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip():
                extra[k.strip()] = v.strip()

    return LoginConfig(
        name=name,
        login_url=g("LOGIN_URL"),
        fmt=g("LOGIN_FORMAT", "json").lower(),
        user_field=g("LOGIN_USER_FIELD", "email"),
        pass_field=g("LOGIN_PASS_FIELD", "password"),
        username=g("USER"),
        password=g("PASS"),
        extra_fields=extra,
        token_path=g("TOKEN_PATH"),
        token_header=g("TOKEN_HEADER", "Authorization"),
        token_prefix=g("TOKEN_PREFIX", "Bearer "),
        otp_field=g("OTP_FIELD"),
        otp_url=g("OTP_URL"),
        otp_provider=g("OTP_PROVIDER").lower(),
        otp_secret=g("OTP_SECRET"),
        otp_static=g("OTP_STATIC"),
        verify_url=g("VERIFY_URL"),
        verify_expect=g("VERIFY_EXPECT"),
    )


def _export_profile_to_env(prefix: str, profile: AuthProfile) -> None:
    """Materialise a captured live session into the STATIC env schema so every
    downstream ``load_profiles_from_env()`` (tools + 2-identity BOLA) picks it
    up transparently. In-process only; never persisted, never logged."""
    if not profile.authenticated:
        os.environ[f"{prefix}_KIND"] = "none"
        return
    if profile.kind == "bearer":
        # value is "Bearer <tok>" → store the raw token under _TOKEN
        tok = profile.value.split(" ", 1)[1] if " " in profile.value else profile.value
        os.environ[f"{prefix}_KIND"] = "bearer"
        os.environ[f"{prefix}_TOKEN"] = tok
    elif profile.kind == "cookie":
        os.environ[f"{prefix}_KIND"] = "cookie"
        os.environ[f"{prefix}_COOKIE"] = profile.value
    else:  # header / apikey
        os.environ[f"{prefix}_KIND"] = "header"
        os.environ[f"{prefix}_HEADER"] = profile.header_name
        os.environ[f"{prefix}_VALUE"] = profile.value


async def establish_all_sessions(*, skip_primary: bool = False, verify_tls: bool = False,
                                 transport=None, log=None) -> list:
    """Perform every configured ``KIND=login`` flow (primary + ID1/ID2) and
    export the captured sessions into the env so the whole fleet authenticates.

    Returns the list of :class:`LoginOutcome` (for logging). Safe by design:
    a failed login downgrades that identity to ``KIND=none`` (unauthenticated)
    and never aborts the scan.
    """
    outcomes = []
    for prefix, name in (("CYBRIENT_AUTH", "primary"),
                         ("CYBRIENT_ID1", "identity1"),
                         ("CYBRIENT_ID2", "identity2")):
        if (os.environ.get(f"{prefix}_KIND", "") or "").strip().lower() != "login":
            continue
        if prefix == "CYBRIENT_AUTH" and skip_primary:
            continue
        outcome = await perform_login(login_config_from_env(prefix, name),
                                      verify_tls=verify_tls, transport=transport)
        _export_profile_to_env(prefix, outcome.profile)
        outcomes.append(outcome)
        if log:
            log(outcome.summary)
    return outcomes
