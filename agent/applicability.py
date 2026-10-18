"""Context-aware attack applicability policy.

Given a typed `Endpoint` (see agent.endpoint_inventory), this module decides
WHICH vulnerability tests make sense for it and WHY — the opposite of firing
every payload family at every URL. It does two things:

  classify(ep)          -> an endpoint purpose (login, search, object_lookup,
                           file_upload, admin, static, graphql, redirect, ...)
                           inferred from path tokens, parameters, method and
                           content type (evidence, not URL names alone).

  plan_for_endpoint(ep) -> a list of TestDecision records: the tests selected
                           for this endpoint (status="planned") AND the ones
                           deliberately skipped/blocked, each with a reason.

The planner executes only status=="planned" decisions. Tests that need
preconditions the engine can't satisfy (e.g. IDOR needs two authorized
identities) are returned as status=="blocked" so they appear in the decision
trace but are never fired — so we never claim IDOR from a status code alone.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from agent.endpoint_inventory import Endpoint, Param, QUERY, FORM, JSON, PATH


# ---- endpoint classes ----
STATIC = "static"
LOGIN = "login"
LOGOUT = "logout"
REGISTER = "registration"
PASSWORD_RESET = "password_reset"
MFA = "mfa"
PROFILE = "profile"
SEARCH = "search"
OBJECT_LOOKUP = "object_lookup"
READ_API = "read_api"
FILE_UPLOAD = "file_upload"
FILE_DOWNLOAD = "file_download"
ADMIN = "admin"
TRANSACTION = "transaction"
GRAPHQL = "graphql"
REDIRECT = "redirect"
WEBHOOK = "webhook"
UNKNOWN = "unknown"


@dataclass
class TestDecision:
    tool: str
    applicable: bool
    status: str            # planned | skipped | blocked
    reason: str
    param: Optional[str] = None
    location: Optional[str] = None
    method: str = "GET"


_STATIC_EXT = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".pdf", ".mp4", ".webm",
    ".mp3", ".zip", ".gz", ".txt", ".md",
)

_SEARCH_PARAMS = {"q", "query", "search", "term", "keyword", "s", "filter", "find"}
_CRED_PARAMS = {"email", "username", "user", "login", "userid", "user_name"}
_ID_PARAMS = {"id", "uid", "user_id", "userid", "order_id", "orderid", "pid",
              "oid", "account_id", "object_id", "doc_id", "item_id"}
_FILE_PARAMS = {"file", "filename", "path", "doc", "document", "page", "include",
                "template", "view", "download", "attachment"}
_URL_PARAMS = {"url", "to", "redirect", "redirect_uri", "next", "return",
               "returnurl", "dest", "destination", "continue", "callback", "u"}

# Structural/control fields that are never themselves an injection sink.
NON_INJECTABLE = {"submit", "login", "change", "upload", "send", "btnclear",
                  "btnsign", "create_db", "user_token", "uploaded", "step",
                  "max_file_size", "csrf_token", "csrfmiddlewaretoken", "_token",
                  "authenticity_token"}


def _tokens(path: str) -> str:
    return path.lower()


def _has(path: str, *subs) -> bool:
    p = path.lower()
    return any(s in p for s in subs)


def _param_names(ep: Endpoint) -> set[str]:
    return {p.name.lower() for p in ep.params}


def classify(ep: Endpoint) -> str:
    path = ep.path or "/"
    names = _param_names(ep)

    # Static assets first — never attack these.
    if any(path.lower().endswith(ext) for ext in _STATIC_EXT):
        return STATIC

    if _has(path, "graphql", "graphiql"):
        return GRAPHQL

    # Auth family (evidence: path tokens and/or credential params).
    if _has(path, "logout", "signout", "log-out", "sign-out"):
        return LOGOUT
    if _has(path, "register", "signup", "sign-up", "create-account"):
        return REGISTER
    if _has(path, "reset", "forgot", "recover") and (
        "password" in path.lower() or names & {"token", "email"}
    ):
        return PASSWORD_RESET
    if _has(path, "mfa", "2fa", "otp", "totp", "verify-code", "verify_code"):
        return MFA
    if _has(path, "login", "signin", "sign-in", "authenticate", "session") or (
        names & _CRED_PARAMS and ("password" in names or ep.method == "POST")
    ):
        return LOGIN

    # File handling.
    if _has(path, "upload", "import") and ep.method in ("POST", "PUT"):
        return FILE_UPLOAD
    if _has(path, "download", "export", "attachment") or (names & _FILE_PARAMS):
        return FILE_DOWNLOAD

    if _has(path, "webhook", "callback", "notify"):
        return WEBHOOK
    if (names & _URL_PARAMS) or _has(path, "redirect"):
        return REDIRECT

    if _has(path, "admin", "manage", "dashboard", "console", "panel",
            "superuser", "/root"):
        return ADMIN
    if _has(path, "checkout", "payment", "/pay", "transfer", "purchase",
            "basket", "cart", "order", "invoice", "billing"):
        return TRANSACTION
    if _has(path, "profile", "/me", "account", "settings"):
        return PROFILE

    # Search (path token or a search-like query param).
    if _has(path, "search", "find", "filter", "query") or (names & _SEARCH_PARAMS):
        return SEARCH

    # Object lookup (id-ish param, or trailing numeric path segment).
    last = path.rstrip("/").split("/")[-1] if path else ""
    if (names & _ID_PARAMS) or last.isdigit():
        return OBJECT_LOOKUP

    if _has(path, "/api", "/rest", "/v1", "/v2", "/v3"):
        return READ_API

    return UNKNOWN


def _pick(ep: Endpoint, locations, names=None) -> Optional[Param]:
    """First parameter in the given locations (optionally name-matching).

    Control/structural fields (submit, CSRF tokens, …) are never returned —
    they are not injection sinks.
    """
    for p in ep.params:
        if p.location not in locations:
            continue
        if p.name.lower() in NON_INJECTABLE:
            continue
        if names and p.name.lower() not in names:
            continue
        return p
    return None


def _first_injectable(ep: Endpoint) -> Optional[Param]:
    return _pick(ep, (QUERY, FORM, JSON))


def plan_for_endpoint(ep: Endpoint, identities: int = 0) -> list[TestDecision]:
    """Return the full decision list (planned + skipped/blocked) for `ep`.

    `identities` = number of authorized test identities configured; authz/IDOR
    tests need >=2 and are otherwise returned as blocked (never fired).
    """
    cls = ep.classification or classify(ep)
    ep.classification = cls
    out: list[TestDecision] = []

    def plan(tool, reason, param=None, location=None):
        out.append(TestDecision(tool, True, "planned", reason, param, location, ep.method))

    def skip(tool, reason):
        out.append(TestDecision(tool, False, "skipped", reason, method=ep.method))

    def block(tool, reason):
        out.append(TestDecision(tool, False, "blocked", reason, method=ep.method))

    inj = _first_injectable(ep)

    # ---------------- static: attack nothing ----------------
    if cls == STATIC:
        skip("*", "static asset — no server-side input sink")
        return out

    # ---------------- auth family ----------------
    if cls in (LOGIN, REGISTER):
        plan("auth", "authentication endpoint — bounded, cookie-free checks for "
                     "rate limiting, error-message discrepancy and account enumeration")
        cred = _pick(ep, (FORM, JSON, QUERY), _CRED_PARAMS) or inj
        if cred:
            plan("sqli", "credential field reaches an authentication query — test "
                         "SQLi / auth-bypass", cred.name, cred.location)
            plan("nosqli", "credential field may reach a NoSQL auth query ($ne/$gt)",
                 cred.name, cred.location)
        else:
            skip("sqli", "no credential/injectable parameter observed")
        if ep.method in ("POST", "PUT"):
            plan("csrf", "state-changing auth endpoint — check anti-CSRF token / SameSite")
        skip("xss", "no reflected output context on an auth endpoint")
        block("bola", "not an object-scoped resource")
        return out

    if cls == PASSWORD_RESET:
        plan("business_logic", "reset workflow — test token lifecycle, expiry and "
                               "single-use (bounded)")
        plan("rate_limit", "reset request endpoint — check for missing rate limiting")
        block("bola", "token→identity binding needs two authorized identities (not configured)")
        return out

    if cls == MFA:
        plan("rate_limit", "OTP/MFA endpoint — check for missing attempt throttling (bounded)")
        plan("business_logic", "MFA workflow — test code lifecycle / single-use")
        return out

    if cls == LOGOUT:
        plan("csrf", "logout is state-changing — check CSRF protection")
        skip("*", "logout carries no injectable sink")
        return out

    # ---------------- search ----------------
    if cls == SEARCH:
        target = _pick(ep, (QUERY, FORM, JSON), _SEARCH_PARAMS) or inj
        if target:
            plan("xss", "user input reflected into search results — test reflected XSS "
                        "(confirmed only via executable-context reflection)",
                 target.name, target.location)
            plan("sqli", "search parameter commonly reaches a backend query",
                 target.name, target.location)
            plan("nosqli", "search parameter may reach a document-store query",
                 target.name, target.location)
        else:
            skip("*", "search endpoint but no controllable parameter observed")
        return out

    # ---------------- object lookup / resource API ----------------
    if cls in (OBJECT_LOOKUP, READ_API):
        idp = _pick(ep, (QUERY, FORM, JSON, PATH), _ID_PARAMS) or inj
        if identities >= 2:
            plan("bola", "object-scoped resource with 2 identities — compare cross-"
                         "identity access (BOLA), evidence-based", idp.name if idp else None,
                 idp.location if idp else None)
        else:
            block("bola", "IDOR/BOLA requires two authorized identities — not configured, "
                          "not tested (status alone is not proof)")
        if idp and idp.location in (QUERY, FORM, JSON):
            plan("sqli", "object id reaches a lookup query", idp.name, idp.location)
        skip("xss", "object id is not reflected into an HTML context")
        return out

    # ---------------- files ----------------
    if cls == FILE_UPLOAD:
        plan("file_upload", "upload endpoint — test type/size validation & filename "
                            "handling with a harmless test file")
        skip("*", "upload endpoint — injection families not applicable without evidence")
        return out

    if cls == FILE_DOWNLOAD:
        fp = _pick(ep, (QUERY, FORM, JSON), _FILE_PARAMS) or inj
        if fp:
            plan("lfi", "filename/path parameter may reach the filesystem — test path "
                        "traversal (read-only canaries)", fp.name, fp.location)
        else:
            skip("lfi", "no filename/path parameter observed")
        return out

    # ---------------- redirect / SSRF surface ----------------
    if cls in (REDIRECT, WEBHOOK):
        up = _pick(ep, (QUERY, FORM, JSON), _URL_PARAMS) or inj
        if up:
            plan("open_redirect", "URL-valued parameter — test open redirect",
                 up.name, up.location)
            plan("ssrf", "URL-valued parameter may be fetched server-side — controlled, "
                         "non-destructive SSRF check only", up.name, up.location)
        else:
            skip("*", "redirect/webhook endpoint but no URL-valued parameter observed")
        return out

    # ---------------- admin / transaction / profile / graphql ----------------
    if cls == ADMIN:
        plan("headers", "verify security headers on an admin surface")
        plan("auth", "check the authorization boundary (reachability only — no "
                     "privileged or destructive actions)")
        skip("*", "no destructive/privileged actions without explicit authorization")
        return out

    if cls == TRANSACTION:
        plan("business_logic", "transaction endpoint — test price/quantity tampering "
                               "and workflow integrity")
        if ep.method in ("POST", "PUT"):
            plan("csrf", "state-changing transaction — check CSRF protection")
        if identities >= 2:
            plan("bola", "transaction resource with 2 identities — compare cross-"
                         "identity ownership access (BOLA)")
        else:
            block("bola", "resource ownership check needs two authorized identities")
        return out

    if cls == PROFILE:
        if inj:
            plan("xss", "profile field may reflect into the page — test reflected XSS",
                 inj.name, inj.location)
        if identities >= 2:
            plan("bola", "profile resource with 2 identities — compare cross-user "
                         "access (BOLA)")
        else:
            block("bola", "cross-user profile access needs two authorized identities")
        return out

    if cls == GRAPHQL:
        plan("graphql", "GraphQL endpoint — test introspection exposure and query abuse")
        return out

    # ---------------- unknown: low-risk only ----------------
    plan("fingerprint", "unknown purpose — low-risk fingerprinting to gather evidence")
    plan("headers", "unknown purpose — passive security-header check")
    skip("sqli", "unknown endpoint — no evidence of an input sink; no payload fan-out")
    skip("xss", "unknown endpoint — no reflected input context observed")
    return out


def plan_report(inventory, identities: int = 0) -> str:
    """Human-readable decision trace for a dry run (no requests sent)."""
    lines = [f"CONTEXT-AWARE TEST PLAN — {len(inventory)} endpoint(s), "
             f"{identities} authorized identit{'y' if identities == 1 else 'ies'} configured", "=" * 72]
    for ep in sorted(inventory, key=lambda e: (e.path, e.method)):
        cls = classify(ep)
        ep.classification = cls
        decisions = plan_for_endpoint(ep, identities)
        planned = [d for d in decisions if d.status == "planned"]
        skipped = [d for d in decisions if d.status != "planned"]
        pstr = ", ".join(
            f"{d.tool}" + (f"({d.param})" if d.param else "") for d in planned
        ) or "—"
        lines.append(f"\n[{ep.method}] {ep.path}  →  class={cls}  (src={ep.source})")
        plist = ",".join(f"{p.name}:{p.location}" for p in ep.params) or "none"
        lines.append(f"    params: {plist}")
        lines.append(f"    PLAN:   {pstr}")
        for d in skipped:
            lines.append(f"    skip {d.tool:14s} [{d.status}] — {d.reason}")
    return "\n".join(lines)
