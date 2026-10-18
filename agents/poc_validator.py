"""PoC validation tier — Shannon-style "No Exploit, No Report".

Promotes a finding to ``status = "exploited"`` ONLY when the evidence the
detection tools already captured during the scan demonstrates real impact
(a working proof-of-concept). Everything else is marked ``validated``
(tool-confirmed, but not a full impact PoC) or ``suspected`` (heuristic signal).

Deterministic and fully offline: it never launches new attacks — it classifies
what was already proven, so it is safe and repeatable. Wire it into the scan
right after ``agent.run()`` and before reporting; reports/CI can then gate on
the ``exploited`` tier for near-zero false positives.
"""
from __future__ import annotations

EXPLOITED = "exploited"
VALIDATED = "validated"
SUSPECTED = "suspected"


def _details(finding) -> dict:
    """The primary tool's `details` dict from a finding's evidence list."""
    for e in (getattr(finding, "evidence", None) or []):
        if isinstance(e, dict) and isinstance(e.get("details"), dict):
            return e["details"]
    return {}


def _ssrf_internal(details: dict):
    for e in (details.get("evidence") or []):
        if not isinstance(e, dict):
            continue
        # An out-of-band callback (OAST) is the strongest proof of blind SSRF;
        # internal-content reflection with an indicator is the in-band proof.
        if e.get("type") == "oast_interaction":
            return e
        if e.get("type") == "internal_access" and e.get("indicator"):
            return e
    return None


def exploited_reason(finding):
    """Return a short PoC description if the finding's OWN evidence demonstrates
    impact, else None. Conservative: unknown/thin evidence never promotes."""
    cat = (getattr(finding, "category", "") or "").lower()
    d = _details(finding)

    if cat in ("sqli", "blind_sqli"):
        sm = d.get("sqlmap") or {}
        ww = d.get("whitewidow") or {}
        if sm.get("sqlmap_vulnerable"):
            return "sqlmap confirmed SQL injection (DBMS fingerprinted)"
        if ww.get("whitewidow_vulnerable"):
            return "whitewidow confirmed SQL injection"
        if d.get("technique") == "error_based" and d.get("database_type"):
            return (f"error-based SQLi proven (DBMS={d.get('database_type')}, "
                    f"payload={d.get('payload')})")
        return None

    if cat == "ssrf":
        e = _ssrf_internal(d)
        if e:
            return (f"server returned internal content ('{e.get('indicator')}') "
                    f"for payload {e.get('payload')}")
        return None

    if cat in ("idor", "bola", "workflow_bola"):
        if d.get("path_idor") or d.get("list_exposure"):
            return ("access-controlled objects readable across IDs without "
                    "authorization (differential read demonstrated)")
        return None

    if cat == "info_disclosure":
        for dis in (d.get("disclosures") or []):
            if not isinstance(dis, dict):
                continue
            if dis.get("type") == "unauthenticated_api_exposure":
                sig = ", ".join(dis.get("indicators", []) or [])
                return (f"unauthenticated request returned sensitive data "
                        f"({sig}) from {dis.get('path')}")
            if dis.get("type") in ("env_file", "git_config", "config_json",
                                    "wp_config_backup", "svn_entries"):
                return f"sensitive file disclosed: {dis.get('path')}"
        return None

    if cat in ("xss", "dom_xss", "cmdi"):
        if (getattr(finding, "verification", "") or "").lower() == "confirmed":
            return f"{cat} payload executed / validated in context (confirmed)"
        return None

    if cat == "cve":
        for e in (getattr(finding, "evidence", None) or []):
            det = e.get("details") if isinstance(e, dict) else None
            if isinstance(det, dict) and det.get("validated"):
                return f"known CVE actively confirmed: {det.get('cve_id', '')}".strip()
        return None

    if cat == "open_redirect":
        for e in (d.get("evidence") or []):
            if isinstance(e, dict) and e.get("type") in ("open_redirect", "ssrf_redirect") \
                    and e.get("redirect_to"):
                return f"redirect to attacker-controlled {e.get('redirect_to')}"
        return None

    return None


class PoCValidator:
    """Assigns the exploited/validated/suspected tier to each finding."""

    def validate(self, findings) -> int:
        """Mutate each finding's ``status`` (and attach a ``poc`` for exploited
        ones). Returns the count promoted to ``exploited``."""
        promoted = 0
        for f in (findings or []):
            reason = exploited_reason(f)
            if reason:
                f.status = EXPLOITED
                if not getattr(f, "poc", ""):
                    f.poc = reason
                steps = list(getattr(f, "reproduction_steps", None) or [])
                if reason not in steps:
                    steps.append(reason)
                    try:
                        f.reproduction_steps = steps
                    except Exception:
                        pass
                promoted += 1
            elif (getattr(f, "verification", "") or "").lower() == "confirmed":
                f.status = VALIDATED
            elif getattr(f, "status", "open") in ("open", "", None):
                f.status = SUSPECTED
        return promoted
