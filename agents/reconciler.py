"""Finding reconciliation + exploitation queue — Shannon-style triage.

On a real target several tools independently flag the *same* underlying issue
(e.g. ``sqli`` and ``blind_sqli`` on the same endpoint+parameter), and the
operator drowns in near-duplicates. This module does two deterministic,
offline passes over the finding list:

  1. :meth:`Reconciler.reconcile` — groups findings by *(canonical category,
     host, path, parameter)* and merges each group into ONE finding with the
     combined evidence, the strongest severity/verification, and — when two or
     more independent reports corroborate the same issue — a one-notch
     confidence boost (independent confirmation is real signal).

  2. :meth:`Reconciler.build_queue` — emits a single priority-ordered
     "what to exploit first" queue, ranked by PoC tier (exploited > validated >
     suspected) → severity → confidence → corroboration.

Run reconcile BEFORE the PoC validator (so tiers score on the merged evidence)
and build the queue AFTER it. Pure and repeatable: it never launches attacks,
only re-organises what the scan already found.
"""
from __future__ import annotations

from urllib.parse import urlparse

# Categories that are the same issue class under a different tool's name.
# Grouping only ever merges within the SAME (host, path, parameter), so folding
# these together on one endpoint is safe — it collapses the one real bug.
_CAT_ALIAS = {
    "blind_sqli": "sqli",
    "time_based_sqli": "sqli",
    "error_based_sqli": "sqli",
    "dom_xss": "xss",
    "reflected_xss": "xss",
    "stored_xss": "xss",
    "bola": "idor",
    "workflow_bola": "idor",
}

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CONF_RANK = {"high": 0, "medium": 1, "low": 2}
_TIER_RANK = {"exploited": 0, "validated": 1, "suspected": 2, "open": 3, "": 3}
_CONF_ORDER = ["low", "medium", "high"]


def _canon_cat(cat: str) -> str:
    c = (cat or "").strip().lower()
    return _CAT_ALIAS.get(c, c)


def _group_key(f):
    p = urlparse(getattr(f, "url", "") or "")
    host = (p.hostname or "").lower()
    path = (p.path or "").rstrip("/").lower()
    param = (getattr(f, "parameter", "") or "").strip()
    return (_canon_cat(getattr(f, "category", "")), host, path, param)


def _sev_rank(f) -> int:
    return _SEV_RANK.get((getattr(f, "severity", "") or "").lower(), 5)


def _conf_rank(f) -> int:
    return _CONF_RANK.get((getattr(f, "confidence", "") or "").lower(), 3)


def _verif_rank(f) -> int:
    return 0 if (getattr(f, "verification", "") or "").lower() == "confirmed" else 1


def _bump_conf(conf: str) -> str:
    """Raise confidence one notch (low→medium→high), capped at high."""
    c = (conf or "").lower()
    if c not in _CONF_ORDER:
        return "medium"
    return _CONF_ORDER[min(len(_CONF_ORDER) - 1, _CONF_ORDER.index(c) + 1)]


def _best(members):
    """The representative finding: strongest severity, then confidence, then
    verification. Deterministic for a stable queue."""
    return sorted(members, key=lambda f: (_sev_rank(f), _conf_rank(f), _verif_rank(f)))[0]


def _recon_meta(finding) -> dict:
    for e in (getattr(finding, "evidence", None) or []):
        if isinstance(e, dict) and e.get("type") == "reconciliation":
            return e
    return {}


class Reconciler:
    """Merge corroborating findings and order them into an exploitation queue."""

    def reconcile(self, findings) -> list:
        """Return a new, de-duplicated finding list. Each group of findings that
        share (canonical category, host, path, parameter) collapses into one
        finding carrying the union of evidence; corroborated groups get a
        confidence bump. Singletons pass through untouched."""
        if not findings:
            return list(findings or [])

        groups: dict = {}
        order: list = []
        for f in findings:
            k = _group_key(f)
            if k not in groups:
                groups[k] = []
                order.append(k)
            groups[k].append(f)

        merged = []
        for k in order:
            members = groups[k]
            base = _best(members)
            if len(members) > 1:
                # Union of evidence (preserve order, drop exact repeats).
                combined = []
                for m in members:
                    for e in (getattr(m, "evidence", None) or []):
                        if e not in combined:
                            combined.append(e)
                # Independent corroboration = ≥2 reports with distinct identity.
                identities = {(_canon_cat(m.category), (m.title or "").strip())
                              for m in members}
                corroborated = len(identities) >= 2
                sources = sorted({(m.category or "").strip() for m in members})

                base.evidence = combined
                base.severity = sorted(members, key=_sev_rank)[0].severity  # strongest
                if any((m.verification or "").lower() == "confirmed" for m in members):
                    base.verification = "confirmed"
                if any(getattr(m, "status", "") == "exploited" for m in members):
                    base.status = "exploited"
                if corroborated:
                    base.confidence = _bump_conf(base.confidence)
                base.evidence.append({
                    "type": "reconciliation",
                    "merged_count": len(members),
                    "corroborated": corroborated,
                    "sources": sources,
                })
            merged.append(base)

        # Keep the stored list itself in a sensible (severity-first) order.
        merged.sort(key=lambda f: (_sev_rank(f), _conf_rank(f)))
        return merged

    def build_queue(self, findings) -> list:
        """Priority-ordered 'exploit this first' queue (list of plain dicts,
        serialisable into state.json / reports / the dashboard)."""
        items = []
        for f in (findings or []):
            status = (getattr(f, "status", "") or "open").lower()
            meta = _recon_meta(f)
            items.append({
                "title": getattr(f, "title", ""),
                "category": getattr(f, "category", ""),
                "severity": (getattr(f, "severity", "") or "").lower(),
                "confidence": (getattr(f, "confidence", "") or "").lower(),
                "status": status,
                "url": getattr(f, "url", ""),
                "parameter": getattr(f, "parameter", "") or "",
                "poc": getattr(f, "poc", "") or "",
                "corroborated": bool(meta.get("corroborated")),
                "merged_count": int(meta.get("merged_count", 1) or 1),
                "reason": self._reason(status, f),
                # sort key (not serialised downstream consumers rely on `rank`)
                "_sort": (_TIER_RANK.get(status, 3), _sev_rank(f), _conf_rank(f),
                          0 if meta.get("corroborated") else 1),
            })
        items.sort(key=lambda it: it.pop("_sort"))
        for i, it in enumerate(items, 1):
            it["rank"] = i
        return items

    @staticmethod
    def _reason(status: str, f) -> str:
        if status == "exploited":
            return getattr(f, "poc", "") or "working proof-of-concept demonstrated"
        if status == "validated":
            return "tool-confirmed (no full exploit PoC) — verify impact manually"
        return "heuristic signal — needs manual confirmation before exploiting"
