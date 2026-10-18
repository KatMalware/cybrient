"""Loader + matching engine for the known-CVE database.

Catalog sources, merged at load (later sources extend/override earlier by id):
  1. vulndb/catalog.py          -- the curated, hand-maintained CVE list
  2. vulndb/cve_catalog.json    -- optional bulk feed (e.g. NVD-derived)

Everything is pure/offline here; the network lives in the tool that drives it.
"""
from __future__ import annotations

import json
import os
import re

_HERE = os.path.dirname(os.path.abspath(__file__))
_JSON_FEED = os.path.join(_HERE, "cve_catalog.json")

_CACHE: list | None = None


# ---------------------------------------------------------------------------
# Version comparison
# ---------------------------------------------------------------------------

def _parse_version(v: str) -> tuple:
    """Turn '2.14.1' / '7.2.34' / '1.0.0-rc2' into a comparable int tuple.

    Non-numeric trailers are dropped; '2.4' -> (2, 4). Returns () when nothing
    numeric is present so callers can treat it as 'unknown'.
    """
    if not v:
        return ()
    nums = re.findall(r"\d+", str(v))
    return tuple(int(n) for n in nums) if nums else ()


def _cmp(a: tuple, b: tuple) -> int:
    """Compare two version tuples, padding the shorter with zeros."""
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def version_in_range(version: str, affected: dict | None) -> bool:
    """True when `version` satisfies every bound in `affected`.

    `affected` keys (all optional, ANDed): lt, le, gt, ge  (version strings),
    and `versions` (list of exact-prefix matches, e.g. '2.4.49'). An empty /
    missing `affected` means 'any version of this product' (used by active
    probes that don't care about the version). An unparseable `version`
    returns False for range bounds (we don't guess).
    """
    if not affected:
        return True
    ver = _parse_version(version)

    exacts = affected.get("versions")
    if exacts:
        for e in exacts:
            pe = _parse_version(e)
            # prefix match: 2.4 matches 2.4.x
            if pe and ver[: len(pe)] == pe:
                return True
        # if only exact list given and none matched, fail
        if not any(k in affected for k in ("lt", "le", "gt", "ge")):
            return False

    if not ver:
        # range bounds exist but we couldn't parse the detected version
        return False
    if "lt" in affected and not _cmp(ver, _parse_version(affected["lt"])) < 0:
        return False
    if "le" in affected and not _cmp(ver, _parse_version(affected["le"])) <= 0:
        return False
    if "gt" in affected and not _cmp(ver, _parse_version(affected["gt"])) > 0:
        return False
    if "ge" in affected and not _cmp(ver, _parse_version(affected["ge"])) >= 0:
        return False
    return True


# ---------------------------------------------------------------------------
# Catalog loading
# ---------------------------------------------------------------------------

def _merge(into: dict, entries: list):
    for e in entries or []:
        cid = (e.get("id") or "").upper()
        if not cid:
            continue
        e = dict(e)
        e["id"] = cid
        into[cid] = {**into.get(cid, {}), **e}


def load_catalog(force: bool = False) -> list:
    """Return the merged, de-duplicated CVE catalog (cached per process)."""
    global _CACHE
    if _CACHE is not None and not force:
        return _CACHE
    merged: dict = {}
    try:
        from vulndb.catalog import CVES
        _merge(merged, CVES)
    except Exception:
        pass
    if os.path.exists(_JSON_FEED):
        try:
            with open(_JSON_FEED, encoding="utf-8") as fh:
                data = json.load(fh)
            _merge(merged, data.get("cves", data) if isinstance(data, dict) else data)
        except Exception:
            pass
    _CACHE = sorted(merged.values(), key=lambda c: (c.get("year", 0), c["id"]))
    return _CACHE


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def match_fingerprint(technologies: dict) -> list:
    """Given fingerprint output {tech: {version, ...}}, return the version-based
    CVEs that apply. Only fires when a product matches AND a parsed version
    falls in the affected range (no version -> no version-based claim)."""
    if not technologies:
        return []
    # index detected tech by normalised name -> version
    detected = {}
    for tech, meta in technologies.items():
        detected[_norm(tech)] = (meta or {}).get("version")

    hits = []
    for cve in load_catalog():
        if (cve.get("detect", {}).get("type")) != "version":
            continue
        prod = _norm(cve.get("product", ""))
        if prod not in detected:
            # also allow product aliases
            if not any(_norm(a) in detected for a in cve.get("product_aliases", [])):
                continue
            prod = next(_norm(a) for a in cve.get("product_aliases", [])
                        if _norm(a) in detected)
        ver = detected.get(prod)
        if ver is None:
            continue  # product present but version unknown -> can't assert
        if version_in_range(ver, cve.get("affected")):
            hits.append({**cve, "detected_version": ver})
    return hits


def active_probes() -> list:
    """Return all CVEs that carry a safe active probe definition."""
    return [c for c in load_catalog()
            if c.get("detect", {}).get("type") == "active"]


# ---------------------------------------------------------------------------
# Introspection
# ---------------------------------------------------------------------------

def by_year() -> dict:
    out: dict = {}
    for c in load_catalog():
        out.setdefault(c.get("year", 0), []).append(c["id"])
    return dict(sorted(out.items()))


def stats() -> dict:
    cat = load_catalog()
    from collections import Counter
    years = Counter(c.get("year") for c in cat)
    sev = Counter((c.get("severity") or "").lower() for c in cat)
    dtype = Counter(c.get("detect", {}).get("type") for c in cat)
    return {
        "total": len(cat),
        "year_min": min((y for y in years if y), default=None),
        "year_max": max((y for y in years if y), default=None),
        "by_year": dict(sorted(years.items())),
        "by_severity": dict(sev),
        "by_detect": dict(dtype),
    }
