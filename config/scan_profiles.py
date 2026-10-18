"""Scan-mode profiles — the single source of truth for what each depth does.

Three tiers, by design:

  quick     fast smoke test: core tools only, a handful of payloads each.
  standard  FULL tool coverage, but the CURATED (static) payload set only --
            every tool runs, yet not the whole payload corpus, so a standard
            scan is broad but quick.
  deep      everything standard does PLUS the premium layer: the full
            4267-payload encrypted DB per injection, active CVE probes,
            adaptive WAF bypass, subdomain brute force, RAG-grounded planning.

The CLI, the agent and payloads/payload_db.augment() all read these so the
behaviour is consistent everywhere, and the dashboard renders the comparison
straight from PROFILE_FEATURES.

`--evasion` forces the `full` payload policy in any mode (deep-level breadth
without having to switch mode).
"""
from __future__ import annotations

SCAN_PROFILES = {
    "quick": {
        "label": "Quick",
        "blurb": "Fast smoke test — core tools, minimal payloads.",
        "max_steps": 10,
        "tools": "core",            # core subset only
        "payload_policy": "minimal",  # first N payloads per category
        "payload_cap": 8,
    },
    "standard": {
        "label": "Standard",
        "blurb": "Full tool coverage with the curated payload set — broad and quick.",
        "max_steps": 80,
        "tools": "all",             # every registered tool runs
        "payload_policy": "curated",  # static lists only, no DB expansion
        "payload_cap": 0,
    },
    "deep": {
        "label": "Deep",
        "blurb": "Everything + premium: full payload DB, active CVE probes, WAF bypass, brute, RAG.",
        "max_steps": 150,
        "tools": "all",
        "payload_policy": "full",   # merge the full encrypted DB corpus
        "payload_cap": 60,
    },
}

# Premium capabilities and which tier unlocks them (drives the dashboard
# comparison table and the CLI banner). True = on for that tier.
PROFILE_FEATURES = [
    # (feature key, human label, {quick, standard, deep})
    ("all_tools",       "All 46 tools",                 {"quick": False, "standard": True,  "deep": True}),
    ("curated_payloads", "Curated payload set",         {"quick": True,  "standard": True,  "deep": True}),
    ("full_payload_db", "Full 4267-payload DB / tool",  {"quick": False, "standard": False, "deep": True}),
    ("dl_model",        "DL (char-CNN) corroboration",  {"quick": False, "standard": True,  "deep": True}),
    ("rag",             "RAG-grounded planning",        {"quick": False, "standard": True,  "deep": True}),
    ("cve_version",     "CVE version matching",         {"quick": False, "standard": True,  "deep": True}),
    ("cve_active",      "CVE active probes",            {"quick": False, "standard": False, "deep": True}),
    ("waf_bypass",      "Adaptive WAF bypass",          {"quick": False, "standard": False, "deep": True}),
    ("subdomain_brute", "Subdomain brute force",        {"quick": False, "standard": False, "deep": True}),
]


def get_profile(mode: str) -> dict:
    return SCAN_PROFILES.get((mode or "standard").lower(), SCAN_PROFILES["standard"])


def is_premium(mode: str, feature_key: str) -> bool:
    for key, _label, tiers in PROFILE_FEATURES:
        if key == feature_key:
            return bool(tiers.get((mode or "standard").lower(), False))
    return False


def payload_policy(mode: str, evasion: bool = False) -> str:
    """Effective payload policy: --evasion always forces 'full'."""
    if evasion:
        return "full"
    return get_profile(mode)["payload_policy"]
