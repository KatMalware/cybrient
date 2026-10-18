"""Runtime loader for the (optionally encrypted) payload database.

Resolution order:
  1. Encrypted corpus datasets/attacks_expanded.enc  (decrypted in memory with
     the AES-GCM key from env CYBRIENT_PAYLOAD_KEY or datasets/payload_db.key)
  2. Plaintext expanded corpus datasets/attacks_expanded.jsonl
  3. Original datasets/attacks.jsonl

Everything is decrypted only into memory; the plaintext corpus is never written
back to disk. Safe/graceful: any failure falls through to the next source.

    from payloads.payload_db import load_all, payloads_for
    records = load_all()                 # [{text,label,...}, ...]
    sqli = payloads_for("sqli")          # just the sqli strings
"""
from __future__ import annotations

import base64
import json
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
_DATASETS = os.path.join(os.path.dirname(_HERE), "datasets")
ENC = os.path.join(_DATASETS, "attacks_expanded.enc")
EXPANDED = os.path.join(_DATASETS, "attacks_expanded.jsonl")
ORIGINAL = os.path.join(_DATASETS, "attacks.jsonl")
KEY_FILE = os.path.join(_DATASETS, "payload_db.key")


def _get_key() -> bytes | None:
    k = os.environ.get("CYBRIENT_PAYLOAD_KEY")
    if not k and os.path.exists(KEY_FILE):
        try:
            k = open(KEY_FILE).read().strip()
        except Exception:
            k = None
    if not k:
        return None
    try:
        return base64.b64decode(k)
    except Exception:
        return None


def _decrypt_corpus() -> str | None:
    key = _get_key()
    if not key or not os.path.exists(ENC):
        return None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        raw = open(ENC, "rb").read()
        nonce, ct = raw[:12], raw[12:]
        return AESGCM(key).decrypt(nonce, ct, b"cybrient-payload-db").decode("utf-8")
    except Exception:
        return None


def _parse_jsonl(text: str) -> list:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            continue
    return out


_CACHE = None  # memoized records (decrypt/parse once per process)


def load_all() -> list:
    """Return all payload records from the best available source (cached)."""
    global _CACHE
    if _CACHE is not None:
        return _CACHE
    recs = []
    dec = _decrypt_corpus()
    if dec is not None:
        recs = _parse_jsonl(dec)
    else:
        for path in (EXPANDED, ORIGINAL):
            if os.path.exists(path):
                try:
                    with open(path, encoding="utf-8") as fh:
                        recs = _parse_jsonl(fh.read())
                    break
                except Exception:
                    continue
    _CACHE = recs
    return recs


def augment(static_payloads, category, scope=None, cap: int = None) -> list:
    """Scan-mode-aware payload source for a tool. Policy comes from the scan
    profile (config/scan_profiles.py), via scope.scan_mode + scope.evasion:

      minimal  (quick)    -> first few static payloads only
      curated  (standard) -> the full static list, no DB expansion
                             (every tool runs, but NOT the whole corpus)
      full     (deep /    -> static originals + up to `cap` extra payloads from
                --evasion)   the huge encrypted DB for this category

    Originals always come first so detection stays stable; de-duped; graceful
    fallback to mutator-expansion if the DB isn't built."""
    base = list(static_payloads or [])
    mode = getattr(scope, "scan_mode", "standard")
    evasion = bool(getattr(scope, "evasion", False))

    try:
        from config.scan_profiles import payload_policy, get_profile
        policy = payload_policy(mode, evasion)
        prof = get_profile(mode)
    except Exception:
        policy = "full" if evasion else "curated"
        prof = {"payload_cap": 50}

    if policy == "minimal":
        n = prof.get("payload_cap") or 8
        return base[:n]
    if policy != "full":
        return base  # curated: static list as-is

    # full: merge the DB corpus for this category
    if cap is None:
        cap = prof.get("payload_cap") or 50
    extra = payloads_for(category)
    if not extra:
        try:
            from payloads.mutators import expand
            return expand(base, category)
        except Exception:
            return base
    seen = set(base)
    out = list(base)
    added = 0
    for p in extra:
        if p in seen:
            continue
        seen.add(p)
        out.append(p)
        added += 1
        if added >= cap:
            break
    return out


def payloads_for(category: str) -> list:
    """Return the payload strings for one attack category."""
    cat = (category or "").lower()
    return [r["text"] for r in load_all()
            if isinstance(r, dict) and (r.get("label") or "").lower() == cat and r.get("text")]


def stats() -> dict:
    recs = load_all()
    from collections import Counter
    by_label = Counter(r.get("label") for r in recs)
    source = ("encrypted" if _decrypt_corpus() is not None
              else "expanded" if os.path.exists(EXPANDED)
              else "original")
    return {"total": len(recs), "categories": len(by_label), "source": source}
