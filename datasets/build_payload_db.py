"""Build an expanded + optionally encrypted payload database.

For authorized security testing with the Cybrient framework. Two things:

1. EXPAND: every payload in attacks.jsonl is grown into its WAF-evasion
   (tamper) variants via payloads/mutators.py — equivalent forms the target
   still executes but whose byte pattern dodges common WAF signatures. This
   turns the ~850-payload corpus into several thousand, giving the scanner
   much broader coverage against filtered targets you own / are authorized to
   test. (These are transformations of the project's existing payloads, not
   new exploits.)

2. ENCRYPT-AT-REST (optional, --encrypt): the resulting corpus is stored
   AES-GCM encrypted so the payload database isn't sitting on disk in
   plaintext; payloads/payload_db.py decrypts it into memory at runtime. NOTE:
   this is at-rest protection of the corpus file — it does NOT make the
   individual payloads "encrypted" on the wire (an encrypted injection string
   is inert because the target can't decrypt it).

Run from the project root:
    python datasets/build_payload_db.py                 # -> attacks_expanded.jsonl
    python datasets/build_payload_db.py --encrypt       # + attacks_expanded.enc (+ .key)
"""
from __future__ import annotations

import json
import os
import sys

# Make the project root importable when run as a plain script.
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from payloads.mutators import mutate  # noqa: E402

SRC = os.path.join(_HERE, "attacks.jsonl")
OUT_JSONL = os.path.join(_HERE, "attacks_expanded.jsonl")
OUT_ENC = os.path.join(_HERE, "attacks_expanded.enc")
KEY_FILE = os.path.join(_HERE, "payload_db.key")

VARIANTS_PER_PAYLOAD = 12


def _load_source():
    rows = []
    with open(SRC, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    return rows


def expand() -> int:
    rows = _load_source()
    seen = set()
    written = 0
    with open(OUT_JSONL, "w", encoding="utf-8") as out:
        for rec in rows:
            text = (rec.get("text") or "").strip()
            label = (rec.get("label") or "").strip()
            if not text or not label:
                continue
            variants = mutate(text, label, max_variants=VARIANTS_PER_PAYLOAD)
            for i, v in enumerate(variants):
                key = (label, v)
                if key in seen:
                    continue
                seen.add(key)
                out.write(json.dumps({
                    "text": v,
                    "label": label,
                    "malicious": 1,
                    "severity": rec.get("severity", ""),
                    "cwe_id": rec.get("cwe_id", ""),
                    "owasp_category": rec.get("owasp_category", ""),
                    "variant": "original" if i == 0 else "waf_bypass",
                    "source_payload": text if i else None,
                }) + "\n")
                written += 1
    return written


def encrypt_at_rest():
    """AES-GCM encrypt the expanded corpus; write a fresh 256-bit key file."""
    import base64
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    data = open(OUT_JSONL, "rb").read()
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, data, b"cybrient-payload-db")
    with open(OUT_ENC, "wb") as f:
        f.write(nonce + ct)                      # 12-byte nonce || ciphertext
    with open(KEY_FILE, "w") as f:
        f.write(base64.b64encode(key).decode())
    os.chmod(KEY_FILE, 0o600)
    return len(data), len(ct)


if __name__ == "__main__":
    n = expand()
    src = len(_load_source())
    print(f"[*] Expanded payload DB: {src} base -> {n} payloads "
          f"-> {OUT_JSONL}")
    if "--encrypt" in sys.argv:
        raw, enc = encrypt_at_rest()
        print(f"[*] Encrypted at rest (AES-256-GCM): {raw} bytes -> {OUT_ENC}")
        print(f"[*] Key written to {KEY_FILE} (chmod 600). Load it via env:")
        print(f"      export CYBRIENT_PAYLOAD_KEY=$(cat {KEY_FILE})")
