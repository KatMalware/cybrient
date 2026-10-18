"""Query the RAG knowledge base.

Lazily loads the TF-IDF index and returns the most relevant documents for a
query by cosine similarity. Offline, no external API.

    from rag.retriever import retrieve, remediation_for
    retrieve("server side request forgery cloud metadata", k=3)
    remediation_for("ssrf")
"""
from __future__ import annotations

import os
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
INDEX_PATH = os.path.join(_HERE, "index", "kb.joblib")

_lock = threading.Lock()
_index = None
_load_failed = False


def _load():
    global _index, _load_failed
    if _index is not None or _load_failed:
        return _index
    with _lock:
        if _index is not None or _load_failed:
            return _index
        try:
            import warnings
            import joblib
            with warnings.catch_warnings():
                # Tolerate minor sklearn version drift silently (still loads).
                warnings.simplefilter("ignore")
                _index = joblib.load(INDEX_PATH)
        except Exception:
            _load_failed = True
            _index = None
    return _index


def is_available() -> bool:
    return _load() is not None


def retrieve(query: str, k: int = 5, doc_type: str | None = None) -> list:
    """Return up to k documents most relevant to the query.

    doc_type: restrict to "attack" or "cve" (None = all).
    Each result: {id, type, score, text, metadata}.
    """
    if not query or not str(query).strip():
        return []
    index = _load()
    if index is None:
        return []

    from sklearn.metrics.pairwise import linear_kernel

    vec = index["vectorizer"].transform([str(query)])
    sims = linear_kernel(vec, index["matrix"])[0]  # TF-IDF rows are L2-normed
    docs = index["docs"]

    order = sims.argsort()[::-1]
    results = []
    for i in order:
        if doc_type and docs[i]["type"] != doc_type:
            continue
        score = float(sims[i])
        if score <= 0.0:
            break
        results.append({
            "id": docs[i]["id"],
            "type": docs[i]["type"],
            "score": round(score, 4),
            "text": docs[i]["text"],
            "metadata": docs[i]["metadata"],
        })
        if len(results) >= k:
            break
    return results


def remediation_for(category: str) -> str | None:
    """Precise remediation text for an attack category, if known."""
    index = _load()
    if index is None or not category:
        return None
    cat = str(category).lower()
    for d in index["docs"]:
        if d["type"] == "attack" and d["metadata"].get("category", "").lower() == cat:
            return d["metadata"].get("remediation") or None
    return None


def context_for_prompt(query: str, k: int = 4, max_chars: int = 1400) -> str:
    """A compact retrieved-knowledge block to inject into an LLM prompt.

    Blends attack-technique docs (methodology, higher planning value) with CVE
    docs so the CVE-heavy corpus doesn't crowd out the techniques.
    """
    n_attack = max(1, k // 2)
    attack_hits = retrieve(query, k=n_attack, doc_type="attack")
    cve_hits = retrieve(query, k=k - len(attack_hits), doc_type="cve")
    hits = attack_hits + cve_hits
    if not hits:
        return ""
    # Render through the injection-safe formatter so retrieved text is clearly
    # labelled untrusted reference data (not instructions) with source
    # attribution — see rag/documents.py.
    try:
        from rag.documents import Chunk, format_for_prompt
        chunks = [
            Chunk(text=h.get("text", ""),
                  source=f"{h.get('type', 'kb')}:{(h.get('metadata') or {}).get('category', h.get('type', 'kb'))}",
                  metadata=(h.get("metadata") or {}),
                  score=h.get("score", 0.0))
            for h in hits
        ]
        return format_for_prompt(chunks, max_chars=max_chars)
    except Exception:
        lines = ["Relevant security knowledge (retrieved reference only):"]
        for h in hits:
            lines.append(f"- [{h['type']}] {h['text']}")
        return "\n".join(lines)[:max_chars]
