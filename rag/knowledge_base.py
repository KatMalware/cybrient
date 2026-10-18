"""Build the RAG knowledge base index.

Assembles a document corpus from the project's datasets (attack knowledge +
CVEs), fits a TF-IDF index over it, and saves everything to rag/index/kb.joblib.

Run:  python -m rag.knowledge_base
"""
from __future__ import annotations

import json
import os

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
DATASETS = os.path.join(_ROOT, "datasets")
INDEX_DIR = os.path.join(_HERE, "index")
INDEX_PATH = os.path.join(INDEX_DIR, "kb.joblib")


def _attack_docs() -> list:
    """Rich per-category attack knowledge from datasets/attacks.json."""
    path = os.path.join(DATASETS, "attacks.json")
    docs = []
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception:
        return docs
    for rec in data.get("attacks", []):
        if not isinstance(rec, dict):
            continue
        cat = rec.get("category", "")
        sigs = ", ".join(str(s) for s in (rec.get("detection_signatures") or [])[:8])
        text = (
            f"{rec.get('name','')} ({cat}). "
            f"{rec.get('description','')} "
            f"Severity: {rec.get('severity','')}. "
            f"{rec.get('cwe_id','')} {rec.get('cwe_name','')}. "
            f"OWASP: {rec.get('owasp_category','')}. "
            f"Remediation: {rec.get('remediation','')} "
            f"Detection signatures: {sigs}."
        )
        docs.append({
            "id": f"attack:{cat}",
            "type": "attack",
            "text": text,
            "metadata": {
                "name": rec.get("name", ""),
                "category": cat,
                "severity": rec.get("severity", ""),
                "cwe_id": rec.get("cwe_id", ""),
                "owasp_category": rec.get("owasp_category", ""),
                "remediation": rec.get("remediation", ""),
            },
        })
    return docs


def _cve_docs() -> list:
    """CVE entries from datasets/cve_feed.json."""
    path = os.path.join(DATASETS, "cve_feed.json")
    docs = []
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception:
        return docs
    for cve in data.get("cves", []):
        if not isinstance(cve, dict):
            continue
        tags = " ".join(str(t) for t in (cve.get("tags") or []))
        text = (
            f"{cve.get('id','')} {cve.get('name','')}. "
            f"Severity: {cve.get('severity','')}. Year: {cve.get('year','')}. "
            f"Tags: {tags}."
        )
        docs.append({
            "id": cve.get("id", ""),
            "type": "cve",
            "text": text,
            "metadata": {
                "id": cve.get("id", ""),
                "name": cve.get("name", ""),
                "severity": cve.get("severity", ""),
                "year": cve.get("year", ""),
                "tags": cve.get("tags", []),
                "template": cve.get("template", ""),
            },
        })
    return docs


def build_corpus() -> list:
    docs = _attack_docs() + _cve_docs()
    return [d for d in docs if d.get("text", "").strip()]


def build_index(save: bool = True) -> dict:
    docs = build_corpus()
    n_attack = sum(1 for d in docs if d["type"] == "attack")
    n_cve = sum(1 for d in docs if d["type"] == "cve")
    print(f"[*] KB corpus: {len(docs)} documents ({n_attack} attack, {n_cve} cve)")

    vectorizer = TfidfVectorizer(
        analyzer="word",
        ngram_range=(1, 2),
        min_df=1,
        sublinear_tf=True,
        stop_words="english",
    )
    matrix = vectorizer.fit_transform([d["text"] for d in docs])

    index = {"vectorizer": vectorizer, "matrix": matrix, "docs": docs}
    if save:
        os.makedirs(INDEX_DIR, exist_ok=True)
        joblib.dump(index, INDEX_PATH)
        print(f"[*] Saved KB index -> {INDEX_PATH}  "
              f"({matrix.shape[0]} docs x {matrix.shape[1]} terms)")
    return index


if __name__ == "__main__":
    build_index()
