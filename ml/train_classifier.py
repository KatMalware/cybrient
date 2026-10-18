"""Train the local attack-category classifier.

Reads the labelled dataset (datasets/attacks.jsonl), fits a character n-gram
TF-IDF + logistic-regression pipeline, evaluates it on a held-out split, and
saves the fitted model to ml/models/attack_classifier.joblib.

Run:  python -m ml.train_classifier
"""
from __future__ import annotations

import json
import os
from collections import Counter

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, f1_score, classification_report

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
DATASET = os.path.join(_ROOT, "datasets", "attacks.jsonl")
MODEL_DIR = os.path.join(_HERE, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "attack_classifier.joblib")

# Classes with fewer than this many samples are dropped from the stratified
# split (too few to learn/evaluate meaningfully).
MIN_PER_CLASS = 4


def load_dataset(path: str = DATASET):
    texts, labels = [], []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            text = (row.get("text") or "").strip()
            label = (row.get("label") or "").strip()
            if text and label:
                texts.append(text)
                labels.append(label)
    return texts, labels


def build_pipeline() -> Pipeline:
    # Character word-boundary n-grams are robust for short payload-like strings
    # (they capture token shape, not just whole words).
    return Pipeline([
        ("tfidf", TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(1, 5),
            min_df=1,
            sublinear_tf=True,
            lowercase=False,
        )),
        ("clf", LogisticRegression(
            max_iter=2000,
            C=10.0,
            class_weight="balanced",
        )),
    ])


def _filter_rare(texts, labels, min_per_class=MIN_PER_CLASS):
    counts = Counter(labels)
    keep = [(t, l) for t, l in zip(texts, labels) if counts[l] >= min_per_class]
    dropped = sorted({l for l in labels if counts[l] < min_per_class})
    tx = [t for t, _ in keep]
    ly = [l for _, l in keep]
    return tx, ly, dropped


def train(save: bool = True) -> dict:
    texts, labels = load_dataset()
    texts, labels, dropped = _filter_rare(texts, labels)
    n_classes = len(set(labels))
    print(f"[*] Dataset: {len(texts)} samples, {n_classes} categories"
          + (f" (dropped rare: {dropped})" if dropped else ""))

    X_tr, X_te, y_tr, y_te = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels,
    )

    pipe = build_pipeline()
    pipe.fit(X_tr, y_tr)

    y_pred = pipe.predict(X_te)
    acc = accuracy_score(y_te, y_pred)
    macro_f1 = f1_score(y_te, y_pred, average="macro")
    print(f"[*] Held-out accuracy: {acc:.3f} | macro-F1: {macro_f1:.3f}")
    print(classification_report(y_te, y_pred, zero_division=0))

    # Refit on ALL data for the shipped model (more data = better).
    final = build_pipeline()
    final.fit(texts, labels)

    if save:
        os.makedirs(MODEL_DIR, exist_ok=True)
        joblib.dump(
            {"pipeline": final, "labels": sorted(set(labels)), "accuracy": acc,
             "macro_f1": macro_f1, "n_samples": len(texts)},
            MODEL_PATH,
        )
        print(f"[*] Saved model -> {MODEL_PATH}")

    return {"accuracy": acc, "macro_f1": macro_f1, "classes": n_classes,
            "samples": len(texts), "dropped": dropped}


if __name__ == "__main__":
    train()
