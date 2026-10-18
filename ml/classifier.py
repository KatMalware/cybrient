"""Inference wrapper for the local attack-category classifier.

Loads the trained model once (lazily) and classifies a short input string into
an attack-test category with a confidence score. Fully offline — no LLM / API
needed, so it keeps working when the LLM quota is exhausted.

    from ml.classifier import classify
    classify("' OR 1=1--")
    # -> {"category": "sqli", "confidence": 0.93, "top3": [...], "available": True}
"""
from __future__ import annotations

import os
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(_HERE, "models", "attack_classifier.joblib")

_lock = threading.Lock()
_model = None          # {"pipeline", "labels", ...}
_load_failed = False


def _load():
    global _model, _load_failed
    if _model is not None or _load_failed:
        return _model
    with _lock:
        if _model is not None or _load_failed:
            return _model
        try:
            import warnings
            import joblib
            with warnings.catch_warnings():
                # A minor sklearn version drift between train/runtime only warns;
                # the model still loads fine. Keep scan output clean.
                warnings.simplefilter("ignore")
                _model = joblib.load(MODEL_PATH)
        except Exception:
            _load_failed = True
            _model = None
    return _model


def is_available() -> bool:
    return _load() is not None


def classify(text: str, top_k: int = 3) -> dict:
    """Classify a string into an attack-test category.

    Returns {"available": bool, "category": str|None, "confidence": float,
             "top3": [(label, prob), ...]}.
    """
    if not text or not str(text).strip():
        return {"available": is_available(), "category": None,
                "confidence": 0.0, "top3": []}

    # Prefer the from-scratch deep-learning model (char-CNN) when it's trained
    # and torch is available; fall back to the sklearn TF-IDF baseline below.
    try:
        from ml.dl_model import classify_dl, is_available as _dl_ok
        if _dl_ok():
            r = classify_dl(text, top_k)
            if r.get("category"):
                r.setdefault("engine", "char-cnn")
                return r
    except Exception:
        pass

    model = _load()
    if model is None:
        return {"available": False, "category": None,
                "confidence": 0.0, "top3": [],
                "error": "classifier model not trained (run python -m ml.train_classifier)"}

    pipe = model["pipeline"]
    text = str(text)
    try:
        probs = pipe.predict_proba([text])[0]
        classes = pipe.classes_
        ranked = sorted(zip(classes, probs), key=lambda x: x[1], reverse=True)
    except Exception:
        # Model without probabilities — fall back to a plain prediction.
        pred = pipe.predict([text])[0]
        return {"available": True, "category": str(pred),
                "confidence": 0.0, "top3": [(str(pred), 0.0)]}

    top = ranked[:top_k]
    return {
        "available": True,
        "category": str(top[0][0]),
        "confidence": round(float(top[0][1]), 4),
        "top3": [(str(c), round(float(p), 4)) for c, p in top],
    }
