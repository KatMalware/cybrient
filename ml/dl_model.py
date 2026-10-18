"""Char-level CNN attack-category classifier — a deep-learning model trained
from scratch (PyTorch).

Unlike the sklearn TF-IDF baseline (ml/classifier.py), this defines its own
neural architecture, character vocabulary and training loop — nothing
pretrained. Char-level convolutions suit payload strings, which are short and
symbol-heavy (`' OR`, `<script>`, `../`). Training data is optionally augmented
with WAF-bypass variants from payloads/mutators.py for robustness.

Train:   python -m ml.dl_model
Infer:   from ml.dl_model import classify_dl; classify_dl("' OR 1=1--")

Degrades gracefully: if torch isn't installed or the model isn't trained,
is_available() is False and callers fall back to the sklearn classifier.
"""
from __future__ import annotations

import json
import os
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
DATASET = os.path.join(_ROOT, "datasets", "attacks.jsonl")
MODEL_DIR = os.path.join(_HERE, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "dl_char_cnn.pt")

MAX_LEN = 128
MIN_PER_CLASS = 4


# ----------------------------------------------------------------------
# Architecture (defined from scratch)
# ----------------------------------------------------------------------
def _build_module(vocab_size, num_classes, embed_dim=48, num_filters=64,
                  kernel_sizes=(3, 4, 5), dropout=0.3):
    import torch.nn as nn

    class CharCNN(nn.Module):
        def __init__(self):
            super().__init__()
            self.embed = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
            self.convs = nn.ModuleList([
                nn.Conv1d(embed_dim, num_filters, k, padding=k // 2)
                for k in kernel_sizes
            ])
            self.dropout = nn.Dropout(dropout)
            self.fc = nn.Linear(num_filters * len(kernel_sizes), num_classes)

        def forward(self, x):                    # x: (B, L)
            e = self.embed(x).transpose(1, 2)    # (B, embed, L)
            feats = []
            for conv in self.convs:
                c = conv(e).relu()               # (B, filters, L)
                feats.append(c.max(dim=2).values)  # global max-pool
            h = self.dropout(torch.cat(feats, dim=1))
            return self.fc(h)

    import torch  # noqa: F401 (used by the class at call time)
    return CharCNN()


# ----------------------------------------------------------------------
# Vocab / encoding
# ----------------------------------------------------------------------
def _build_vocab(texts) -> dict:
    chars = set()
    for t in texts:
        chars.update(t)
    # 0 = pad, 1 = unknown, then sorted chars.
    vocab = {"<pad>": 0, "<unk>": 1}
    for i, ch in enumerate(sorted(chars), start=2):
        vocab[ch] = i
    return vocab


def _encode(text: str, vocab: dict, max_len: int = MAX_LEN):
    ids = [vocab.get(c, 1) for c in str(text)[:max_len]]
    if len(ids) < max_len:
        ids += [0] * (max_len - len(ids))
    return ids


# ----------------------------------------------------------------------
# Data
# ----------------------------------------------------------------------
def _load_dataset(augment=True):
    from collections import Counter
    rows = []
    with open(DATASET, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except Exception:
                continue
            t, l = (r.get("text") or "").strip(), (r.get("label") or "").strip()
            if t and l:
                rows.append((t, l))

    counts = Counter(l for _, l in rows)
    rows = [(t, l) for t, l in rows if counts[l] >= MIN_PER_CLASS]

    if augment:
        try:
            from payloads.mutators import mutate
            extra = []
            for t, l in rows:
                for v in mutate(t, l, max_variants=4)[1:]:  # skip original
                    extra.append((v, l))
            rows = rows + extra
        except Exception:
            pass
    return rows


# ----------------------------------------------------------------------
# Training
# ----------------------------------------------------------------------
def train(epochs: int = 30, lr: float = 1e-3, batch_size: int = 64,
          augment: bool = True, save: bool = True) -> dict:
    import torch
    import torch.nn as nn
    from sklearn.model_selection import train_test_split

    rows = _load_dataset(augment=augment)
    texts = [t for t, _ in rows]
    labels_raw = [l for _, l in rows]
    label_list = sorted(set(labels_raw))
    label_to_idx = {l: i for i, l in enumerate(label_list)}
    vocab = _build_vocab(texts)

    X = [_encode(t, vocab) for t in texts]
    y = [label_to_idx[l] for l in labels_raw]
    print(f"[*] DL dataset: {len(X)} samples ({'augmented' if augment else 'raw'}), "
          f"{len(label_list)} classes, vocab {len(vocab)}")

    X_tr, X_val, y_tr, y_val = train_test_split(
        X, y, test_size=0.15, random_state=42, stratify=y
    )
    Xtr = torch.tensor(X_tr); ytr = torch.tensor(y_tr)
    Xval = torch.tensor(X_val); yval = torch.tensor(y_val)

    torch.manual_seed(42)
    model = _build_module(len(vocab), len(label_list))
    opt = torch.optim.Adam(model.parameters(), lr=lr, weight_decay=1e-5)
    lossf = nn.CrossEntropyLoss()

    best_acc = 0.0
    best_state = None
    n = Xtr.shape[0]
    for ep in range(1, epochs + 1):
        model.train()
        perm = torch.randperm(n)
        total = 0.0
        for i in range(0, n, batch_size):
            idx = perm[i:i + batch_size]
            opt.zero_grad()
            out = model(Xtr[idx])
            loss = lossf(out, ytr[idx])
            loss.backward()
            opt.step()
            total += float(loss.detach()) * len(idx)
        model.eval()
        with torch.no_grad():
            val_pred = model(Xval).argmax(1)
            acc = float((val_pred == yval).float().mean())
        if acc >= best_acc:
            best_acc = acc
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
        if ep % 5 == 0 or ep == 1:
            print(f"    epoch {ep:>3}  loss={total / n:.4f}  val_acc={acc:.3f}")

    print(f"[*] Best val accuracy: {best_acc:.3f}")
    if save and best_state is not None:
        os.makedirs(MODEL_DIR, exist_ok=True)
        torch.save({
            "state_dict": best_state,
            "vocab": vocab,
            "labels": label_list,
            "config": {"embed_dim": 48, "num_filters": 64,
                       "kernel_sizes": [3, 4, 5], "max_len": MAX_LEN},
            "val_acc": best_acc,
        }, MODEL_PATH)
        print(f"[*] Saved DL model -> {MODEL_PATH}")
    return {"val_acc": best_acc, "classes": len(label_list), "samples": len(X)}


# ----------------------------------------------------------------------
# Inference (lazy, graceful)
# ----------------------------------------------------------------------
_lock = threading.Lock()
_state = None
_load_failed = False


def _load():
    global _state, _load_failed
    if _state is not None or _load_failed:
        return _state
    with _lock:
        if _state is not None or _load_failed:
            return _state
        try:
            import torch
            blob = torch.load(MODEL_PATH, map_location="cpu", weights_only=False)
            model = _build_module(
                len(blob["vocab"]), len(blob["labels"]),
                embed_dim=blob["config"]["embed_dim"],
                num_filters=blob["config"]["num_filters"],
                kernel_sizes=tuple(blob["config"]["kernel_sizes"]),
            )
            model.load_state_dict(blob["state_dict"])
            model.eval()
            _state = {"model": model, "vocab": blob["vocab"],
                      "labels": blob["labels"],
                      "max_len": blob["config"]["max_len"]}
        except Exception:
            _load_failed = True
            _state = None
    return _state


def is_available() -> bool:
    return _load() is not None


def classify_dl(text: str, top_k: int = 3) -> dict:
    st = _load()
    if st is None:
        return {"available": False, "category": None, "confidence": 0.0, "top3": []}
    if not text or not str(text).strip():
        return {"available": True, "category": None, "confidence": 0.0, "top3": []}
    import torch
    ids = torch.tensor([_encode(text, st["vocab"], st["max_len"])])
    with torch.no_grad():
        probs = torch.softmax(st["model"](ids)[0], dim=0)
    vals, idxs = torch.sort(probs, descending=True)
    labels = st["labels"]
    top = [(labels[int(i)], round(float(v), 4)) for v, i in zip(vals[:top_k], idxs[:top_k])]
    return {"available": True, "category": top[0][0],
            "confidence": top[0][1], "top3": top, "engine": "char-cnn"}


if __name__ == "__main__":
    train()
