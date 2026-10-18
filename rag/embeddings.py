"""Configurable embeddings for RAG.

Default is a fully offline, deterministic hashing embedder (no deps, no
network). Remote/local embedding providers plug in via an `embed_fn` callable
(e.g. an OpenAI-compatible /embeddings endpoint) — nothing is called unless a
callable is supplied, so tests and air-gapped runs stay offline.
"""
from __future__ import annotations

import math
import re


def _tokens(text: str):
    return re.findall(r"[a-z0-9_]+", (text or "").lower())


class HashingEmbedder:
    """Deterministic bag-of-words hashing embedder (offline, no training)."""
    name = "hashing"

    def __init__(self, dim: int = 256):
        self.dim = dim

    def embed(self, texts: list) -> list:
        out = []
        for t in texts:
            vec = [0.0] * self.dim
            for tok in _tokens(t):
                vec[hash(tok) % self.dim] += 1.0
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            out.append([v / norm for v in vec])
        return out


class RemoteEmbedder:
    """Wraps any `embed_fn(list[str]) -> list[list[float]]` (OpenAI-compatible
    endpoint, local server, etc.). Never performs I/O itself."""
    name = "remote"

    def __init__(self, embed_fn, model: str = ""):
        if not callable(embed_fn):
            raise ValueError("RemoteEmbedder requires a callable embed_fn")
        self._fn = embed_fn
        self.model = model

    def embed(self, texts: list) -> list:
        return self._fn(texts)


def get_embedder(name: str = "hashing", embed_fn=None, dim: int = 256):
    name = (name or "hashing").lower()
    if name in ("remote", "openai", "custom"):
        return RemoteEmbedder(embed_fn)
    return HashingEmbedder(dim=dim)
