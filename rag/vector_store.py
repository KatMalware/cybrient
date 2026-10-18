"""Pluggable vector store interface for RAG.

Two interchangeable backends, both pure-Python/offline by default:
  * TfidfVectorStore     — sparse TF-IDF cosine (no embedding model needed).
  * EmbeddingVectorStore — dense cosine over any configured embedder
                           (rag.embeddings), so you can swap in local or remote
                           embeddings without touching the retriever.

Ingestion is separate from retrieval; both return scored `Chunk`s.
"""
from __future__ import annotations

import math
import re
from abc import ABC, abstractmethod

from rag.documents import Chunk


def _tokens(text: str):
    return re.findall(r"[a-z0-9_]+", (text or "").lower())


class VectorStore(ABC):
    @abstractmethod
    def add(self, chunks: list): ...

    @abstractmethod
    def search(self, query: str, k: int = 5, where: dict = None) -> list: ...

    def _match(self, chunk: Chunk, where: dict) -> bool:
        if not where:
            return True
        return all(chunk.metadata.get(k) == v for k, v in where.items())


class TfidfVectorStore(VectorStore):
    def __init__(self):
        self._chunks: list[Chunk] = []
        self._tf: list[dict] = []
        self._df: dict = {}
        self._idf: dict = {}

    def add(self, chunks: list):
        for c in chunks:
            toks = _tokens(c.text)
            tf = {}
            for t in toks:
                tf[t] = tf.get(t, 0) + 1
            for t in tf:
                self._df[t] = self._df.get(t, 0) + 1
            self._chunks.append(c)
            self._tf.append(tf)
        n = len(self._chunks)
        self._idf = {t: math.log((1 + n) / (1 + df)) + 1.0
                     for t, df in self._df.items()}

    def _vec(self, tf: dict) -> dict:
        v = {t: cnt * self._idf.get(t, 0.0) for t, cnt in tf.items()}
        norm = math.sqrt(sum(w * w for w in v.values())) or 1.0
        return {t: w / norm for t, w in v.items()}

    def search(self, query: str, k: int = 5, where: dict = None) -> list:
        if not self._chunks:
            return []
        qtf = {}
        for t in _tokens(query):
            qtf[t] = qtf.get(t, 0) + 1
        qv = self._vec(qtf)
        scored = []
        for idx, c in enumerate(self._chunks):
            if not self._match(c, where):
                continue
            dv = self._vec(self._tf[idx])
            dot = sum(qv.get(t, 0.0) * w for t, w in dv.items())
            if dot > 0:
                out = Chunk(c.text, c.source, dict(c.metadata), c.chunk_id, score=dot)
                scored.append(out)
        scored.sort(key=lambda c: c.score, reverse=True)
        return scored[:k]


class EmbeddingVectorStore(VectorStore):
    def __init__(self, embedder):
        self.embedder = embedder
        self._chunks: list[Chunk] = []
        self._vecs: list[list] = []

    def add(self, chunks: list):
        if not chunks:
            return
        vecs = self.embedder.embed([c.text for c in chunks])
        for c, v in zip(chunks, vecs):
            self._chunks.append(c)
            self._vecs.append(v)

    @staticmethod
    def _cosine(a, b):
        dot = sum(x * y for x, y in zip(a, b))
        na = math.sqrt(sum(x * x for x in a)) or 1.0
        nb = math.sqrt(sum(y * y for y in b)) or 1.0
        return dot / (na * nb)

    def search(self, query: str, k: int = 5, where: dict = None) -> list:
        if not self._chunks:
            return []
        qv = self.embedder.embed([query])[0]
        scored = []
        for c, v in zip(self._chunks, self._vecs):
            if not self._match(c, where):
                continue
            s = self._cosine(qv, v)
            if s > 0:
                scored.append(Chunk(c.text, c.source, dict(c.metadata),
                                    c.chunk_id, score=s))
        scored.sort(key=lambda c: c.score, reverse=True)
        return scored[:k]


def get_vector_store(kind: str = "tfidf", embedder=None) -> VectorStore:
    kind = (kind or "tfidf").lower()
    if kind in ("embedding", "dense", "vector"):
        if embedder is None:
            from rag.embeddings import get_embedder
            embedder = get_embedder("hashing")
        return EmbeddingVectorStore(embedder)
    return TfidfVectorStore()
