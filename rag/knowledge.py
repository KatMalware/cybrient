"""KnowledgeRetriever — optional RAG over a pluggable vector store.

Ingestion (building the index) is kept separate from runtime retrieval. Results
come back as scored `Chunk`s carrying source attribution + metadata, and
`context_block()` renders them as clearly-untrusted reference material
(rag.documents.format_for_prompt). RAG is optional: an empty retriever simply
returns nothing, and the planner must compare its value against direct
reasoning rather than forcing retrieval into every decision.
"""
from __future__ import annotations

from rag.documents import Chunk, chunk_text, looks_secret, format_for_prompt
from rag.vector_store import get_vector_store


class KnowledgeRetriever:
    def __init__(self, store_kind: str = "tfidf", embedder=None):
        self.store = get_vector_store(store_kind, embedder=embedder)
        self._count = 0

    # ---- ingestion (separate from retrieval) ----
    def ingest_documents(self, docs: list, chunk_size: int = 500):
        """docs: list of {text, source, metadata?}. Secrets are skipped."""
        chunks = []
        for d in docs:
            text = d.get("text", "")
            if looks_secret(text):
                # Refuse to index obvious secrets; redact into a safe note.
                continue
            chunks.extend(chunk_text(text, d.get("source", "unknown"),
                                     d.get("metadata"), size=chunk_size))
        return self.ingest_chunks(chunks)

    def ingest_chunks(self, chunks: list):
        self.store.add(chunks)
        self._count += len(chunks)
        return len(chunks)

    @property
    def size(self) -> int:
        return self._count

    @property
    def available(self) -> bool:
        return self._count > 0

    # ---- retrieval ----
    def retrieve(self, query: str, k: int = 4, where: dict = None) -> list:
        if not self.available or not query:
            return []
        return self.store.search(query, k=k, where=where)

    def context_block(self, query: str, k: int = 4, max_chars: int = 1400,
                      where: dict = None) -> str:
        return format_for_prompt(self.retrieve(query, k=k, where=where), max_chars)
