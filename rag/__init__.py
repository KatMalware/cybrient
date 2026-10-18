"""Retrieval-Augmented Generation (RAG) knowledge base for Cybrient.

A small, offline retrieval layer over the project's own security knowledge —
the 29 structured attack records (name/description/CWE/OWASP/remediation) and
200 CVE entries in datasets/. It grounds the LLM planner and enriches findings
with precise remediation, without any external API.

v1 uses sparse TF-IDF retrieval (sklearn, no heavy deps / no GPU); the retriever
backend is swappable for dense embeddings (sentence-transformers) later.
"""
