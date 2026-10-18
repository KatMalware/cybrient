"""Cybrient detection-accuracy benchmark.

Runs the real detection tools against a labelled, in-process corpus (a
vulnerable app + a hardened/catch-all app) and measures precision, recall,
false-positive rate and F1 — turning "we think it's accurate" into measured
numbers. Fully offline and deterministic (loopback HTTP, no external labs,
no network, no LLM).
"""
from benchmark.harness import run_benchmark, render_report  # noqa: F401
