"""Lightweight local ML for Cybrient.

A small, offline scikit-learn classifier that categorises a short input string
into one of the attack-test categories (xss, sqli, ssrf, ...). It augments the
LLM-based analysis and keeps working when no LLM is available (e.g. API quota
exhausted). Trained from datasets/attacks.jsonl.
"""
