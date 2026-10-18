"""Cybrient known-vulnerability database (CVEs 2016 -> present).

A self-contained, offline CVE knowledge base + matching engine that does NOT
depend on nuclei or any external feed at runtime. Two detection strategies:

  * version   -- fingerprint the target (tools/fingerprint.py) and match the
                 detected product+version against a known-affected range.
  * active    -- send a single safe, non-destructive probe (path read / header
                 trick) whose response self-confirms the bug, no OOB needed.

The curated catalog (`vulndb/catalog.py`) ships the high-signal, black-box
detectable web CVEs per year. It can be extended with NVD JSON via
`vulndb/cve_catalog.json` (merged at load time) for full coverage.
"""
from vulndb.engine import (  # noqa: F401
    load_catalog, match_fingerprint, active_probes, stats, by_year,
    version_in_range,
)
