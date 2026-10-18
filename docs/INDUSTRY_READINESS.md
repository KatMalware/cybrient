# Cybrient — accuracy, safety & testing posture

This document records the engineering controls that make Cybrient suitable for
**authorized, operator-supervised** penetration testing, and is honest about
what is measured versus what still requires judgement or external infrastructure.

## 1. Measured detection accuracy

Cybrient ships a labelled, offline benchmark (`benchmark/`, run with
`cybrient benchmark`). It runs the *real* detection tools against an in-process
vulnerable app **and** a hardened/catch-all control app, so the score reflects
both recall (real bugs caught) and the false-positive rate (safe look-alikes
left alone). "Flagged" mirrors the agent's actual finding gates, so the numbers
reflect what gets reported — not a raw tool field.

| metric | value | corpus |
|--------|-------|--------|
| precision | **1.0** | 22 labelled cases |
| recall | **1.0** | 11 vulnerable + 11 safe controls |
| false-positive rate | **0.0** | A01 / A02 / A03 / A05 / A10 |

`tests/test_benchmark.py` is a regression gate: it fails if any safe control is
flagged (FP) or any real bug is missed (FN).

**Honest scope:** these numbers are on a corpus authored in-repo. It is strong
signal that the detection logic and false-positive controls work, **not** a
claim of validated accuracy across the open web. Broader claims require a
larger, independent corpus (e.g. OWASP Benchmark, labelled real labs) and
expert triage on real targets.

## 2. OWASP Top 10 (2021) coverage

`cybrient coverage` prints a traceable matrix mapping every registered tool to
its OWASP category, labelled honestly as **tested / partial / blind-spot**, with
an explicit "what it takes to *confirm*" column. A tool running is not the same
as a category being tested. A09 (Logging & Monitoring) is a documented black-box
blind spot; A02/A04/A06/A08 need source/config review for full depth.

## 3. Safety controls

- **Scope at the network boundary** (`core/safe_http.py`): every request *and
  every redirect hop* is re-validated against the authorization allowlist, and
  cloud-metadata / link-local IPs are blocked (not bypassable by allowlisting).
- **Safety governor** (shared on the scope, enforced at the transport): a hard
  **request budget**, a wall-clock **deadline**, a global **rate limit**, and a
  **kill switch** — `--request-budget`, `--max-duration`, `--rate`.
- Destructive-path blocking (safe mode) and a host allow/deny list.
- **External-tool boundary** (`core/external_tools.py`): subprocess scanners
  (sqlmap, ssrfmap, nuclei, nikto, …) bypass the per-request guard, so they are
  gated at **launch** — refused against an off-scope/internal target or once the
  scan is aborted / past deadline / over budget, with the global rate limit
  translated into each tool's own throttle flag. **Residual:** once a permitted
  external tool runs against an in-scope target, redirects/pivots it makes
  internally are beyond our control (we gate the entry point, throttle, timeout).

## 4. Out-of-band confirmation (OAST)

`oast/` provides a collaborator that confirms **blind** SSRF/RCE/XXE via
callbacks (`cybrient oast-server`, point scans with `--oast-url`). Requires the
target to be able to reach the collaborator (loopback for labs; a publicly
reachable host for remote targets).

## 5. Testing & CI

- **`pytest`** runs the whole suite: `pip install -e ".[dev]" && pytest`
  (143 tests at time of writing). Config in `pyproject.toml`.
- **CI** (`.github/workflows/tests.yml`): runs the suite on every push/PR, plus
  the accuracy benchmark, the coverage matrix, and a `pip-audit` dependency
  vulnerability scan (supply-chain / A06).

## 6. Known limitations (read before relying on it)

- Output is meant to be **triaged by a security engineer**, not consumed
  unattended.
- Only **explicitly authorized** targets may be scanned; scope is enforced but
  authorization is the operator's responsibility.
- The LLM planner degrades to a deterministic planner when no provider is
  available, so planning quality varies with LLM availability.
- Verification coverage is uneven across OWASP categories (see §2).
- The safety governor is enforced at the shared HTTP client; tools that build
  their own client adopt it incrementally (the crawler and the benchmark-covered
  detectors do).
