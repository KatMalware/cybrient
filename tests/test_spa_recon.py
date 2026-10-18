"""Regression: SPA-aware recon extracts the off-host backend + API routes from
a JS bundle.

Modern real sites are a static front-end (one host) + a separate API backend
(another host) whose base URL and routes are embedded in the JS. If the crawler
can't pull those out, it scans an empty shell and finds nothing real. This
locks in that extraction. Pure function test (no network).

Run: PYTHONPATH=. python tests/test_spa_recon.py
"""
import sys

from recon.crawler import (_extract_backend_urls, _extract_api_paths,
                            _seed_backend_routes)

# Representative minified SPA bundle: a real backend origin + API routes, mixed
# with CDN/analytics/standards noise and the scanned host itself.
SAMPLE_JS = r'''
const API="https://api.realapp.io";axios.create({baseURL:"https://api.realapp.io/v1"});
fetch("https://cdn.jsdelivr.net/npm/x");u="https://fonts.googleapis.com/css";
n="http://www.w3.org/2000/svg";self_host="https://app.realapp.io/assets/x.js";
r("/auth/login");r("/auth/me");r(`/admin/analytics/overview`);r("/admin/audit-log");
r("/api/products");r('/rest/basket/1');r("/notifications/send");r("/profile");
let junk="/meeting-notes"; let ok="/v2/users/42";
'''


def test_backend_origin_extracted_and_noise_excluded():
    urls = _extract_backend_urls(SAMPLE_JS, scanned_host="app.realapp.io")
    assert "https://api.realapp.io" in urls, urls
    # CDN / fonts / standards / the scanned host must NOT be reported as backends.
    for bad in ("jsdelivr", "googleapis", "w3.org", "app.realapp.io"):
        assert not any(bad in u for u in urls), f"noise leaked: {bad} in {urls}"
    print(f"  [PASS] backend origin extracted, noise excluded -> {urls}")


def test_api_routes_extracted_broadly():
    paths = _extract_api_paths(SAMPLE_JS)
    for want in ("/auth/login", "/auth/me", "/admin/analytics/overview",
                 "/admin/audit-log", "/api/products", "/rest/basket/1",
                 "/notifications/send", "/profile", "/v2/users/42"):
        assert want in paths, f"missing {want} in {paths}"
    # A non-API path that merely starts with a keyword letter must not match.
    assert "/meeting-notes" not in paths, paths
    print(f"  [PASS] {len(paths)} API routes extracted (incl. /auth, /admin, /v2)")


def test_seed_only_when_backend_in_scope():
    backend = ["https://api.realapp.io"]
    paths = ["/auth/me", "/admin/analytics", "/api/products"]
    # Backend host NOT in scope -> nothing seeded (no unauthorized traffic).
    out = _seed_backend_routes(backend, paths, allowed_hosts={"app.realapp.io"})
    assert out == [], f"off-scope backend must not be seeded, got {out}"
    print("  [PASS] off-scope backend seeds nothing (report-only)")


def test_seed_in_scope_with_api_prefix():
    backend = ["https://api.realapp.io"]
    paths = ["/auth/me", "/api/products"]
    out = _seed_backend_routes(backend, paths, allowed_hosts={"api.realapp.io"})
    # bare + /api-prefixed for /auth/me; /api/products stays single (no double).
    assert "https://api.realapp.io/auth/me" in out
    assert "https://api.realapp.io/api/auth/me" in out
    assert "https://api.realapp.io/api/products" in out
    assert "https://api.realapp.io/api/api/products" not in out, "must not double /api"
    print(f"  [PASS] in-scope backend seeded {len(out)} full URLs (bare + /api, no double-prefix)")


if __name__ == "__main__":
    try:
        test_backend_origin_extracted_and_noise_excluded()
        test_api_routes_extracted_broadly()
        test_seed_only_when_backend_in_scope()
        test_seed_in_scope_with_api_prefix()
        print("\n  ALL SPA-RECON TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
