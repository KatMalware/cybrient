"""Regression: ffuf wildcard / WAF-challenge collapse.

A real content-discovery result set does not return many DISTINCT paths with the
same status and near-identical body length. When it does, it's a catch-all SPA
(HTTP 200) or a WAF/challenge page (e.g. Vercel's HTTP 403 ~34KB) served for
every path — ffuf must drop that whole group instead of reporting it as hundreds
of "hidden endpoints".

Pure-function test (no network, no ffuf binary). Run: PYTHONPATH=. python tests/test_ffuf_wildcard.py
"""
import sys

from tools.ffuf_runner import FFUFTool


def _drop(discovered):
    sigs = FFUFTool._wildcard_sigs(discovered)
    kept = [h for h in discovered if not FFUFTool._is_wildcard(h["status"], h["length"], sigs)]
    return len(discovered) - len(kept), [h["url"] for h in kept]


def test_vercel_403_challenge_collapsed():
    # 183 paths all returning the 403 challenge page, lengths jittering slightly.
    disc = [{"url": f"http://t/p{i}", "status": 403, "length": 34240 - (i % 12)}
            for i in range(183)]
    dropped, kept = _drop(disc)
    assert dropped == 183 and not kept, f"expected all 183 dropped, got dropped={dropped} kept={kept[:3]}"
    print("  [PASS] 183 Vercel 403-challenge hits collapsed to 0")


def test_spa_200_catchall_collapsed():
    disc = [{"url": f"http://t/p{i}", "status": 200, "length": 1489} for i in range(50)]
    dropped, _ = _drop(disc)
    assert dropped == 50, f"expected 50 dropped, got {dropped}"
    print("  [PASS] 50 SPA 200-catch-all hits collapsed to 0")


def test_legit_small_discovery_survives():
    # Varied, small, real result set — must NOT be collapsed.
    disc = [
        {"url": "http://t/.env", "status": 200, "length": 512},
        {"url": "http://t/admin", "status": 401, "length": 1200},
        {"url": "http://t/api/users", "status": 200, "length": 8000},
        {"url": "http://t/backup", "status": 200, "length": 40},
        {"url": "http://t/config.json", "status": 200, "length": 300},
        {"url": "http://t/robots.txt", "status": 200, "length": 60},
    ]
    dropped, kept = _drop(disc)
    assert dropped == 0 and len(kept) == 6, f"legit endpoints wrongly dropped: dropped={dropped}"
    print("  [PASS] 6 varied legit endpoints all survive")


def test_mixed_wildcard_and_real():
    disc = [{"url": f"http://t/w{i}", "status": 403, "length": 34240} for i in range(30)]
    disc += [{"url": "http://t/robots.txt", "status": 200, "length": 60},
             {"url": "http://t/sitemap.xml", "status": 200, "length": 900}]
    dropped, kept = _drop(disc)
    assert kept == ["http://t/robots.txt", "http://t/sitemap.xml"], f"kept={kept}"
    print("  [PASS] 30 challenge hits dropped, 2 real endpoints kept")


if __name__ == "__main__":
    try:
        test_vercel_403_challenge_collapsed()
        test_spa_200_catchall_collapsed()
        test_legit_small_discovery_survives()
        test_mixed_wildcard_and_real()
        print("\n  ALL FFUF WILDCARD TESTS PASSED ✅")
    except AssertionError as exc:
        print(f"\n  ❌ {exc}")
        sys.exit(1)
