"""ffuf content-discovery tool — finds hidden endpoints after crawling.

Runs the `ffuf` fast web fuzzer against ``<target>/FUZZ`` with a built-in
wordlist (or a caller-supplied one), auto-calibrating to suppress wildcard/
catch-all responses. Discovered paths are returned under the ``endpoints`` and
``api_endpoints`` keys so they auto-merge into the attack surface and get picked
up by the later injection phases (e.g. planner Phase 17).

Non-destructive: issues GET requests only. Respects scope — the target is
scope-checked before launch and every discovered URL is filtered through the
scope manager.
"""
import asyncio
import json
import os
import shutil
import sys
import tempfile
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from payloads.ffuf_wordlist import COMMON_PATHS


class FFUFTool:
    """Directory/endpoint brute-forcing via ffuf (if installed)."""

    name = "ffuf"

    # Match codes worth surfacing (exists/protected/redirect/err), minus 404.
    MATCH_CODES = "200,201,202,204,301,302,307,308,401,403,405,500"

    def __init__(self, scope):
        self.scope = scope

    def _find_binary(self):
        path = shutil.which("ffuf")
        if path:
            return path
        for cand in (
            os.path.expanduser("~/go/bin/ffuf"),
            "/usr/local/bin/ffuf",
            "/usr/bin/ffuf",
        ):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
        return None

    async def execute(self, url: str, wordlist: str = None, extensions: str = None,
                      threads: int = 40, timeout: int = 180):
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        ffuf_path = self._find_binary()
        if not ffuf_path:
            return {
                "success": False,
                "error": "ffuf binary not installed on system",
                "install_hint": "go install github.com/ffuf/ffuf/v2@latest  (or: apt install ffuf)",
            }

        base = url.rstrip("/")
        fuzz_url = f"{base}/FUZZ"

        # Resolve the wordlist: caller-supplied file, else write the built-in.
        tmp_wordlist = None
        if wordlist and os.path.isfile(wordlist):
            wordlist_path = wordlist
        else:
            tmp_wordlist = tempfile.NamedTemporaryFile(
                mode="w", suffix="_cybrient_ffuf.txt", delete=False
            )
            tmp_wordlist.write("\n".join(COMMON_PATHS))
            tmp_wordlist.flush()
            tmp_wordlist.close()
            wordlist_path = tmp_wordlist.name

        out_fd, out_path = tempfile.mkstemp(suffix="_ffuf.json")
        os.close(out_fd)

        args = [
            ffuf_path,
            "-u", fuzz_url,
            "-w", f"{wordlist_path}:FUZZ",
            "-mc", self.MATCH_CODES,
            "-ac",                       # auto-calibrate: drop wildcard/catch-all noise
            "-t", str(threads),
            "-timeout", "10",
            "-of", "json",
            "-o", out_path,
            "-s",                        # silent (no progress bar on stderr)
            "-noninteractive",
        ]
        if extensions:
            args += ["-e", extensions]

        # Blend in with a realistic browser header set (incl. any WAF-bypass
        # headers the scope learned) so controls like Vercel challenge mode are
        # less likely to serve ffuf a blanket challenge page for every path.
        try:
            from tools.http_headers import build_headers as _bh
            for _k, _v in (_bh(self.scope) or {}).items():
                args += ["-H", f"{_k}: {_v}"]
        except Exception:
            pass

        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                await asyncio.wait_for(proc.communicate(), timeout=timeout)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                    await proc.communicate()
                except Exception:
                    pass
                # ffuf writes results incrementally — parse whatever it produced.

            discovered = self._parse_output(out_path)

        except FileNotFoundError:
            return {
                "success": False,
                "error": "ffuf binary not found / not executable",
                "install_hint": "go install github.com/ffuf/ffuf/v2@latest",
            }
        except Exception as exc:
            msg = str(exc).strip() or type(exc).__name__
            return {"success": False, "error": msg}
        finally:
            for p in (out_path, tmp_wordlist.name if tmp_wordlist else None):
                if p and os.path.exists(p):
                    try:
                        os.unlink(p)
                    except Exception:
                        pass

        # Fingerprint catch-all / soft-404 behaviour: on a SPA every path returns
        # 200, so ffuf (even with -ac) can report nonexistent endpoints. Drop any
        # hit whose status+length just matches the catch-all page.
        catchall = None
        try:
            from recon import baseline as _baseline
            from tools.http_headers import build_headers
            catchall = await _baseline.ensure(self.scope, url, build_headers(self.scope))
        except Exception:
            catchall = getattr(self.scope, "catchall", None)

        # Dynamic wildcard detection on ffuf's OWN result set: a real site does
        # not return many DISTINCT paths with the same status + near-identical
        # body length. When it does (a SPA 200 catch-all, or a WAF/challenge page
        # like Vercel's 403), that whole group is noise, not discovery — drop it.
        # This complements the browser-UA catch-all baseline (which can miss a
        # challenge served only to ffuf's traffic pattern).
        wildcard_sigs = self._wildcard_sigs(discovered)

        # Scope-filter and split into full URLs (endpoints) + paths (api_endpoints).
        endpoints = []
        api_endpoints = []
        pages = []
        results = []
        suppressed = 0
        seen = set()
        for hit in discovered:
            hit_url = hit.get("url", "")
            if not hit_url or hit_url in seen:
                continue
            if not self.scope.is_allowed(hit_url):
                continue
            st, ln = hit.get("status"), hit.get("length")
            if catchall is not None and catchall.matches_meta(st, ln):
                suppressed += 1
                continue
            if self._is_wildcard(st, ln, wildcard_sigs):
                suppressed += 1
                continue
            seen.add(hit_url)
            path = urlparse(hit_url).path or "/"
            endpoints.append(hit_url)
            if path not in api_endpoints:
                api_endpoints.append(path)
            pages.append({"url": hit_url, "status": hit.get("status")})
            results.append({
                "path": path,
                "url": hit_url,
                "status": hit.get("status"),
                "length": hit.get("length"),
            })

        return {
            "success": True,
            "candidate": False,      # recon tool — discovers, does not flag vulns
            "validated": False,
            "category": "recon",
            "url": url,
            "endpoints": endpoints,          # full URLs → attack surface
            "api_endpoints": api_endpoints,  # paths → tested by later phases
            "pages": pages,
            "ffuf_results": results,
            "count": len(results),
            "suppressed_catchall": suppressed,
            "reason": (
                f"ffuf discovered {len(results)} hidden endpoint(s)"
                + (f" ({suppressed} catch-all/soft-404 hit(s) suppressed)" if suppressed else "")
                if results else
                (f"ffuf found no additional endpoints"
                 + (f" ({suppressed} catch-all/soft-404 hit(s) suppressed)" if suppressed else ""))
            ),
        }

    @staticmethod
    def _wildcard_sigs(discovered, min_group=8):
        """Find (status, median_length, tolerance) groups that look like a
        catch-all / WAF wildcard: >= min_group distinct paths collapsing onto one
        status with near-identical body length. A genuine content-discovery
        result set does not do this."""
        import statistics
        from collections import defaultdict
        by_status = defaultdict(list)
        for h in discovered:
            st, ln = h.get("status"), h.get("length")
            if st is None or ln is None:
                continue
            by_status[st].append(ln)
        sigs = []
        for status, lengths in by_status.items():
            if len(lengths) < min_group:
                continue
            med = statistics.median(lengths)
            tol = max(512, int(med * 0.05))
            near = sum(1 for L in lengths if abs(L - med) <= tol)
            # Dominant, tightly-clustered group => wildcard.
            if near >= min_group and near >= 0.8 * len(lengths):
                sigs.append((status, med, tol))
        return sigs

    @staticmethod
    def _is_wildcard(status, length, sigs):
        if status is None or length is None:
            return False
        for (s, med, tol) in sigs:
            if status == s and abs(length - med) <= tol:
                return True
        return False

    @staticmethod
    def _parse_output(out_path):
        """Read ffuf's JSON output file → list of {url, status, length}."""
        if not out_path or not os.path.exists(out_path):
            return []
        try:
            with open(out_path, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
        except Exception:
            return []
        out = []
        for r in (data.get("results") or []):
            out.append({
                "url": r.get("url", ""),
                "status": r.get("status"),
                "length": r.get("length"),
            })
        return out
