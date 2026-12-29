"""Diff two JSON scan reports for regression gating.

A finding's identity is (category, host+path, parameter). Comparing two runs
yields new / fixed / unchanged / regressed sets — the core of recurring-scan
value and CI pass/fail gating.
"""
import json
from urllib.parse import urlparse


def _load(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    # Accept either {"findings":[...]} or a bare list.
    if isinstance(data, dict):
        return data.get("findings", [])
    return data


def _key(finding: dict):
    cat = (finding.get("category") or "").lower()
    url = finding.get("url") or ""
    p = urlparse(url if "://" in url else f"http://{url}")
    loc = f"{p.netloc}{p.path}"
    param = finding.get("parameter") or ""
    return (cat, loc, param)


def _index(findings):
    out = {}
    for f in findings:
        out[_key(f)] = f
    return out


def diff_reports(old_path: str, new_path: str) -> dict:
    old = _index(_load(old_path))
    new = _index(_load(new_path))

    new_keys = set(new) - set(old)
    fixed_keys = set(old) - set(new)
    common = set(old) & set(new)

    regressed = []   # same finding, severity got worse
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for k in common:
        o_sev = sev_rank.get((old[k].get("severity") or "info").lower(), 5)
        n_sev = sev_rank.get((new[k].get("severity") or "info").lower(), 5)
        if n_sev < o_sev:
            regressed.append(new[k])

    return {
        "new": [new[k] for k in new_keys],
        "fixed": [old[k] for k in fixed_keys],
        "unchanged": [new[k] for k in common],
        "regressed": regressed,
        "summary": {
            "new": len(new_keys),
            "fixed": len(fixed_keys),
            "unchanged": len(common),
            "regressed": len(regressed),
        },
    }


def render_diff(result: dict) -> str:
    s = result["summary"]
    lines = [
        "Scan Diff",
        "=========",
        f"  NEW:        {s['new']}",
        f"  FIXED:      {s['fixed']}",
        f"  UNCHANGED:  {s['unchanged']}",
        f"  REGRESSED:  {s['regressed']}",
    ]
    if result["new"]:
        lines.append("")
        lines.append("New findings:")
        for f in result["new"]:
            lines.append(f"  + [{f.get('severity','?')}] {f.get('category','?')} "
                         f"{f.get('parameter') or ''} @ {f.get('url','')}")
    if result["fixed"]:
        lines.append("")
        lines.append("Fixed findings:")
        for f in result["fixed"]:
            lines.append(f"  - [{f.get('severity','?')}] {f.get('category','?')} "
                         f"{f.get('parameter') or ''} @ {f.get('url','')}")
    return "\n".join(lines)
