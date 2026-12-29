"""JUnit XML exporter for CI/CD gating.

Confirmed / needs-review findings are rendered as <failure>; verification-
"unconfirmed" findings become <skipped> so pipelines can tell signal from noise.
"""
import re
from xml.sax.saxutils import escape, quoteattr
from datetime import datetime, timezone
from typing import List

# XML 1.0 forbids most C0 control characters. Evidence pulled from HTTP
# responses can contain them, and a single illegal byte makes the whole
# report unparseable by CI (Jenkins/GitLab reject the file).
_ILLEGAL_XML_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _clean(v):
    return _ILLEGAL_XML_CHARS.sub("", str(v))


def _attr(v):
    return quoteattr(_clean(v))


def generate_junit(findings: List, target: str, output_path: str = "cybrient_report.xml") -> str:
    tests = len(findings)
    failures = sum(1 for f in findings
                   if getattr(f, "verification", "") != "unconfirmed")
    skipped = tests - failures
    ts = datetime.now(timezone.utc).isoformat()

    lines = ['<?xml version="1.0" encoding="UTF-8"?>']
    lines.append(
        f'<testsuite name="cybrient" tests="{tests}" failures="{failures}" '
        f'skipped="{skipped}" timestamp={_attr(ts)} hostname={_attr(target)}>'
    )
    for f in findings:
        cat = getattr(f, "category", "unknown")
        title = getattr(f, "title", cat)
        sev = getattr(f, "severity", "info")
        url = getattr(f, "url", "")
        param = getattr(f, "parameter", "") or "-"
        verdict = getattr(f, "verification", "unverified")
        name = f"{cat}: {param} @ {url}"
        lines.append(f'  <testcase classname={_attr("cybrient." + cat)} name={_attr(name)}>')
        if verdict == "unconfirmed":
            lines.append(f'    <skipped message={_attr("unconfirmed (likely false positive)")}/>')
        else:
            msg = f"[{sev}] {title} ({verdict})"
            detail = (getattr(f, "description", "") or "") + "\n" + \
                     (getattr(f, "verification_detail", "") or "")
            lines.append(f'    <failure message={_attr(msg)} type={_attr(cat)}>')
            lines.append("      " + escape(_clean(detail.strip())))
            lines.append("    </failure>")
        lines.append("  </testcase>")
    lines.append("</testsuite>")

    xml = "\n".join(lines)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(xml)
    return output_path
