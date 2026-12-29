import json
import html
from datetime import datetime, timezone
from typing import List
from collections import Counter

from agent.findings import Finding
from reporting.cvss import estimate_cvss_for_category
from reporting.poc_generator import generate_curl_poc, generate_remediation
from reporting.autofix import generate_fix

# Severity rank shared with FindingStore.get_all / diff.py. Anything not in
# the map is normalized to "info" so charts and totals never silently drop
# findings (mirrors FindingStore.severity_counts).
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _norm_severity(severity: str) -> str:
    sev = (severity or "").lower()
    return sev if sev in _SEV_RANK else "info"


def _sort_key(f: Finding):
    return (
        _SEV_RANK.get(_norm_severity(f.severity), 5),
        (f.category or "").lower(),
        f.url or "",
        f.parameter or "",
        f.title or "",
    )


class ReportGenerator:
    def __init__(self, findings: List[Finding], target: str, scan_duration: float = 0.0, scan_mode: str = "standard"):
        # Deterministic, severity-prioritized ordering for every output
        # format — scan-order insertion is neither stable across runs nor
        # useful to a reader, and unstable ordering makes report diffs noisy.
        self.findings = sorted(findings, key=_sort_key)
        self.target = target
        self.scan_duration = scan_duration
        self.scan_mode = scan_mode

        # Populate a concrete suggested fix on every finding (deterministic,
        # offline) so it flows into JSON / Markdown / HTML consistently.
        for _f in self.findings:
            if not getattr(_f, "fix_patch", ""):
                try:
                    _f.fix_patch = generate_fix(_f)["patch"]
                except Exception:
                    pass

    def generate_json(self, output_path: str):
        data = {
            "target": self.target,
            "scan_mode": self.scan_mode,
            "scan_duration_seconds": self.scan_duration,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings]
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    def generate_markdown(self, output_path: str):
        lines = [
            f"# Penetration Test Report — {self.target}",
            "",
            f"**Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"**Scan Mode:** {self.scan_mode}",
            f"**Total Findings:** {len(self.findings)}",
            "",
            "## Findings Summary",
            ""
        ]

        for i, f in enumerate(self.findings, 1):
            score, vector = estimate_cvss_for_category(f.category)
            poc = generate_curl_poc(f)
            remediation = generate_remediation(f)
            fix = generate_fix(f)

            lines.extend([
                f"### {i}. {f.title}",
                f"- **Severity:** {f.severity.upper()} (CVSS {score})",
                f"- **Category:** {f.category}",
                f"- **URL:** `{f.url}`",
                f"- **Parameter:** `{f.parameter or 'N/A'}`",
                "",
                f"**Description:** {f.description or 'Vulnerability detected during automated scanning.'}",
                "",
            ])
            if f.evidence:
                lines.append("**Evidence:**")
                lines.append("")
                for e in f.evidence[:10]:
                    lines.append(f"- `{str(e)}`")
                lines.append("")
            lines.extend([
                "**Proof of Concept:**",
                "```bash",
                poc,
                "```",
                "",
                f"**Remediation:** {remediation}",
                "",
                f"**Suggested Fix** ({fix['kind']}):",
                f"```{fix['language']}",
                fix["patch"],
                "```",
                "---",
                ""
            ])

        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

    def generate_html(self, output_path: str):
        """Generate a professional, self-contained HTML security report."""

        timestamp = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')

        # Severity counts for the summary — normalized so a non-canonical
        # severity lands in "info" instead of vanishing from the chart.
        sev_counts = Counter()
        for f in self.findings:
            sev_counts[_norm_severity(f.severity)] += 1

        # Determine overall risk rating
        if sev_counts.get("critical", 0) > 0:
            risk_level, risk_color = "CRITICAL", "#ef4444"
        elif sev_counts.get("high", 0) > 0:
            risk_level, risk_color = "HIGH", "#f59e0b"
        elif sev_counts.get("medium", 0) > 0:
            risk_level, risk_color = "MEDIUM", "#3b82f6"
        elif sev_counts.get("low", 0) > 0:
            risk_level, risk_color = "LOW", "#22c55e"
        else:
            risk_level, risk_color = "INFORMATIONAL", "#94a3b8"

        # Format scan duration
        if self.scan_duration > 60:
            duration_str = f"{self.scan_duration / 60:.1f} min"
        else:
            duration_str = f"{self.scan_duration:.0f} sec"

        # Build finding cards HTML
        findings_html = ""
        for i, f in enumerate(self.findings, 1):
            score, vector = estimate_cvss_for_category(f.category)
            poc = generate_curl_poc(f)
            remediation_text = generate_remediation(f)
            fix = generate_fix(f)
            sev = _norm_severity(f.severity)

            sev_badge_color = {
                "critical": "#ef4444",
                "high": "#f59e0b",
                "medium": "#3b82f6",
                "low": "#22c55e",
                "info": "#94a3b8"
            }.get(sev, "#94a3b8")

            esc = html.escape

            evidence_html = ""
            if f.evidence:
                evidence_items = "".join(
                    f"<li>{esc(str(e))}</li>" for e in f.evidence[:10]
                )
                evidence_html = f"""
                <div class="evidence">
                    <strong>Evidence:</strong>
                    <ul>{evidence_items}</ul>
                </div>"""

            findings_html += f"""
            <div class="finding-card">
                <div class="finding-header">
                    <span class="finding-number">#{i}</span>
                    <span class="severity-badge" style="background:{sev_badge_color}">{esc(sev.upper())}</span>
                    <span class="cvss-score">CVSS {score}</span>
                </div>
                <h3 class="finding-title">{esc(f.title)}</h3>
                <div class="finding-meta">
                    <span><strong>Category:</strong> {esc(f.category)}</span>
                    <span><strong>URL:</strong> <code>{esc(f.url)}</code></span>
                    <span><strong>Parameter:</strong> <code>{esc(f.parameter or 'N/A')}</code></span>
                </div>
                <p class="finding-desc">{esc(f.description or 'Vulnerability detected during automated scanning.')}</p>
                {evidence_html}
                <details class="poc-section">
                    <summary>Proof of Concept</summary>
                    <pre><code>{esc(poc)}</code></pre>
                </details>
                <div class="remediation">
                    <strong>Remediation:</strong> {esc(remediation_text)}
                </div>
                <details class="poc-section fix-section">
                    <summary>Suggested Fix ({esc(fix['kind'])})</summary>
                    <pre><code>{esc(fix['patch'])}</code></pre>
                </details>
            </div>"""

        # Severity bar chart data
        sev_order = ["critical", "high", "medium", "low", "info"]
        sev_colors = {
            "critical": "#ef4444", "high": "#f59e0b",
            "medium": "#3b82f6", "low": "#22c55e", "info": "#94a3b8"
        }
        max_count = max(sev_counts.values()) if sev_counts else 1
        bars_html = ""
        for sev in sev_order:
            count = sev_counts.get(sev, 0)
            pct = (count / max_count * 100) if max_count > 0 else 0
            bars_html += f"""
            <div class="bar-row">
                <span class="bar-label">{sev.upper()}</span>
                <div class="bar-track">
                    <div class="bar-fill" style="width:{pct}%;background:{sev_colors[sev]}"></div>
                </div>
                <span class="bar-count">{count}</span>
            </div>"""

        esc_target = html.escape(self.target)

        full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Cybrient Security Report — {esc_target}</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.6}}
.container{{max-width:960px;margin:0 auto;padding:2rem 1.5rem}}
header{{text-align:center;padding:3rem 0 2rem;border-bottom:1px solid #1e293b}}
header h1{{font-size:2rem;font-weight:700;background:linear-gradient(135deg,#06b6d4,#8b5cf6);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}}
header .subtitle{{color:#94a3b8;font-size:.95rem;margin-top:.5rem}}
.meta-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1rem;margin:2rem 0}}
.meta-card{{background:#1e293b;border-radius:12px;padding:1.25rem;text-align:center}}
.meta-card .label{{font-size:.75rem;text-transform:uppercase;letter-spacing:.08em;color:#64748b}}
.meta-card .value{{font-size:1.5rem;font-weight:700;margin-top:.25rem}}
.risk-banner{{text-align:center;padding:1.5rem;border-radius:12px;margin:2rem 0;border:2px solid {risk_color};background:{risk_color}15}}
.risk-banner h2{{color:{risk_color};font-size:1.4rem}}
.chart-section{{background:#1e293b;border-radius:12px;padding:1.5rem;margin:2rem 0}}
.chart-section h2{{font-size:1.1rem;margin-bottom:1rem;color:#cbd5e1}}
.bar-row{{display:flex;align-items:center;gap:.75rem;margin-bottom:.6rem}}
.bar-label{{width:80px;font-size:.8rem;font-weight:600;text-align:right;color:#94a3b8}}
.bar-track{{flex:1;height:22px;background:#0f172a;border-radius:6px;overflow:hidden}}
.bar-fill{{height:100%;border-radius:6px;transition:width .6s ease}}
.bar-count{{width:30px;font-size:.85rem;font-weight:700;color:#e2e8f0}}
.findings-section h2{{font-size:1.3rem;margin:2.5rem 0 1rem;color:#cbd5e1}}
.finding-card{{background:#1e293b;border-radius:12px;padding:1.5rem;margin-bottom:1.25rem;border-left:4px solid #334155;transition:border-color .2s}}
.finding-card:hover{{border-left-color:#06b6d4}}
.finding-header{{display:flex;align-items:center;gap:.75rem;margin-bottom:.5rem}}
.finding-number{{color:#64748b;font-weight:700;font-size:.85rem}}
.severity-badge{{padding:.15rem .6rem;border-radius:999px;font-size:.7rem;font-weight:700;color:#fff;letter-spacing:.04em}}
.cvss-score{{font-size:.8rem;color:#94a3b8;margin-left:auto}}
.finding-title{{font-size:1.05rem;font-weight:600;color:#f1f5f9;margin-bottom:.75rem}}
.finding-meta{{display:flex;flex-wrap:wrap;gap:.5rem 1.5rem;font-size:.85rem;color:#94a3b8;margin-bottom:.75rem}}
.finding-meta code{{background:#0f172a;padding:.1rem .4rem;border-radius:4px;font-size:.8rem;color:#67e8f9}}
.finding-desc{{font-size:.9rem;color:#cbd5e1;margin-bottom:.75rem}}
.evidence{{font-size:.85rem;color:#94a3b8;margin-bottom:.75rem}}
.evidence ul{{margin-left:1.25rem;margin-top:.25rem}}
.evidence li{{margin-bottom:.2rem}}
details.poc-section{{margin-bottom:.75rem}}
details.poc-section summary{{cursor:pointer;font-size:.85rem;font-weight:600;color:#06b6d4;padding:.4rem 0}}
details.poc-section pre{{background:#0f172a;padding:1rem;border-radius:8px;overflow-x:auto;font-size:.8rem;color:#67e8f9;margin-top:.5rem}}
.remediation{{font-size:.85rem;color:#a5b4c8;background:#0f172a;padding:.75rem 1rem;border-radius:8px;border-left:3px solid #22c55e}}
footer{{text-align:center;padding:2rem 0;margin-top:3rem;border-top:1px solid #1e293b;color:#475569;font-size:.8rem}}
@media print{{body{{background:#fff;color:#1e293b}}.finding-card,.meta-card,.chart-section,.risk-banner{{border:1px solid #e2e8f0;background:#f8fafc}}.finding-meta code,details.poc-section pre,.remediation{{background:#f1f5f9}}.bar-track{{background:#e2e8f0}}header h1{{-webkit-text-fill-color:#0f172a;color:#0f172a}}}}
</style>
</head>
<body>
<div class="container">
<header>
    <h1>CYBRIENT Security Report</h1>
    <div class="subtitle">Autonomous AI Penetration Test Assessment</div>
</header>

<div class="meta-grid">
    <div class="meta-card">
        <div class="label">Target</div>
        <div class="value" style="font-size:1rem;word-break:break-all">{esc_target}</div>
    </div>
    <div class="meta-card">
        <div class="label">Scan Mode</div>
        <div class="value">{html.escape(self.scan_mode.upper())}</div>
    </div>
    <div class="meta-card">
        <div class="label">Duration</div>
        <div class="value">{duration_str}</div>
    </div>
    <div class="meta-card">
        <div class="label">Total Findings</div>
        <div class="value">{len(self.findings)}</div>
    </div>
</div>

<div class="risk-banner">
    <h2>Overall Risk: {risk_level}</h2>
</div>

<div class="chart-section">
    <h2>Severity Breakdown</h2>
    {bars_html}
</div>

<div class="findings-section">
    <h2>Detailed Findings</h2>
    {findings_html if findings_html else '<p style="color:#64748b;text-align:center;padding:2rem">No vulnerabilities found.</p>'}
</div>

<footer>
    <p>Generated by <strong>Cybrient Pentesting Agent</strong> on {timestamp}</p>
    <p>This report is intended for authorized personnel only.</p>
</footer>
</div>
</body>
</html>"""

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(full_html)

