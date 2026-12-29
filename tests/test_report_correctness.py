"""Report correctness: every writer must survive real-world finding data.

Covers the failure modes found during the industrial-readiness audit:
- text writers opened without encoding= crash on Windows (cp1252) the
  moment evidence contains non-ASCII bytes from an HTTP response
- JUnit XML containing control characters is rejected by CI parsers
- the PDF backend crashed outright on Finding dataclasses (.get on a
  dataclass) and on markup characters inside Paragraph text
- HTML severity charts silently dropped non-canonical severities
- findings were rendered in nondeterministic scan order

Fully offline — synthetic findings only.
"""
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime

import pytest

from agent.findings import Finding
from reporting.generator import ReportGenerator
from reporting.junit import generate_junit
from reporting.sarif import generate_sarif
from reporting.diff import diff_reports
from reporting import pdf_report
from reporting.pdf_report import PDFReportGenerator

TARGET = "http://target.local"
# Bytes that actually show up in reflected responses / payloads
UNICODE_EVIDENCE = "reflected: <script>alert('xss—ünikode—😀')</script>"
CTRL_CHARS = "line one\x00 with\x0b control\x1f chars"


def _finding(**kw):
    base = dict(
        title="Test Finding",
        category="xss",
        severity="medium",
        confidence="high",
        url=f"{TARGET}/search",
        parameter="q",
        description="Reflected XSS in search parameter.",
        evidence=[UNICODE_EVIDENCE],
    )
    base.update(kw)
    return Finding(**base)


# ----------------------------------------------------------------------
# JSON writer
# ----------------------------------------------------------------------

def test_json_utf8_roundtrip_and_tz_aware_timestamp(tmp_path):
    gen = ReportGenerator([_finding()], TARGET)
    out = tmp_path / "report.json"
    gen.generate_json(str(out))

    raw = out.read_bytes()
    data = json.loads(raw.decode("utf-8"))  # must be valid utf-8 on disk
    assert UNICODE_EVIDENCE in data["findings"][0]["evidence"][0]

    ts = datetime.fromisoformat(data["timestamp"])
    assert ts.tzinfo is not None, "timestamp must be timezone-aware"


def test_json_findings_sorted_by_severity(tmp_path):
    findings = [
        _finding(title="low one", severity="low", parameter="a"),
        _finding(title="crit one", severity="critical", parameter="b"),
        _finding(title="info one", severity="info", parameter="c"),
        _finding(title="high one", severity="high", parameter="d"),
    ]
    out = tmp_path / "report.json"
    ReportGenerator(findings, TARGET).generate_json(str(out))

    titles = [f["title"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]]
    assert titles == ["crit one", "high one", "low one", "info one"]


# ----------------------------------------------------------------------
# Markdown / HTML writers
# ----------------------------------------------------------------------

def test_markdown_utf8_roundtrip(tmp_path):
    out = tmp_path / "report.md"
    ReportGenerator([_finding()], TARGET).generate_markdown(str(out))
    text = out.read_text(encoding="utf-8")
    assert UNICODE_EVIDENCE in text


def test_html_utf8_escapes_and_shows_evidence(tmp_path):
    out = tmp_path / "report.html"
    ReportGenerator([_finding()], TARGET).generate_html(str(out))
    text = out.read_text(encoding="utf-8")
    # Evidence must be escaped (no live <script> in the report)...
    assert "<script>alert" not in text
    assert "&lt;script&gt;" in text
    # ...but still readable
    assert "ünikode" in text and "😀" in text


def test_html_chart_counts_match_findings_with_unknown_severity(tmp_path):
    findings = [
        _finding(severity="high", parameter="a"),
        _finding(severity="warning", parameter="b"),  # non-canonical → info bucket
    ]
    out = tmp_path / "report.html"
    ReportGenerator(findings, TARGET).generate_html(str(out))
    text = out.read_text(encoding="utf-8")

    def bar_count(label):
        m = re.search(
            rf'<span class="bar-label">{label}</span>.*?'
            r'<span class="bar-count">(\d+)</span>',
            text, re.S,
        )
        assert m, f"{label} bar missing"
        return int(m.group(1))

    assert bar_count("HIGH") == 1
    assert bar_count("INFO") == 1  # unknown severity normalized, not dropped
    assert "Overall Risk: HIGH" in text


def test_empty_findings_render_cleanly(tmp_path):
    gen = ReportGenerator([], TARGET)
    j = tmp_path / "r.json"
    h = tmp_path / "r.html"
    m = tmp_path / "r.md"
    gen.generate_json(str(j))
    gen.generate_html(str(h))
    gen.generate_markdown(str(m))
    assert json.loads(j.read_text(encoding="utf-8"))["total_findings"] == 0
    assert "No vulnerabilities found." in h.read_text(encoding="utf-8")
    assert "Total Findings:** 0" in m.read_text(encoding="utf-8")


# ----------------------------------------------------------------------
# JUnit XML
# ----------------------------------------------------------------------

def test_junit_output_is_well_formed_despite_control_chars(tmp_path):
    f = _finding(description=CTRL_CHARS, verification_detail=CTRL_CHARS)
    out = tmp_path / "report.xml"
    generate_junit([f], TARGET, str(out))

    # ElementTree rejects XML-1.0-illegal characters — parses only if clean
    root = ET.parse(str(out)).getroot()
    assert root.tag == "testsuite"
    assert root.attrib["tests"] == "1"
    assert root.attrib["failures"] == "1"


def test_junit_unconfirmed_findings_become_skips(tmp_path):
    confirmed = _finding(parameter="a", verification="confirmed")
    noise = _finding(parameter="b", verification="unconfirmed")
    out = tmp_path / "report.xml"
    generate_junit([confirmed, noise], TARGET, str(out))

    root = ET.parse(str(out)).getroot()
    assert root.attrib["tests"] == "2"
    assert root.attrib["failures"] == "1"
    assert root.attrib["skipped"] == "1"


# ----------------------------------------------------------------------
# SARIF
# ----------------------------------------------------------------------

def test_sarif_rule_names_are_stable_per_category(tmp_path):
    findings = [
        _finding(title="First blind SQLi title", category="blind_sqli", parameter="a"),
        _finding(title="Second blind SQLi title", category="blind_sqli", parameter="b"),
    ]
    out = tmp_path / "report.sarif"
    sarif = generate_sarif(findings, TARGET, output_path=str(out))

    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert len(rules) == 1
    # Rule name describes the category, not whichever finding came first
    assert rules[0]["name"] == "Blind Sqli"
    assert len(sarif["runs"][0]["results"]) == 2

    # File on disk is valid utf-8
    json.loads(out.read_text(encoding="utf-8"))


# ----------------------------------------------------------------------
# PDF
# ----------------------------------------------------------------------

@pytest.mark.skipif(not pdf_report.REPORTLAB_AVAILABLE, reason="reportlab not installed")
def test_pdf_reportlab_accepts_finding_dataclasses(tmp_path):
    """Finding objects used to crash the PDF path (.get on a dataclass),
    and '<' in a title crashed reportlab's Paragraph parser."""
    findings = [
        _finding(title=f"<script>{UNICODE_EVIDENCE}", description="multi\nline\ndesc"),
    ]
    out = tmp_path / "report.pdf"
    result = PDFReportGenerator(findings, TARGET, 65.0, "quick").generate(str(out))
    assert out.exists() and out.stat().st_size > 0
    assert result == str(out)


@pytest.mark.skipif(not pdf_report.FPDF_AVAILABLE, reason="fpdf2 not installed")
def test_pdf_fpdf_backend_handles_finding_objects_and_unicode(tmp_path, monkeypatch):
    monkeypatch.setattr(pdf_report, "REPORTLAB_AVAILABLE", False)
    monkeypatch.setattr(pdf_report, "FPDF_AVAILABLE", True)
    findings = [_finding(title=UNICODE_EVIDENCE)]
    out = tmp_path / "report_fpdf.pdf"
    pdf_report.PDFReportGenerator(findings, TARGET, 5.0, "quick").generate(str(out))
    assert out.exists() and out.stat().st_size > 0


# ----------------------------------------------------------------------
# Diff
# ----------------------------------------------------------------------

def test_diff_reports_roundtrip_utf8(tmp_path):
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    ReportGenerator([_finding(parameter="a")], TARGET).generate_json(str(old))
    ReportGenerator(
        [_finding(parameter="a"), _finding(parameter="b", severity="critical")],
        TARGET,
    ).generate_json(str(new))

    result = diff_reports(str(old), str(new))
    assert result["summary"]["unchanged"] == 1
    assert result["summary"]["new"] == 1
    assert result["summary"]["fixed"] == 0
