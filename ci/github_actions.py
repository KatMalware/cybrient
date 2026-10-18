def format_github_annotation(finding) -> str:
    sev = finding.get("severity", "medium").lower()
    level = "error" if sev in ["critical", "high"] else "warning"
    return f"::{level} file={finding.get('url')}::Cybrient [{finding.get('category')}]: {finding.get('title')}"


def get_exit_code(findings: list) -> int:
    if not findings:
        return 0
    has_critical = any(f.get("severity", "").lower() in ["critical", "high"] for f in findings)
    return 2 if has_critical else 1
