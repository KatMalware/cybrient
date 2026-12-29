"""SARIF 2.1.0 report generator for Cybrient findings.

Produces SARIF output compatible with GitHub Security tab,
Azure DevOps, and other CI/CD security integrations.
"""

import json
from datetime import datetime, timezone
from typing import List

from agent.findings import Finding


# OWASP → CWE mapping for rule metadata
CATEGORY_CWE = {
    "xss": {"cwe": "CWE-79", "owasp": "A03:2021"},
    "sqli": {"cwe": "CWE-89", "owasp": "A03:2021"},
    "blind_sqli": {"cwe": "CWE-89", "owasp": "A03:2021"},
    "nosqli": {"cwe": "CWE-943", "owasp": "A03:2021"},
    "cmdi": {"cwe": "CWE-78", "owasp": "A03:2021"},
    "lfi": {"cwe": "CWE-98", "owasp": "A03:2021"},
    "ssrf": {"cwe": "CWE-918", "owasp": "A10:2021"},
    "csrf": {"cwe": "CWE-352", "owasp": "A08:2021"},
    "idor": {"cwe": "CWE-639", "owasp": "A01:2021"},
    "auth": {"cwe": "CWE-287", "owasp": "A07:2021"},
    "headers": {"cwe": "CWE-693", "owasp": "A05:2021"},
    "http_smuggling": {"cwe": "CWE-444", "owasp": "A05:2021"},
    "ssti": {"cwe": "CWE-1336", "owasp": "A03:2021"},
    "dom_xss": {"cwe": "CWE-79", "owasp": "A03:2021"},
    "jwt_analyzer": {"cwe": "CWE-347", "owasp": "A02:2021"},
    "file_upload": {"cwe": "CWE-434", "owasp": "A04:2021"},
    "info_disclosure": {"cwe": "CWE-200", "owasp": "A05:2021"},
    "business_logic": {"cwe": "CWE-840", "owasp": "A04:2021"},
    "open_redirect": {"cwe": "CWE-601", "owasp": "A01:2021"},
    "nuclei": {"cwe": "CWE-1035", "owasp": "A06:2021"},
    "nikto": {"cwe": "CWE-16", "owasp": "A05:2021"},
    "cve": {"cwe": "CWE-1395", "owasp": "A06:2021"},
    "crlf": {"cwe": "CWE-93", "owasp": "A03:2021"},
    "xpath": {"cwe": "CWE-643", "owasp": "A03:2021"},
    "ldap": {"cwe": "CWE-90", "owasp": "A03:2021"},
    "cors": {"cwe": "CWE-942", "owasp": "A05:2021"},
    "host_header": {"cwe": "CWE-644", "owasp": "A03:2021"},
    "graphql": {"cwe": "CWE-200", "owasp": "A05:2021"},
    "clickjacking": {"cwe": "CWE-1021", "owasp": "A05:2021"},
    "secrets": {"cwe": "CWE-312", "owasp": "A02:2021"},
    "xxe": {"cwe": "CWE-611", "owasp": "A05:2021"},
    "prototype_pollution": {"cwe": "CWE-1321", "owasp": "A03:2021"},
    "mass_assignment": {"cwe": "CWE-915", "owasp": "A08:2021"},
    "rate_limit": {"cwe": "CWE-307", "owasp": "A07:2021"},
    "deserialization": {"cwe": "CWE-502", "owasp": "A08:2021"},
    "code_injection": {"cwe": "CWE-95", "owasp": "A03:2021"},
    "weak_crypto": {"cwe": "CWE-327", "owasp": "A02:2021"},
}

SEVERITY_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def generate_sarif(
    findings: List[Finding],
    target: str,
    scan_mode: str = "standard",
    output_path: str = "findings.sarif",
) -> dict:
    """Generate a SARIF 2.1.0 report from Cybrient findings."""

    rules = []
    results = []
    seen_rule_ids = set()

    for idx, finding in enumerate(findings):
        category = finding.category.lower()
        meta = CATEGORY_CWE.get(category, {"cwe": "CWE-0", "owasp": "N/A"})

        rule_id = f"cybrient/{category}"

        # Build rule if not already seen. The rule name must describe the
        # category, not whichever finding happened to come first — viewers
        # (e.g. GitHub code scanning) display it for every result of the rule.
        if rule_id not in seen_rule_ids:
            seen_rule_ids.add(rule_id)
            rule_name = category.replace("_", " ").title()
            rules.append({
                "id": rule_id,
                "name": rule_name,
                "shortDescription": {
                    "text": rule_name,
                },
                "fullDescription": {
                    "text": finding.description or f"{category} vulnerability detected by Cybrient.",
                },
                "helpUri": f"https://cwe.mitre.org/data/definitions/{meta['cwe'].split('-')[1]}.html",
                "properties": {
                    "tags": [
                        "security",
                        meta["owasp"],
                        meta["cwe"],
                        category,
                    ],
                },
            })

        # Build result
        level = SEVERITY_LEVEL_MAP.get(
            finding.severity.lower(), "warning"
        )

        result = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": (
                    f"{finding.title}: {finding.description or 'Vulnerability detected.'}\n"
                    f"Parameter: {finding.parameter or 'N/A'}\n"
                    f"Remediation: {finding.remediation or 'Apply secure coding practices.'}"
                ),
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": finding.url,
                        },
                    },
                }
            ],
            "properties": {
                "severity": finding.severity,
                "confidence": finding.confidence,
                "parameter": finding.parameter or "",
                "category": category,
                "cvss_score": getattr(finding, "cvss_score", 0.0),
            },
        }

        results.append(result)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Cybrient",
                        "version": "1.0.0",
                        "informationUri": "https://cybrient.ai",
                        "semanticVersion": "1.0.0",
                        "rules": rules,
                    },
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": datetime.now(timezone.utc).isoformat(),
                        "properties": {
                            "target": target,
                            "scanMode": scan_mode,
                        },
                    }
                ],
            }
        ],
    }

    # Write to file
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(sarif, f, indent=2)

    return sarif
