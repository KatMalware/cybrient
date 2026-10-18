# Cybrient Attack Dataset

Generated: 2026-10-08T17:42:32.863231Z
Attack types: **29**  |  Total payload samples: **854**

Grounded entirely in this project: payloads come from `payloads/*.py`; CWE/OWASP/CVSS/
remediation come from `agents/validation_agent.py`. Nothing is invented.

## Files
- `attacks.json`  — one structured record per attack (metadata + payloads + detection signatures).
- `attacks.jsonl` — one labeled sample per line: `{"text": <payload>, "label": <attack>, "malicious": 1, ...}`.
  Use for training/evaluating a payload classifier or for fuzzing corpora.

## Record schema (attacks.json)
`id, name, category, description, severity, cvss_score, cvss_vector, cwe_id, cwe_name,
owasp_category, remediation, payload_count, payloads[], detection_signatures[], source_module`

## Coverage
| attack | severity | cwe | payloads | source |
|---|---|---|---|---|
| xss | medium | CWE-79 | 54 | payloads/xss.py |
| sqli | critical | CWE-89 | 118 | payloads/sqli.py |
| blind_sqli | high | CWE-89 | 37 | payloads/blind_sqli.py |
| nosqli | high | CWE-943 | 27 | payloads/nosqli.py |
| lfi | high | CWE-22 | 31 | payloads/lfi.py |
| cmdi | critical | CWE-78 | 30 | payloads/cmdi.py |
| ssti | critical | CWE-1336 | 17 | payloads/ssti.py |
| ssrf | high | CWE-918 | 31 | payloads/ssrf_payloads.py |
| idor | medium | CWE-639 | 45 | payloads/idor.py |
| open_redirect | medium | CWE-601 | 15 | payloads/open_redirect.py |
| csrf | medium | CWE-352 | 0 | external/detection-based |
| headers | medium | CWE-693 | 0 | payloads/headers.py |
| auth | high | CWE-287 | 64 | payloads/auth.py |
| http_smuggling | critical | CWE-444 | 26 | payloads/http_smuggling.py |
| jwt_analyzer | high | CWE-347 | 64 | payloads/jwt.py |
| dom_xss | medium | CWE-79 | 10 | payloads/dom_xss.py |
| file_upload | high | CWE-434 | 77 | payloads/file_upload.py |
| info_disclosure | medium | CWE-200 | 65 | payloads/info_disclosure.py |
| business_logic | high | CWE-840 | 57 | payloads/business_logic.py |
| nuclei | high | CWE-1035 | 0 | external/detection-based |
| nikto | medium | CWE-16 | 0 | external/detection-based |
| crlf | medium | CWE-93 | 8 | payloads/crlf.py |
| xpath | high | CWE-643 | 10 | payloads/xpath.py |
| ldap | high | CWE-90 | 9 | payloads/ldap.py |
| cors | medium | CWE-942 | 8 | payloads/cors.py |
| host_header | medium | CWE-644 | 7 | payloads/host_header.py |
| graphql | medium | CWE-200 | 11 | payloads/graphql.py |
| clickjacking | medium | CWE-1021 | 3 | payloads/clickjacking.py |
| secrets | high | CWE-312 | 30 | payloads/secrets.py |

> `csrf`, `nuclei`, `nikto` are detection/external-tool based, so their `payloads` list is
> empty by design; their technique notes live under `detection_signatures`.
