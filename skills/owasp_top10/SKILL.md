---
name: owasp_top10
description: OWASP Top 10 comprehensive testing skill
tools:
  - nmap
  - sqlmap
  - nikto
priority_params:
  - id
  - user
  - email
severity_override: null
---
# OWASP Top 10 Testing
This skill provides comprehensive instructions for testing against the OWASP Top 10 vulnerabilities.

## Focus Areas:
1. Broken Access Control
2. Cryptographic Failures
3. Injection
4. Insecure Design
5. Security Misconfiguration
6. Vulnerable and Outdated Components
7. Identification and Authentication Failures
8. Software and Data Integrity Failures
9. Security Logging and Monitoring Failures
10. Server-Side Request Forgery (SSRF)

Always verify findings to eliminate false positives.
