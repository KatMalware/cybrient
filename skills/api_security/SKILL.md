---
name: api_security
description: API-specific security testing skill
tools:
  - ffuf
  - postman
  - curl
priority_params:
  - api_key
  - token
  - session_id
severity_override: HIGH
---
# API Security Testing
This skill focuses on identifying vulnerabilities specific to APIs, such as REST, GraphQL, and SOAP endpoints.

## Testing Methodologies:
- Test for BOLA (Broken Object Level Authorization)
- Check for broken authentication mechanisms
- Look for excessive data exposure in API responses
- Attempt mass assignment attacks
- Check for security misconfigurations and improper rate limiting

Ensure endpoints are documented and fuzz parameters aggressively.
