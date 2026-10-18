"""AI-Powered Response Analysis Engine.

Uses LLM (Gemini/GPT) to intelligently analyze HTTP responses for vulnerability signals,
going beyond simple string matching to detect obfuscated, encoded, or behavioral indicators.
"""

import json


class AIResponseAnalyzer:
    """Uses LLM to analyze HTTP responses for vulnerability signals."""

    def __init__(self, llm_provider=None):
        self.llm_provider = llm_provider

    def _local_analyze(self, tool_name: str, payload: str, parameter: str,
                       response_body: str, status_code: int) -> dict:
        """Offline heuristic analysis using the local ML classifier + reflection.

        Works without any LLM (e.g. when the API quota is exhausted). Reflection
        of the payload is the primary signal; the classifier corroborates the
        payload's attack category.
        """
        try:
            from ml.classifier import classify, is_available
            cls = classify(payload) if payload else {"category": None, "confidence": 0.0}
            ml_ok = is_available()
        except Exception:
            cls, ml_ok = {"category": None, "confidence": 0.0}, False

        reflected = bool(payload) and bool(response_body) and payload in response_body
        category_match = ml_ok and cls.get("category") == tool_name

        confidence = 0
        if reflected:
            confidence = 60 if category_match else 45

        parts = []
        if reflected:
            parts.append("payload reflected unencoded in response")
        if ml_ok and cls.get("category"):
            parts.append(f"ML-classified payload as {cls.get('category')} "
                         f"(conf {cls.get('confidence')})")
        parts.append(f"HTTP {status_code}")

        return {
            "vulnerable": bool(reflected),
            "confidence": confidence,
            "explanation": "Offline analysis (no LLM): " + "; ".join(parts),
            "engine": "local-ml",
        }

    async def analyze(self, tool_name: str, payload: str, url: str, parameter: str,
                      response_body: str, status_code: int, response_headers: dict = None) -> dict:
        """Analyze an HTTP response for vulnerability indicators using AI.

        Returns:
            dict with keys: vulnerable (bool), confidence (int 0-100), explanation (str)
        """
        if not self.llm_provider:
            return self._local_analyze(tool_name, payload, parameter, response_body, status_code)

        # Truncate response body to avoid token overflow
        body_snippet = response_body[:2000] if response_body else ""
        headers_str = json.dumps(response_headers or {}, indent=2)[:500]

        prompt = f"""You are a senior penetration tester analyzing an HTTP response for security vulnerabilities.

CONTEXT:
- Tool: {tool_name}
- Target URL: {url}
- Parameter tested: {parameter}
- Payload sent: {payload}
- HTTP Status Code: {status_code}
- Response Headers (snippet): {headers_str}

RESPONSE BODY (snippet):
{body_snippet}

ANALYSIS TASK:
Based on the payload sent and the response received, determine if this response indicates a {tool_name} vulnerability.

Consider:
1. Does the response contain error messages, stack traces, or debug output triggered by the payload?
2. Does the response body reflect the payload without proper encoding/escaping?
3. Are there behavioral differences (unusual status codes, content length changes, timing) that suggest the payload was processed?
4. Could the response indicate a successful injection even if the exact payload string is not visible?

Respond ONLY with valid JSON (no markdown, no explanation outside JSON):
{{"vulnerable": true/false, "confidence": 0-100, "explanation": "brief reason"}}"""

        try:
            response = await self.llm_provider.chat(
                messages=[
                    {"role": "system", "content": "You are a vulnerability analysis expert. Respond only with valid JSON."},
                    {"role": "user", "content": prompt}
                ]
            )

            content = response.get("content", "")
            # Try to parse JSON from response
            content = content.strip()
            if content.startswith("```"):
                content = content.split("\n", 1)[-1].rsplit("```", 1)[0].strip()

            result = json.loads(content)
            return {
                "vulnerable": bool(result.get("vulnerable", False)),
                "confidence": int(result.get("confidence", 0)),
                "explanation": str(result.get("explanation", ""))
            }
        except Exception as exc:
            # LLM failed (e.g. quota/overload) — fall back to the offline engine.
            local = self._local_analyze(tool_name, payload, parameter, response_body, status_code)
            local["explanation"] = f"LLM unavailable ({str(exc)[:60]}); " + local["explanation"]
            return local
