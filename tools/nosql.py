from urllib.parse import (
    urlparse,
    parse_qsl,
    urlencode,
    urlunparse,
)

from core.safe_http import make_client


_MONGO_SIGNS = ("mongoerror", "mongoclient", "bson", "objectid",
                "cast to objectid failed")
_SQL_SIGNS = ("sql syntax", "sqlite", "mysql", "mariadb", "postgresql",
              "psql", "ora-", "sqlstate", "syntax error", "unterminated quoted")


def _nosql_confirmed(body):
    """True only with NoSQL-SPECIFIC evidence (Mongo signals) and NO SQL
    signatures. A bare behavioral difference is indistinguishable from SQLi or
    normal search variation and false-flagged SQLite search endpoints, so it
    never confirms on its own."""
    low = (body or "").lower()
    mongo = any(s in low for s in _MONGO_SIGNS)
    sql = any(s in low for s in _SQL_SIGNS)
    return mongo and not sql


class NoSQLiTool:
    """Audit URL parameters for NoSQL injection
    configuration weaknesses (MongoDB-style)."""

    name = "nosqli"

    def __init__(self, scope):
        self.scope = scope

    def _build_url(
        self, url: str, parameter: str, value: str
    ) -> str:
        parsed = urlparse(url)
        params = dict(
            parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        )
        params[parameter] = value
        query = urlencode(params, doseq=True)
        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            query,
            parsed.fragment
        ))

    async def execute(
        self,
        url: str,
        parameter: str
    ):
        if not self.scope.is_allowed(url):
            return {
                "success": False,
                "error": "URL outside scope"
            }

        parsed = urlparse(url)
        params = dict(
            parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        )

        if parameter not in params:
            return {
                "success": True,
                "candidate": False,
                "validated": False,
                "url": url,
                "parameter": parameter,
                "reason": "Parameter not in URL"
            }

        params.get(parameter, "")

        # NoSQL operator canaries appended to
        # the query string directly
        operator_canaries = [
            (f"{parameter}[$ne]=", "ne_operator"),
            (f"{parameter}[$gt]=", "gt_operator"),
            (f"{parameter}[$regex]=.*", "regex_operator"),
        ]

        results = []
        nosqli_detected = False
        technique = None

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        try:
            async with make_client(self.scope, 
                timeout=10,
                follow_redirects=True,
                headers=req_headers
            ) as client:

                # Baseline with original value
                try:
                    baseline_resp = await client.get(
                        url
                    )
                    baseline_len = len(
                        baseline_resp.text
                    )
                    baseline_status = (
                        baseline_resp.status_code
                    )
                except Exception:
                    baseline_len = 0
                    baseline_status = 0

                # Test operator injection via query
                for canary_param, tech in operator_canaries:
                    # Build URL with NoSQL operator
                    # injected as query parameter
                    test_parsed = urlparse(url)
                    existing_query = (
                        test_parsed.query
                    )

                    if existing_query:
                        new_query = (
                            existing_query + "&"
                            + canary_param
                        )
                    else:
                        new_query = canary_param

                    test_url = urlunparse((
                        test_parsed.scheme,
                        test_parsed.netloc,
                        test_parsed.path,
                        test_parsed.params,
                        new_query,
                        test_parsed.fragment
                    ))

                    if not self.scope.is_allowed(
                        test_url
                    ):
                        continue

                    try:
                        response = await client.get(
                            test_url
                        )
                        resp_len = len(response.text)
                        resp_status = (
                            response.status_code
                        )

                        # Behavioral difference detection
                        len_diff = abs(
                            resp_len - baseline_len
                        )

                        # Significant length change or
                        # different status suggests
                        # query structure was interpreted
                        behavioral_diff = (
                            (
                                len_diff > 100
                                and resp_status == 200
                            )
                            or (
                                resp_status != baseline_status
                                and resp_status == 200
                            )
                        )

                        # Check for MongoDB error messages
                        body_lower = response.text.lower()
                        mongo_error = any(
                            indicator in body_lower
                            for indicator in [
                                "mongoerror",
                                "mongoclient",
                                "bson",
                                "objectid",
                                "cast to objectid failed",
                            ]
                        )

                        # A NoSQL finding requires NoSQL-SPECIFIC evidence (see
                        # _nosql_confirmed): Mongo signals and NO SQL signatures.
                        # A bare behavioral diff false-flagged SQLite endpoints.
                        triggered = _nosql_confirmed(response.text)

                        results.append({
                            "technique": tech,
                            "status_code": resp_status,
                            "response_length": resp_len,
                            "baseline_length": baseline_len,
                            "length_diff": len_diff,
                            "behavioral_diff": (
                                behavioral_diff
                            ),
                            "mongo_error": mongo_error,
                            "triggered": triggered
                        })

                        if triggered:
                            nosqli_detected = True
                            technique = tech

                    except Exception as exc:
                        results.append({
                            "technique": tech,
                            "error": str(exc)
                        })

                # Test JSON body injection for
                # POST-accepting endpoints
                try:
                    json_payloads = [
                        {parameter: {"$ne": ""}},
                        {parameter: {"$gt": ""}},
                    ]

                    for payload in json_payloads:
                        try:
                            json_resp = await client.post(
                                url,
                                json=payload,
                                headers={
                                    "Content-Type":
                                    "application/json"
                                }
                            )

                            body_lower = (
                                json_resp.text.lower()
                            )

                            mongo_error = any(
                                ind in body_lower
                                for ind in [
                                    "mongoerror",
                                    "bson",
                                    "cast to objectid",
                                ]
                            )

                            # 200 with data when
                            # baseline was different
                            behavioral = (
                                json_resp.status_code
                                == 200
                                and len(json_resp.text)
                                > baseline_len + 50
                            )

                            triggered = (
                                mongo_error or behavioral
                            )

                            results.append({
                                "technique": "json_body",
                                "payload": str(payload),
                                "status_code": (
                                    json_resp.status_code
                                ),
                                "mongo_error": mongo_error,
                                "triggered": triggered
                            })

                            if triggered:
                                nosqli_detected = True
                                technique = "json_body"

                        except Exception:
                            pass

                except Exception:
                    pass

        except Exception as exc:
            return {
                "success": False,
                "error": str(exc)
            }

        return {
            "success": True,
            "candidate": nosqli_detected,
            "validated": nosqli_detected,
            "category": "nosqli",
            "url": url,
            "parameter": parameter,
            "technique": technique,
            "tests": results,
            "reason": (
                f"NoSQL injection detected "
                f"via {technique}"
                if nosqli_detected
                else "No NoSQL injection detected"
            )
        }
