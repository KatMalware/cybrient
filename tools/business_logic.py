"""Business Logic Flaw Detection Tool.

Probes REST API endpoints for logic-level vulnerabilities:
- Negative quantity manipulation
- Price/discount tampering
- Privilege escalation via role fields
- Cross-user resource access (horizontal authz)
- Feedback / review impersonation
"""

import json
from urllib.parse import urljoin

from core.safe_http import make_client


class BusinessLogicTool:
    """Detect business logic flaws in REST API endpoints."""

    name = "business_logic"

    def __init__(self, scope):
        self.scope = scope

    async def execute(self, url: str):
        """Run business-logic probes against the target.

        Args:
            url: Base URL of the application (e.g. http://127.0.0.1:4000)

        Returns:
            dict with success, candidate, validated, category, findings, reason
        """
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        req_headers = {"Content-Type": "application/json"}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        findings = []

        try:
            async with make_client(self.scope, 
                timeout=10,
                follow_redirects=True,
                headers=req_headers,
            ) as client:

                # These probes target a Juice-Shop-style JSON REST API
                # (/rest/basket, /api/Users, ...). If the target doesn't expose
                # one — e.g. it's a static site or SPA that returns HTML / a
                # catch-all page for these paths — running them only produces
                # false positives, so skip the whole set.
                if not await self._is_rest_api(client, url):
                    return {
                        "success": True,
                        "candidate": False,
                        "validated": False,
                        "category": "business_logic",
                        "url": url,
                        "findings": [],
                        "reason": (
                            "Target does not expose a Juice-Shop-style JSON REST "
                            "API; business-logic probes skipped."
                        ),
                    }

                # ------------------------------------------
                # Test 1: Negative quantity in basket items
                # ------------------------------------------
                await self._test_negative_quantity(client, url, findings)

                # ------------------------------------------
                # Test 2: Role escalation via user creation
                # ------------------------------------------
                await self._test_role_escalation(client, url, findings)

                # ------------------------------------------
                # Test 3: Cross-user basket access
                # ------------------------------------------
                await self._test_cross_user_basket(client, url, findings)

                # ------------------------------------------
                # Test 4: Feedback impersonation
                # ------------------------------------------
                await self._test_feedback_impersonation(client, url, findings)

                # ------------------------------------------
                # Test 5: Zero-quantity / free item ordering
                # ------------------------------------------
                await self._test_zero_quantity(client, url, findings)

                # ------------------------------------------
                # Test 6: Duplicate coupon application
                # ------------------------------------------
                await self._test_coupon_abuse(client, url, findings)

        except Exception as exc:
            return {"success": False, "error": str(exc)}

        candidate = len(findings) > 0

        return {
            "success": True,
            "candidate": candidate,
            "validated": candidate,
            "category": "business_logic",
            "url": url,
            "findings": findings,
            "reason": (
                f"Business logic flaws detected: "
                f"{', '.join(f['type'] for f in findings)}"
                if candidate
                else "No business logic flaws detected"
            ),
        }

    # =========================================================
    # Applicability gate
    # =========================================================

    async def _is_rest_api(self, client, base_url):
        """True only when the target actually serves a JSON REST API for the
        Juice-Shop-style paths these probes rely on. A catch-all/SPA that returns
        HTML (even with HTTP 200) is NOT such an API, so we return False and the
        whole tool no-ops instead of inventing findings."""
        catchall = getattr(self.scope, "catchall", None)
        for probe_path in ("rest/basket/1", "api/Users/", "rest/products/search?q="):
            target = urljoin(base_url + "/", probe_path)
            if not self.scope.is_allowed(target):
                continue
            try:
                res = await client.get(target)
            except Exception:
                continue
            body = res.text or ""
            ctype = (res.headers.get("content-type", "") or "").lower()
            if catchall is not None and catchall.matches(res.status_code, body, ctype):
                continue
            if res.status_code == 200 and "application/json" in ctype:
                return True
        return False

    # =========================================================
    # Individual Test Methods
    # =========================================================

    async def _test_negative_quantity(self, client, base_url, findings):
        """Test if negative quantities are accepted in basket items."""
        try:
            # First, get existing basket items
            basket_url = urljoin(base_url + "/", "rest/basket/1")
            res = await client.get(basket_url)
            if res.status_code != 200:
                return

            data = res.json() if res.headers.get("content-type", "").startswith("application/json") else None
            if not data:
                return

            # Try to find a basket item ID
            products = data.get("data", {}).get("Products", [])
            if not products:
                # Try adding an item first, then manipulate
                add_url = urljoin(base_url + "/", "api/BasketItems/")
                add_res = await client.post(
                    add_url,
                    json={"ProductId": 1, "BasketId": "1", "quantity": 1},
                )
                if add_res.status_code in (200, 201):
                    item_data = add_res.json()
                    item_id = item_data.get("data", {}).get("id") or item_data.get("id")
                    if item_id:
                        # Now try negative quantity
                        put_url = urljoin(base_url + "/", f"api/BasketItems/{item_id}")
                        neg_res = await client.put(
                            put_url,
                            json={"quantity": -5},
                        )
                        if neg_res.status_code == 200:
                            findings.append({
                                "type": "negative_quantity",
                                "detail": "Server accepted negative quantity for basket item",
                                "endpoint": f"api/BasketItems/{item_id}",
                                "evidence": neg_res.text[:200],
                            })
            else:
                # Use existing basket item
                for product in products[:1]:
                    basket_item = product.get("BasketItem", {})
                    item_id = basket_item.get("id")
                    if item_id:
                        put_url = urljoin(base_url + "/", f"api/BasketItems/{item_id}")
                        neg_res = await client.put(
                            put_url,
                            json={"quantity": -5},
                        )
                        if neg_res.status_code == 200:
                            findings.append({
                                "type": "negative_quantity",
                                "detail": "Server accepted negative quantity for basket item",
                                "endpoint": f"api/BasketItems/{item_id}",
                                "evidence": neg_res.text[:200],
                            })
        except Exception:
            pass

    async def _test_role_escalation(self, client, base_url, findings):
        """Test if role field is accepted during user registration."""
        try:
            register_url = urljoin(base_url + "/", "api/Users/")
            payload = {
                "email": "bizlogic_test_probe@cybrient.local",
                "password": "TestPass123!",
                "passwordRepeat": "TestPass123!",
                "role": "admin",
            }
            res = await client.post(register_url, json=payload)

            if res.status_code in (200, 201):
                body = res.json() if res.headers.get("content-type", "").startswith("application/json") else {}
                user_data = body.get("data", body)
                returned_role = user_data.get("role", "")
                if returned_role == "admin":
                    findings.append({
                        "type": "role_escalation",
                        "detail": "Server accepted 'role: admin' in user registration",
                        "endpoint": "api/Users/",
                        "evidence": json.dumps(user_data)[:300],
                    })
                elif "role" in str(user_data):
                    # Role field accepted even if not admin
                    findings.append({
                        "type": "mass_assignment",
                        "detail": "Server processes 'role' field in user registration (mass assignment)",
                        "endpoint": "api/Users/",
                        "evidence": json.dumps(user_data)[:300],
                    })
        except Exception:
            pass

    async def _test_cross_user_basket(self, client, base_url, findings):
        """Test if baskets of other users can be accessed."""
        try:
            for basket_id in [2, 3, 4, 5]:
                basket_url = urljoin(base_url + "/", f"rest/basket/{basket_id}")
                res = await client.get(basket_url)
                if res.status_code != 200:
                    continue
                # Require an actual JSON basket object — a raw substring match
                # (e.g. "data" inside a SPA's HTML data-* attributes) is not
                # evidence of basket access.
                ctype = (res.headers.get("content-type", "") or "").lower()
                if "application/json" not in ctype:
                    continue
                try:
                    data = res.json()
                except Exception:
                    continue
                payload = data.get("data") if isinstance(data, dict) else None
                if isinstance(payload, dict) and payload.get("Products") is not None:
                    findings.append({
                        "type": "cross_user_basket_access",
                        "detail": f"Accessed another user's basket (ID: {basket_id})",
                        "endpoint": f"rest/basket/{basket_id}",
                        "evidence": res.text[:200],
                    })
                    break  # One is enough to confirm
        except Exception:
            pass

    async def _test_feedback_impersonation(self, client, base_url, findings):
        """Test if feedback can be submitted with a spoofed UserId."""
        try:
            feedback_url = urljoin(base_url + "/", "api/Feedbacks/")
            payload = {
                "UserId": 1,  # Attempt to impersonate admin user
                "comment": "Security test feedback (cybrient probe)",
                "rating": 5,
                "captchaId": 0,
                "captcha": "1",
            }
            res = await client.post(feedback_url, json=payload)

            if res.status_code in (200, 201):
                body = res.json() if res.headers.get("content-type", "").startswith("application/json") else {}
                data = body.get("data", body)
                submitted_user_id = data.get("UserId")
                if submitted_user_id is not None and submitted_user_id == 1:
                    findings.append({
                        "type": "feedback_impersonation",
                        "detail": "Feedback submitted with spoofed UserId (impersonation)",
                        "endpoint": "api/Feedbacks/",
                        "evidence": json.dumps(data)[:300],
                    })
        except Exception:
            pass

    async def _test_zero_quantity(self, client, base_url, findings):
        """Test if zero-quantity items can be added to basket."""
        try:
            add_url = urljoin(base_url + "/", "api/BasketItems/")
            payload = {
                "ProductId": 1,
                "BasketId": "1",
                "quantity": 0,
            }
            res = await client.post(add_url, json=payload)
            if res.status_code in (200, 201):
                findings.append({
                    "type": "zero_quantity",
                    "detail": "Server accepted zero-quantity basket item",
                    "endpoint": "api/BasketItems/",
                    "evidence": res.text[:200],
                })
        except Exception:
            pass

    async def _test_coupon_abuse(self, client, base_url, findings):
        """Test if coupons can be applied multiple times."""
        try:
            coupon_url = urljoin(base_url + "/", "rest/basket/1/coupon/WMNSDY2019")
            res1 = await client.put(coupon_url)
            if res1.status_code == 200:
                # Try applying the same coupon again
                res2 = await client.put(coupon_url)
                if res2.status_code == 200:
                    findings.append({
                        "type": "coupon_reuse",
                        "detail": "Same coupon code accepted multiple times",
                        "endpoint": "rest/basket/1/coupon/",
                        "evidence": res2.text[:200],
                    })
        except Exception:
            pass
