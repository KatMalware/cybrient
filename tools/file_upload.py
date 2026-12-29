"""File Upload Vulnerability Detection Tool.

Tests file upload endpoints for:
- Extension filtering bypass (double extensions, null bytes, case)
- Content-type validation bypass
- Path traversal in filenames (Zip Slip)
- Unrestricted dangerous file types (SVG, HTML, XML)
"""

import io
import re
from urllib.parse import urljoin

from core.safe_http import make_client


class FileUploadTool:
    """Detect file upload security vulnerabilities."""

    name = "file_upload"

    # Common upload endpoints to probe
    UPLOAD_ENDPOINTS = [
        "/file-upload",
        "/profile/image/file",
        "/api/Complaints/",
        "/rest/memories/",
        "/api/Users/{id}/profileimage",
        "/upload",
        "/api/upload",
    ]

    # Benign file content for testing (minimal valid files)
    BENIGN_PDF = b"%PDF-1.0\n1 0 obj<</Type/Catalog>>endobj\n"
    BENIGN_PNG = (
        b"\x89PNG\r\n\x1a\n"  # PNG magic
        b"\x00\x00\x00\rIHDR"
        b"\x00\x00\x00\x01"  # width 1
        b"\x00\x00\x00\x01"  # height 1
        b"\x08\x02"          # 8-bit RGB
        b"\x00\x00\x00"
        b"\x90wS\xde"        # CRC
        b"\x00\x00\x00\x0cIDATx"
        b"\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05"
        b"\x18\xd8N"
        b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    BENIGN_XML = b'<?xml version="1.0"?><root>test</root>'
    BENIGN_SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><text>test</text></svg>'
    BENIGN_HTML = b"<html><body>cybrient test</body></html>"
    BENIGN_ZIP_HEADER = b"PK\x03\x04"  # ZIP magic bytes

    # Markers that a response is a login / auth-gate page rather than an upload
    # result. Unauthenticated apps redirect uploads to a login page (HTTP 200),
    # whose body contains none of the words "error"/"invalid" — so treating that
    # as a successful upload is a false positive. These catch the auth wall.
    LOGIN_MARKERS = (
        "<title>login", "please sign in", 'name="password"', "name='password'",
        'type="password"', "type='password'", "j_spring_security_check",
        "loginform", "login-form", "sign in to", "authentication required",
    )
    _AUTH_URL_SEGMENTS = (
        "/login", "/signin", "/sign-in", "/auth", "/sso", "/account/login",
    )

    def __init__(self, scope):
        self.scope = scope

    def _is_login_or_authwall(self, res) -> bool:
        """True if the response is really a login/auth-gate, not an upload result."""
        final_url = str(getattr(res, "url", "")).lower()
        if any(seg in final_url for seg in self._AUTH_URL_SEGMENTS):
            return True
        body = res.text.lower()
        return any(m in body for m in self.LOGIN_MARKERS)

    def _looks_accepted(self, res, filename: str = None) -> bool:
        """True only with POSITIVE evidence the upload was actually stored.

        Absence of the words 'error'/'invalid' is NOT enough — an auth-gate page
        or any generic 200 would pass that and produce a false positive. We
        require the endpoint to look like it genuinely processed the upload.
        """
        if res.status_code not in (200, 201):
            return False
        if self._is_login_or_authwall(res):
            return False
        body = res.text.lower()
        for bad in ("error", "invalid", "not allowed", "denied", "forbidden"):
            if bad in body:
                return False
        # Positive acceptance signals.
        if res.status_code == 201:
            return True
        if res.headers.get("location"):
            return True
        ctype = res.headers.get("content-type", "").lower()
        if "application/json" in ctype and any(
            k in body for k in ("success", "uploaded", "url", "id", "path", "filename", "location")
        ):
            return True
        success_markers = (
            "upload successful", "uploaded successfully", "file uploaded",
            "successfully uploaded", '"success":true', "success: true",
        )
        if any(m in body for m in success_markers):
            return True
        # Server echoes our (unique) filename back → stored and referenced.
        if filename:
            base = filename.split("/")[-1].split("\\")[-1].split("%00")[0]
            if base and base.lower() in body:
                return True
        return False

    async def execute(self, url: str):
        """Test file upload endpoints for vulnerabilities.

        Args:
            url: Base URL of the application

        Returns:
            dict with success, candidate, validated, category, findings, reason
        """
        if not self.scope.is_allowed(url):
            return {"success": False, "error": "URL outside scope"}

        req_headers = {}
        if getattr(self.scope, "cookie", None):
            header_name = getattr(self.scope, "auth_header_name", "Cookie")
            req_headers[header_name] = self.scope.cookie

        findings = []
        tested_endpoints = []

        try:
            async with make_client(self.scope, 
                timeout=15,
                follow_redirects=True,
                headers=req_headers,
            ) as client:

                # Discover upload endpoints
                upload_urls = await self._discover_upload_endpoints(
                    client, url
                )

                for upload_url in upload_urls[:5]:  # Cap at 5 endpoints
                    tested_endpoints.append(upload_url)

                    # Test 1: Extension bypass
                    await self._test_extension_bypass(
                        client, upload_url, findings
                    )

                    # Test 2: Content-type mismatch
                    await self._test_content_type_mismatch(
                        client, upload_url, findings
                    )

                    # Test 3: Path traversal in filename
                    await self._test_path_traversal(
                        client, upload_url, findings
                    )

                    # Test 4: Dangerous file types
                    await self._test_dangerous_types(
                        client, upload_url, findings
                    )

                    # Test 5: Null byte injection
                    await self._test_null_byte(
                        client, upload_url, findings
                    )

        except Exception as exc:
            return {"success": False, "error": str(exc)}

        candidate = len(findings) > 0

        return {
            "success": True,
            "candidate": candidate,
            "validated": candidate,
            "category": "file_upload",
            "url": url,
            "tested_endpoints": tested_endpoints,
            "findings": findings,
            "reason": (
                f"File upload vulnerabilities: "
                f"{', '.join(f['type'] for f in findings)}"
                if candidate
                else f"No file upload issues detected ({len(tested_endpoints)} endpoints tested)"
            ),
        }

    # =========================================================
    # Endpoint Discovery
    # =========================================================

    async def _discover_upload_endpoints(self, client, base_url):
        """Find upload endpoints by probing known paths and page analysis."""
        upload_urls = []

        # Probe known upload paths
        for path in self.UPLOAD_ENDPOINTS:
            full_url = urljoin(base_url + "/", path.lstrip("/"))
            if not self.scope.is_allowed(full_url):
                continue
            try:
                # Use OPTIONS to check if endpoint exists
                res = await client.options(full_url)
                if res.status_code in (200, 204, 405):
                    # 405 = Method Not Allowed but endpoint exists
                    upload_urls.append(full_url)
                    continue

                # Also try GET to see if it returns a form. Skip if it just
                # redirected us to a login/auth page — that endpoint is gated,
                # not a live upload target (avoids auth-wall false positives).
                res = await client.get(full_url)
                if res.status_code == 200 and not self._is_login_or_authwall(res):
                    upload_urls.append(full_url)
            except Exception:
                continue

        # Scan main page for upload forms
        try:
            res = await client.get(base_url)
            if res.status_code == 200:
                # Find forms with enctype="multipart/form-data" or file inputs
                forms = re.findall(
                    r'<form[^>]*(?:enctype=["\']multipart/form-data["\']|'
                    r'<input[^>]*type=["\']file["\'])[^>]*>',
                    res.text,
                    re.IGNORECASE | re.DOTALL,
                )
                for form_html in forms:
                    action_match = re.search(
                        r'action=["\']([^"\']+)["\']', form_html
                    )
                    if action_match:
                        action_url = urljoin(base_url + "/", action_match.group(1))
                        if (
                            self.scope.is_allowed(action_url)
                            and action_url not in upload_urls
                        ):
                            upload_urls.append(action_url)
        except Exception:
            pass

        return upload_urls

    # =========================================================
    # Test Methods
    # =========================================================

    async def _test_extension_bypass(self, client, upload_url, findings):
        """Test if double extensions or case variations bypass filtering."""
        test_cases = [
            ("test.php.jpg", "image/jpeg", self.BENIGN_PNG, "double_extension_php_jpg"),
            ("test.pHp", "application/octet-stream", b"<?php // cybrient test ?>", "case_variation"),
            ("test.php5", "application/octet-stream", b"<?php // cybrient test ?>", "alt_extension"),
            ("test.jsp.png", "image/png", self.BENIGN_PNG, "double_extension_jsp_png"),
        ]

        for filename, content_type, content, bypass_type in test_cases:
            try:
                files = {"file": (filename, io.BytesIO(content), content_type)}
                res = await client.post(upload_url, files=files)

                if self._looks_accepted(res, filename):
                    findings.append({
                        "type": "extension_bypass",
                        "detail": f"Server accepted file with suspicious extension: {filename}",
                        "endpoint": upload_url,
                        "bypass_type": bypass_type,
                        "evidence": res.text[:200],
                    })
                    return  # One finding is enough per endpoint
            except Exception:
                continue

    async def _test_content_type_mismatch(self, client, upload_url, findings):
        """Test if server validates content-type matches actual file content."""
        try:
            # Send PHP content with image/jpeg content-type
            files = {
                "file": (
                    "test.jpg",
                    io.BytesIO(b"<?php echo 'cybrient_test'; ?>"),
                    "image/jpeg",
                )
            }
            res = await client.post(upload_url, files=files)

            if self._looks_accepted(res, "test.jpg"):
                findings.append({
                    "type": "content_type_bypass",
                    "detail": "Server accepted non-image content with image/jpeg content-type",
                    "endpoint": upload_url,
                    "evidence": res.text[:200],
                })
        except Exception:
            pass

    async def _test_path_traversal(self, client, upload_url, findings):
        """Test for directory traversal in uploaded filenames."""
        traversal_filenames = [
            "../../../tmp/cybrient_test.txt",
            "..\\..\\..\\tmp\\cybrient_test.txt",
            "....//....//....//tmp/cybrient_test.txt",
        ]

        for filename in traversal_filenames:
            try:
                files = {
                    "file": (
                        filename,
                        io.BytesIO(b"cybrient path traversal test"),
                        "text/plain",
                    )
                }
                res = await client.post(upload_url, files=files)

                if self._looks_accepted(res, filename):
                    findings.append({
                        "type": "path_traversal",
                        "detail": f"Server accepted file with traversal filename: {filename}",
                        "endpoint": upload_url,
                        "evidence": res.text[:200],
                    })
                    return  # One finding is enough
            except Exception:
                continue

    async def _test_dangerous_types(self, client, upload_url, findings):
        """Test if dangerous file types (SVG, HTML, XML) are accepted."""
        dangerous_files = [
            (
                "test.svg",
                "image/svg+xml",
                self.BENIGN_SVG,
                "svg_upload",
                "SVG files can contain JavaScript for stored XSS",
            ),
            (
                "test.html",
                "text/html",
                self.BENIGN_HTML,
                "html_upload",
                "HTML files can execute JavaScript when served",
            ),
            (
                "test.xml",
                "application/xml",
                self.BENIGN_XML,
                "xml_upload",
                "XML files can trigger XXE when parsed server-side",
            ),
        ]

        for filename, content_type, content, file_type, risk in dangerous_files:
            try:
                files = {
                    "file": (filename, io.BytesIO(content), content_type)
                }
                res = await client.post(upload_url, files=files)

                if self._looks_accepted(res, filename):
                    findings.append({
                        "type": file_type,
                        "detail": f"Server accepted {filename}: {risk}",
                        "endpoint": upload_url,
                        "evidence": res.text[:200],
                    })
            except Exception:
                continue

    async def _test_null_byte(self, client, upload_url, findings):
        """Test null byte injection in filenames."""
        try:
            # Null byte to truncate extension check
            filename = "test.php%00.jpg"
            files = {
                "file": (
                    filename,
                    io.BytesIO(b"<?php // cybrient null byte test ?>"),
                    "image/jpeg",
                )
            }
            res = await client.post(upload_url, files=files)

            if self._looks_accepted(res, filename):
                findings.append({
                    "type": "null_byte_bypass",
                    "detail": "Server accepted filename with null byte (test.php%00.jpg)",
                    "endpoint": upload_url,
                    "evidence": res.text[:200],
                })
        except Exception:
            pass
