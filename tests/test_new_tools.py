"""Unit tests for the 4 new detection modules."""

import asyncio
import json
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class MockScope:
    """Minimal scope mock for testing tools."""

    def __init__(self, cookie=None, auth_header_name="Cookie"):
        self.cookie = cookie
        self.auth_header_name = auth_header_name

    def is_allowed(self, url):
        return True


class MockScopeBlocked:
    """Scope that blocks everything."""

    def __init__(self):
        self.cookie = None
        self.auth_header_name = "Cookie"

    def is_allowed(self, url):
        return False


def test_business_logic_import():
    """Test that BusinessLogicTool imports and instantiates correctly."""
    from tools.business_logic import BusinessLogicTool
    scope = MockScope()
    tool = BusinessLogicTool(scope)
    assert tool.name == "business_logic"
    assert hasattr(tool, "execute")
    print("  ✓ BusinessLogicTool imports and instantiates")


def test_business_logic_scope_check():
    """Test that BusinessLogicTool rejects out-of-scope URLs."""
    from tools.business_logic import BusinessLogicTool
    scope = MockScopeBlocked()
    tool = BusinessLogicTool(scope)
    result = asyncio.run(
        tool.execute("http://evil.com")
    )
    assert result["success"] is False
    assert "outside scope" in result["error"]
    print("  ✓ BusinessLogicTool scope enforcement")


def test_dom_xss_import():
    """Test that DomXSSTool imports and instantiates correctly."""
    from tools.dom_xss import DomXSSTool
    scope = MockScope()
    tool = DomXSSTool(scope)
    assert tool.name == "dom_xss"
    assert hasattr(tool, "execute")
    assert len(tool.SINKS) > 0
    assert len(tool.SOURCES) > 0
    print("  ✓ DomXSSTool imports and instantiates")


def test_dom_xss_flow_detection():
    """Test that DOM XSS flow detection works on synthetic JS content."""
    from tools.dom_xss import DomXSSTool
    scope = MockScope()
    tool = DomXSSTool(scope)

    # Synthetic JS with a clear source-to-sink flow
    js_content = """
    function handleSearch() {
        var query = location.hash.substring(1);
        document.getElementById('results').innerHTML = query;
    }
    """

    flows = tool._find_flows(js_content, "test.js")
    assert len(flows) > 0, "Should detect location.hash → innerHTML flow"
    assert any("location.hash" in f["source"] for f in flows)
    assert any("innerHTML" in f["sink"] for f in flows)
    print("  ✓ DomXSSTool flow detection works")


def test_dom_xss_scope_check():
    """Test that DomXSSTool rejects out-of-scope URLs."""
    from tools.dom_xss import DomXSSTool
    scope = MockScopeBlocked()
    tool = DomXSSTool(scope)
    result = asyncio.run(
        tool.execute("http://evil.com")
    )
    assert result["success"] is False
    print("  ✓ DomXSSTool scope enforcement")


def test_jwt_analyzer_import():
    """Test that JWTAnalyzerTool imports and instantiates correctly."""
    from tools.jwt_analyzer import JWTAnalyzerTool
    scope = MockScope()
    tool = JWTAnalyzerTool(scope)
    assert tool.name == "jwt_analyzer"
    assert hasattr(tool, "execute")
    assert len(tool.WEAK_SECRETS) > 0
    print("  ✓ JWTAnalyzerTool imports and instantiates")


def test_jwt_analyzer_decode():
    """Test JWT decoding without verification."""
    from tools.jwt_analyzer import JWTAnalyzerTool
    import base64

    scope = MockScope()
    tool = JWTAnalyzerTool(scope)

    # Create a test JWT (header.payload.signature)
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}).encode()
    ).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(
        json.dumps({"sub": "1", "email": "test@test.com"}).encode()
    ).rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(b"fakesignature").rstrip(b"=").decode()

    token = f"{header}.{payload}.{sig}"

    assert tool._is_jwt(token) is True
    decoded = tool._decode_jwt(token)
    assert decoded is not None
    h, p, s = decoded
    assert h["alg"] == "HS256"
    assert p["email"] == "test@test.com"
    print("  ✓ JWTAnalyzerTool decode works")


def test_jwt_analyzer_algorithm_check():
    """Test JWT algorithm vulnerability detection."""
    from tools.jwt_analyzer import JWTAnalyzerTool

    scope = MockScope()
    tool = JWTAnalyzerTool(scope)

    # Test 'none' algorithm detection
    findings = []
    tool._check_algorithm({"alg": "none"}, findings)
    assert len(findings) == 1
    assert findings[0]["type"] == "alg_none"
    assert findings[0]["severity"] == "CRITICAL"

    # Test HS256 detection
    findings = []
    tool._check_algorithm({"alg": "HS256"}, findings)
    assert len(findings) == 1
    assert findings[0]["type"] == "weak_algorithm"

    # Test missing algorithm
    findings = []
    tool._check_algorithm({}, findings)
    assert len(findings) == 1
    assert findings[0]["type"] == "missing_algorithm"

    print("  ✓ JWTAnalyzerTool algorithm checks work")


def test_jwt_analyzer_claims_check():
    """Test JWT claims analysis."""
    from tools.jwt_analyzer import JWTAnalyzerTool
    import time

    scope = MockScope()
    tool = JWTAnalyzerTool(scope)

    # Test missing expiry
    findings = []
    tool._check_claims({"sub": "1"}, findings)
    assert any(f["type"] == "missing_expiry" for f in findings)

    # Test long expiry (100 days from now)
    findings = []
    tool._check_claims({"exp": time.time() + 100 * 86400, "iat": time.time()}, findings)
    assert any(f["type"] == "long_expiry" for f in findings)

    print("  ✓ JWTAnalyzerTool claims analysis works")


def test_jwt_analyzer_sensitive_data():
    """Test JWT sensitive data detection."""
    from tools.jwt_analyzer import JWTAnalyzerTool

    scope = MockScope()
    tool = JWTAnalyzerTool(scope)

    findings = []
    tool._check_sensitive_data({"sub": "1", "password": "secret123"}, findings)
    assert any(f["type"] == "sensitive_data" for f in findings)

    print("  ✓ JWTAnalyzerTool sensitive data detection works")


def test_jwt_analyzer_scope_check():
    """Test that JWTAnalyzerTool rejects out-of-scope URLs."""
    from tools.jwt_analyzer import JWTAnalyzerTool
    scope = MockScopeBlocked()
    tool = JWTAnalyzerTool(scope)
    result = asyncio.run(
        tool.execute("http://evil.com")
    )
    assert result["success"] is False
    print("  ✓ JWTAnalyzerTool scope enforcement")


def test_file_upload_import():
    """Test that FileUploadTool imports and instantiates correctly."""
    from tools.file_upload import FileUploadTool
    scope = MockScope()
    tool = FileUploadTool(scope)
    assert tool.name == "file_upload"
    assert hasattr(tool, "execute")
    assert len(tool.UPLOAD_ENDPOINTS) > 0
    print("  ✓ FileUploadTool imports and instantiates")


def test_file_upload_scope_check():
    """Test that FileUploadTool rejects out-of-scope URLs."""
    from tools.file_upload import FileUploadTool
    scope = MockScopeBlocked()
    tool = FileUploadTool(scope)
    result = asyncio.run(
        tool.execute("http://evil.com")
    )
    assert result["success"] is False
    print("  ✓ FileUploadTool scope enforcement")


def test_registry_includes_new_tools():
    """Test that the registry includes all 4 new tools."""
    from tools.registry import ToolRegistry

    # Need a minimal scope
    scope = MockScope()
    registry = ToolRegistry.register_all_defaults(scope)
    tools = registry.list_tools()

    expected = ["business_logic", "dom_xss", "jwt_analyzer", "file_upload"]
    for name in expected:
        assert name in tools, f"Tool '{name}' not found in registry. Found: {tools}"

    print(f"  ✓ Registry contains all 4 new tools (total: {len(tools)})")


def test_output_format():
    """Verify all tools produce the standard output dict format."""
    from tools.business_logic import BusinessLogicTool
    from tools.dom_xss import DomXSSTool
    from tools.jwt_analyzer import JWTAnalyzerTool
    from tools.file_upload import FileUploadTool

    scope = MockScopeBlocked()
    required_keys = {"success"}

    for ToolCls in [BusinessLogicTool, DomXSSTool, JWTAnalyzerTool, FileUploadTool]:
        tool = ToolCls(scope)
        if ToolCls == DomXSSTool:
            result = asyncio.run(
                tool.execute("http://evil.com")
            )
        elif ToolCls == JWTAnalyzerTool:
            result = asyncio.run(
                tool.execute("http://evil.com")
            )
        else:
            result = asyncio.run(
                tool.execute("http://evil.com")
            )
        for key in required_keys:
            assert key in result, f"{tool.name} missing key '{key}' in output"

    print("  ✓ All tools produce standard output format")


if __name__ == "__main__":
    tests = [
        test_business_logic_import,
        test_business_logic_scope_check,
        test_dom_xss_import,
        test_dom_xss_flow_detection,
        test_dom_xss_scope_check,
        test_jwt_analyzer_import,
        test_jwt_analyzer_decode,
        test_jwt_analyzer_algorithm_check,
        test_jwt_analyzer_claims_check,
        test_jwt_analyzer_sensitive_data,
        test_jwt_analyzer_scope_check,
        test_file_upload_import,
        test_file_upload_scope_check,
        test_registry_includes_new_tools,
        test_output_format,
    ]

    print(f"\nRunning {len(tests)} tests...\n")
    passed = 0
    failed = 0

    for test_fn in tests:
        try:
            test_fn()
            passed += 1
        except Exception as e:
            print(f"  ✗ {test_fn.__name__}: {e}")
            failed += 1

    print(f"\n{'='*50}")
    print(f"Results: {passed}/{len(tests)} passed, {failed} failed")
    if failed == 0:
        print("All tests passed! ✓")
    else:
        print(f"FAILED: {failed} tests")
        sys.exit(1)
