"""Browser-driven surface discovery: the dynamic-endpoint inventory.

The old inventory kept only ``/api//rest`` paths, so SPA / lesson apps (e.g.
WebGoat's ``/WebGoat/SqlInjection/...`` XHRs) produced ZERO attack surface even
when captured. These lock in the fix: any same-origin XHR/fetch or
state-changing request is inventoried, with both query and request-body
parameter names extracted.

Pure-function tests (no real browser needed).
"""
from tools.browser import build_api_inventory, _params_from_post

TARGET = "http://127.0.0.1:8080"


def _find(inv, path, method="GET"):
    for e in inv:
        if e["path"] == path and e["method"] == method:
            return e
    return None


def test_webgoat_lesson_xhr_is_inventoried():
    # A WebGoat lesson XHR is NOT under /api//rest — old filter dropped it.
    reqs = [
        {"method": "POST", "url": TARGET + "/WebGoat/SqlInjection/attack",
         "resource_type": "xhr",
         "post_data": "account=Smith&operator=AND&injection=1%3D1",
         "content_type": "application/x-www-form-urlencoded"},
    ]
    inv = build_api_inventory(reqs, TARGET)
    e = _find(inv, "/WebGoat/SqlInjection/attack", "POST")
    assert e is not None, f"lesson XHR not inventoried: {inv}"
    assert e["body_parameters"] == ["account", "injection", "operator"]


def test_json_body_params_extracted():
    reqs = [
        {"method": "POST", "url": TARGET + "/WebGoat/lesson/submit",
         "resource_type": "fetch",
         "post_data": '{"field":"x","answer":"y"}',
         "content_type": "application/json"},
    ]
    inv = build_api_inventory(reqs, TARGET)
    e = _find(inv, "/WebGoat/lesson/submit", "POST")
    assert e is not None
    assert e["body_parameters"] == ["answer", "field"]


def test_query_params_still_captured():
    reqs = [
        {"method": "GET", "url": TARGET + "/WebGoat/service/lessonmenu.mvc?lang=en",
         "resource_type": "xhr", "post_data": None, "content_type": ""},
    ]
    inv = build_api_inventory(reqs, TARGET)
    e = _find(inv, "/WebGoat/service/lessonmenu.mvc", "GET")
    assert e is not None
    assert e["query_parameters"] == ["lang"]


def test_static_assets_and_offhost_excluded():
    reqs = [
        {"method": "GET", "url": TARGET + "/WebGoat/css/main.css", "resource_type": "stylesheet"},
        {"method": "GET", "url": TARGET + "/WebGoat/js/app.js", "resource_type": "script"},
        {"method": "GET", "url": TARGET + "/WebGoat/img/logo.png", "resource_type": "image"},
        {"method": "GET", "url": "https://cdn.example.com/x.js", "resource_type": "xhr"},
        {"method": "GET", "url": TARGET + "/WebGoat/start.mvc", "resource_type": "document"},
    ]
    inv = build_api_inventory(reqs, TARGET)
    # None of the above are XHR/state-changing same-origin endpoints.
    assert inv == [], f"expected empty, got {inv}"


def test_plain_get_document_not_inventoried_but_xhr_is():
    reqs = [
        {"method": "GET", "url": TARGET + "/WebGoat/welcome.mvc", "resource_type": "document"},
        {"method": "GET", "url": TARGET + "/WebGoat/SqlInjection/attack5", "resource_type": "xhr"},
    ]
    inv = build_api_inventory(reqs, TARGET)
    assert _find(inv, "/WebGoat/welcome.mvc") is None
    assert _find(inv, "/WebGoat/SqlInjection/attack5") is not None


def test_dedup_same_endpoint():
    reqs = [
        {"method": "POST", "url": TARGET + "/WebGoat/x/attack", "resource_type": "xhr",
         "post_data": "a=1&b=2", "content_type": "application/x-www-form-urlencoded"},
        {"method": "POST", "url": TARGET + "/WebGoat/x/attack", "resource_type": "xhr",
         "post_data": "a=9&b=8", "content_type": "application/x-www-form-urlencoded"},
    ]
    inv = build_api_inventory(reqs, TARGET)
    assert len([e for e in inv if e["path"] == "/WebGoat/x/attack"]) == 1


def test_params_from_post_helper():
    assert _params_from_post("a=1&b=2") == ["a", "b"]
    assert _params_from_post('{"z":1,"a":2}', "application/json") == ["a", "z"]
    assert _params_from_post(None) == []
    assert _params_from_post("") == []
