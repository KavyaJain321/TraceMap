"""Security header / transport checks (tracemap/security/headers.py) on synthetic responses."""

import pytest

from security_helpers import record, req
from tracemap.security.headers import check_headers, csp_problems, parse_csp

GOOD = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'nonce-abc'; object-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


def status(checks, name):
    return next(c for c in checks if c.check == name).status


def test_well_configured_site_passes_everything():
    c = check_headers(record("https://good.example.in/", GOOD, cookies=["sessionid=x; Path=/; Secure; HttpOnly; SameSite=Lax"]))
    assert {x.check: x.status for x in c} == {
        "https": "pass", "hsts": "pass", "csp": "pass", "clickjacking": "pass", "nosniff": "pass",
        "referrer_policy": "pass", "cookies": "pass", "mixed_content": "pass", "server_disclosure": "pass"}
    assert all(x.cwe is None for x in c if x.status == "pass")


def test_bare_https_site_fails_the_header_checks():
    c = check_headers(record("https://bare.example.in/", {}))
    assert status(c, "hsts") == "fail" and status(c, "csp") == "fail"
    assert status(c, "clickjacking") == "fail" and status(c, "nosniff") == "fail"
    assert status(c, "referrer_policy") == "info"  # browser default is acceptable
    fails = {x.check: x for x in c if x.status == "fail"}
    assert fails["clickjacking"].cwe == "CWE-1021" and fails["csp"].cwe == "CWE-693"
    assert all(x.owasp and x.request_ids == ["doc0"] for x in fails.values())


def test_plain_http_site():
    c = check_headers(record("http://old.example.in/", {}))
    assert status(c, "https") == "fail" and next(x for x in c if x.check == "https").cwe == "CWE-319"
    assert status(c, "hsts") == "n/a" and status(c, "mixed_content") == "n/a"


def test_local_test_site_is_not_graded_on_https():
    assert status(check_headers(record("http://shop.localhost:8765/", {})), "https") == "n/a"


@pytest.mark.parametrize("value,expected", [("max-age=100", "warn"), ("max-age=15552000", "pass"), ('max-age="31536000"', "pass")])
def test_hsts_max_age(value, expected):
    assert status(check_headers(record("https://a.example.in/", {"Strict-Transport-Security": value})), "hsts") == expected


@pytest.mark.parametrize("policy,problem", [
    ("default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'", "unsafe-inline"),
    ("default-src 'self'; script-src 'self' 'unsafe-eval'; object-src 'none'", "unsafe-eval"),
    ("default-src *; object-src 'none'", "broad"),
    ("script-src 'self' https:; object-src 'none'", "broad"),
    ("img-src 'self'", "not restricted"),
    ("default-src 'self'", "object-src"),
])
def test_csp_weaknesses(policy, problem):
    probs = csp_problems(parse_csp(policy))
    assert any(problem in p for p in probs), probs


def test_csp_nonce_or_strict_dynamic_neutralises_unsafe_inline():
    assert csp_problems(parse_csp("script-src 'nonce-r4nd' 'unsafe-inline' 'strict-dynamic' https:; object-src 'none'")) == []
    assert csp_problems(parse_csp("default-src 'none'")) == []


def test_csp_report_only_is_a_warning():
    c = check_headers(record("https://a.example.in/", {"Content-Security-Policy-Report-Only": "default-src 'self'"}))
    assert status(c, "csp") == "warn"


def test_header_names_are_case_insensitive():
    c = check_headers(record("https://a.example.in/", {"x-frame-options": "sameorigin", "X-CONTENT-TYPE-OPTIONS": "NoSniff"}))
    assert status(c, "clickjacking") == "pass" and status(c, "nosniff") == "pass"


@pytest.mark.parametrize("value,expected", [("unsafe-url", "fail"), ("no-referrer-when-downgrade", "fail"),
                                            ("no-referrer", "pass"), ("unsafe-url, strict-origin", "pass")])
def test_referrer_policy(value, expected):
    # with several values the last one the browser understands wins
    assert status(check_headers(record("https://a.example.in/", {"Referrer-Policy": value})), "referrer_policy") == expected


def test_cookie_flags_only_for_the_sites_own_cookies():
    third = req("https://ads.tracker.com/px", "r1", "Image", cookies=["uid=1; Path=/"])
    c = check_headers(record("https://a.example.in/", GOOD, cookies=["PHPSESSID=abc; Path=/", "theme=dark; Path=/; Secure"],
                             extra=[third]))
    ck = next(x for x in c if x.check == "cookies")
    assert ck.status == "fail" and "PHPSESSID (no Secure, no HttpOnly)" in ck.detail
    assert "theme" not in ck.detail and "uid" not in ck.detail and ck.cwe == "CWE-614"


def test_session_cookie_missing_httponly_on_http_site_is_cwe_1004():
    c = check_headers(record("http://a.example.in/", {}, cookies=["sessionid=abc; Path=/"]))
    ck = next(x for x in c if x.check == "cookies")
    assert ck.status == "fail" and ck.cwe == "CWE-1004"


def test_mixed_content_active_vs_passive():
    img = req("http://cdn.example.in/logo.png", "r1", "Image")
    js = req("http://cdn.example.in/app.js", "r2", "Script")
    assert status(check_headers(record("https://a.example.in/", GOOD, extra=[img])), "mixed_content") == "warn"
    c = check_headers(record("https://a.example.in/", GOOD, extra=[img, js]))
    mc = next(x for x in c if x.check == "mixed_content")
    assert mc.status == "fail" and mc.request_ids == ["r2"]


@pytest.mark.parametrize("headers,expected", [({"Server": "Apache/2.4.29 (Ubuntu)"}, "info"), ({"X-Powered-By": "PHP/5.6.40"}, "info"),
                                              ({"Server": "nginx"}, "pass"), ({"Server": "cloudflare"}, "pass")])
def test_server_version_disclosure(headers, expected):
    assert status(check_headers(record("https://a.example.in/", headers)), "server_disclosure") == expected


def test_landing_document_follows_redirect_to_final_page():
    from tracemap.contracts import PageVisit
    hop = req("http://a.example.in/", "hop", "Document", status=301, headers={})
    final = req("https://www.a.example.in/", "fin", "Document", headers=GOOD)
    rec = record("https://www.a.example.in/", {}, pages=[PageVisit(index=0, url="http://a.example.in/", final_url="https://www.a.example.in/")])
    rec.visits[0].requests = [hop, final]
    c = check_headers(rec)
    assert status(c, "hsts") == "pass" and next(x for x in c if x.check == "hsts").request_ids == ["fin"]


def test_no_landing_response_gives_not_applicable():
    rec = record("https://a.example.in/", {})
    rec.visits[0].requests = []
    assert [(x.check, x.status) for x in check_headers(rec)] == [("landing", "n/a")]


def test_session_cookie_vs_ordinary_cookie_grading():
    c = check_headers(record("https://a.example.in/", GOOD, cookies=["hl=en; Path=/"]))
    assert status(c, "cookies") == "warn"
    c = check_headers(record("https://a.example.in/", GOOD, cookies=["hl=en; Path=/", "auth_token=x; Path=/; Secure"]))
    ck = next(x for x in c if x.check == "cookies")
    assert ck.status == "fail" and "auth_token (no HttpOnly)" in ck.detail


@pytest.mark.parametrize("line", ["sessionid=; Max-Age=0; Path=/", "sessionid=; expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/"])
def test_cookie_deletions_are_ignored(line):
    assert status(check_headers(record("https://a.example.in/", GOOD, cookies=[line])), "cookies") == "pass"


def test_bot_wall_202_then_real_page_uses_the_real_page():
    from tracemap.contracts import PageVisit
    wall = req("https://www.shop.example.in/", "wall", "Document", status=202, headers={})
    real = req("https://www.shop.example.in/", "real", "Document", headers=GOOD)
    rec = record("https://www.shop.example.in/", {}, pages=[PageVisit(index=0, url="https://www.shop.example.in/", final_url="https://www.shop.example.in/")])
    rec.visits[0].requests = [wall, real]
    assert next(x for x in check_headers(rec) if x.check == "hsts").request_ids == ["real"]


def test_javascript_redirect_uses_the_sites_own_document():
    from tracemap.contracts import PageVisit
    home = req("https://www.rail.example.in/", "home", "Document", headers={})
    app = req("https://www.rail.example.in/app/", "app", "Document", headers=GOOD)
    pixel = req("https://www.facebook.com/tr/", "fb", "Document", headers=GOOD)
    rec = record("https://www.rail.example.in/", {}, pages=[PageVisit(index=0, url="https://www.rail.example.in/",
                                                                         final_url="https://www.rail.example.in/app/search?x=1")])
    rec.visits[0].requests = [home, app, pixel]
    assert next(x for x in check_headers(rec) if x.check == "hsts").request_ids == ["app"]
