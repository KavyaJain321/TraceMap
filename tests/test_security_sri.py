"""Subresource Integrity check (tracemap/security/sri.py) and the login-page preference in the crawler."""

import base64
import hashlib

from security_helpers import page, record, req
from tracemap.contracts import DetectedParty, Initiator, Script
from tracemap.crawl.links import choose_subpages
from tracemap.findings import security_findings
from tracemap.contracts import SecurityChecks
from tracemap.security.sri import check_sri, integrity_matches, is_public_cdn

BODY = b"console.log('lib v1');"
SHA384 = "sha384-" + base64.b64encode(hashlib.sha384(BODY).digest()).decode()


def test_integrity_matches_browser_rules():
    assert integrity_matches(SHA384, BODY)
    assert not integrity_matches(SHA384, BODY + b" ")
    sha256 = "sha256-" + base64.b64encode(hashlib.sha256(BODY).digest()).decode()
    assert integrity_matches(f"sha512-AAAA {sha256}", BODY)  # any listed hash may match
    assert not integrity_matches("md5-xyz", BODY)  # unsupported algorithms never match


def test_public_cdn_hosts():
    assert is_public_cdn("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js")
    assert is_public_cdn("https://code.jquery.com/jquery-3.7.1.min.js")
    assert not is_public_cdn("https://cdnjs.cloudflare.com.evil.example/x.js")
    assert not is_public_cdn("https://www.googletagmanager.com/gtm.js")


def _rec(sensitive=("password_field",)):
    tags = [("https://shop.example.in/app.js", None),                    # own script: ignored
            ("https://static.shop-cdn.example.in/x.js", None),            # same company (see parties): ignored
            ("https://www.tracker.com/t.js", None),                       # third party, static, no SRI
            ("https://ads.other.com/inject.js", None),                    # third party, inserted by another script
            ("https://cdnjs.cloudflare.com/lib.js", SHA384)]              # third party with a correct hash
    rec = record("https://shop.example.in/login", {}, pages=[page(0, "https://shop.example.in/login", tags, list(sensitive))],
                 scripts=[Script(url="https://cdnjs.cloudflare.com/lib.js", sha256="h1", size=len(BODY))])
    v = rec.visits[0]
    v.requests += [req("https://www.tracker.com/t.js", "s1"), req("https://ads.other.com/inject.js", "s2"),
                   req("https://cdnjs.cloudflare.com/lib.js", "s3")]
    v.requests[1].initiator = Initiator(type="parser")
    v.requests[2].initiator = Initiator(type="script")
    v.requests[3].initiator = Initiator(type="parser")
    return rec


PARTIES = [DetectedParty(domain="shop-cdn.example.in", owner="Shop", same_owner_as_site=True)]


def test_check_sri_classifies_each_tag():
    issues, recorded = check_sri(_rec(), PARTIES, {"h1": BODY}.get)
    assert recorded
    got = {i.src: (i.has_integrity, i.integrity_matches, i.static) for i in issues}
    assert got == {"https://www.tracker.com/t.js": (False, None, True),
                   "https://ads.other.com/inject.js": (False, None, False),
                   "https://cdnjs.cloudflare.com/lib.js": (True, True, True)}
    assert all(i.sensitive == ["password_field"] for i in issues)


def test_tampered_file_is_reported_as_mismatch():
    issues, _ = check_sri(_rec(), PARTIES, {"h1": b"evil()"}.get)
    lib = next(i for i in issues if "cdnjs" in i.src)
    assert lib.integrity_matches is False
    codes = {f.code for f in security_findings(SecurityChecks(sri=issues))}
    assert "SRI_MISMATCH" in codes


def test_findings_on_sensitive_page():
    issues, _ = check_sri(_rec(), PARTIES, {"h1": BODY}.get)
    fs = {f.code: f for f in security_findings(SecurityChecks(sri=issues))}
    f = fs["SRI_SENSITIVE_PAGE"]
    assert f.severity == "medium" and f.title.startswith("2 third-party script(s) from 2 companies")
    assert "1 are written in the page's HTML" in f.detail and "CWE-353" in f.detail
    assert "SRI_PUBLIC_CDN" not in fs  # the CDN script has a correct hash


def test_ordinary_page_only_flags_public_cdn_without_hash():
    rec = record("https://news.example.in/", {}, pages=[page(0, "https://news.example.in/",
                 [("https://www.tracker.com/t.js", None), ("https://cdn.jsdelivr.net/npm/x@1/x.js", None)], [])])
    rec.visits[0].requests += [req("https://cdn.jsdelivr.net/npm/x@1/x.js", "c1")]
    rec.visits[0].requests[-1].initiator = Initiator(type="parser")
    fs = {f.code for f in security_findings(SecurityChecks(sri=check_sri(rec)[0]))}
    assert fs == {"SRI_PUBLIC_CDN"}


def test_old_scans_without_tags_are_not_graded():
    rec = record("https://a.example.in/", {})
    issues, recorded = check_sri(rec)
    assert issues == [] and recorded is False


def test_subpages_prefer_one_login_page():
    hrefs = ["https://x.in/a", "https://x.in/b", "https://x.in/c", "https://x.in/account/login", "https://x.in/signin"]
    got = choose_subpages("https://x.in/", hrefs, 2)
    assert got == ["https://x.in/account/login", "https://x.in/a"]
    assert choose_subpages("https://x.in/", ["https://x.in/a", "https://x.in/b"], 2) == ["https://x.in/a", "https://x.in/b"]
    assert choose_subpages("https://x.in/", ["https://x.in/logout", "https://x.in/a"], 2) == ["https://x.in/a"]


def test_url_only_signal_on_information_page_is_not_sensitive():
    from tracemap.security.sri import page_sensitivity
    # found by the rating panel: a refund policy and a payments-statistics page were called payment pages
    assert page_sensitivity("https://www.fortishealthcare.com/online-payment-refund-policy", ["login_url"]) == []
    assert page_sensitivity("https://m.rbi.org.in/Scripts/FS_PaymentsData.aspx?fn=9", ["login_url"]) == []
    assert page_sensitivity("https://shop.example.in/checkout", ["login_url"]) == ["login_url"]
    assert page_sensitivity("https://bank.example.in/netbanking/login", ["login_url"]) == ["login_url"]
    # a real password or card field always counts, whatever the path says
    assert page_sensitivity("https://x.example.in/payment-policy", ["password_field", "login_url"]) == ["password_field", "login_url"]
    assert page_sensitivity("https://x.example.in/", None) == []
