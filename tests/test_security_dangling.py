"""Dangling third-party domains (tracemap/security/dangling.py): hosts that never resolved."""

import pytest

from security_helpers import record, req
from tracemap.contracts import SecurityChecks, Visit
from tracemap.findings import security_findings
from tracemap.security import dangling
from tracemap.security.dangling import check_dangling, find_dangling, rdap_registered

NXD = "net::ERR_NAME_NOT_RESOLVED"


def _rec(*extra, visits_b=()):
    rec = record("https://shop.example.in/", {}, extra=list(extra))
    if visits_b:
        rec.visits.append(Visit(profile="B", started_at=0, pages=rec.visits[0].pages, requests=list(visits_b)))
    return rec


def test_script_from_unresolved_domain_is_found():
    rec = _rec(req("https://cdn.oldwidget.com/w.js", "s1", failed=NXD),
               req("https://cdn.oldwidget.com/w2.js", "s2", failed=NXD),
               req("https://www.tracker.com/t.js", "ok1"))
    got = find_dangling(rec)
    assert [d.domain for d in got] == ["oldwidget.com"]
    d = got[0]
    assert d.hosts == ["cdn.oldwidget.com"] and d.resource_types == ["Script"]
    assert d.request_ids == ["s1", "s2"] and d.registered is None and d.error.endswith("ERR_NAME_NOT_RESOLVED")


@pytest.mark.parametrize("failed", ["net::ERR_ABORTED", "net::ERR_BLOCKED_BY_ORB", "csp", "net::ERR_CONNECTION_CLOSED"])
def test_other_failures_are_not_dangling(failed):
    assert find_dangling(_rec(req("https://cdn.oldwidget.com/w.js", "s1", failed=failed))) == []


def test_host_that_resolved_in_another_visit_is_a_hiccup():
    rec = _rec(req("https://cdn.flaky.com/w.js", "s1", failed=NXD), visits_b=[req("https://cdn.flaky.com/w.js", "b1")])
    assert find_dangling(rec) == []


def test_sites_own_hosts_and_ip_addresses_are_skipped():
    rec = _rec(req("https://old.shop.example.in/a.js", "s1", failed=NXD), req("https://10.0.0.5/a.js", "s2", failed=NXD))
    assert find_dangling(rec) == []


def test_other_answering_host_proves_domain_is_registered():
    rec = _rec(req("https://mt.vendor.com/x", "x1", "XHR", failed=NXD), req("https://api.vendor.com/y", "y1", "XHR"))
    (d,) = find_dangling(rec)
    assert d.registered is True and "answered" in d.rdap_status


def test_code_domains_sort_first():
    rec = _rec(req("https://a-img.com/p.gif", "i1", "Image", failed=NXD), req("https://z-js.com/x.js", "j1", failed=NXD))
    assert [d.domain for d in find_dangling(rec)] == ["z-js.com", "a-img.com"]


def _fetch(code, body=None, calls=None):
    def f(url):
        if calls is not None:
            calls.append(url)
        return code, body
    return f


def test_rdap_404_means_not_registered(tmp_path, monkeypatch):
    monkeypatch.setattr(dangling, "CACHE_DIR", tmp_path)
    calls = []
    reg, st = rdap_registered("oldwidget.com", fetch=_fetch(404, calls=calls))
    assert reg is False and "can be registered" in st
    assert calls == ["https://rdap.org/domain/oldwidget.com"]  # only the domain name is sent
    assert rdap_registered("oldwidget.com", fetch=_fetch(500)) == (False, st)  # second answer from the cache


def test_rdap_200_reads_status_and_expiry(tmp_path, monkeypatch):
    monkeypatch.setattr(dangling, "CACHE_DIR", tmp_path)
    body = {"status": ["client transfer prohibited"], "events": [{"eventAction": "expiration", "eventDate": "2027-03-01T00:00:00Z"}]}
    assert rdap_registered("vendor.com", fetch=_fetch(200, body), cache=False) == (True, "client transfer prohibited; expires 2027-03-01")


@pytest.mark.parametrize("fetch", [_fetch(429), _fetch(200, None)])
def test_rdap_errors_stay_unknown(fetch, tmp_path, monkeypatch):
    monkeypatch.setattr(dangling, "CACHE_DIR", tmp_path)
    assert rdap_registered("vendor.com", fetch=fetch)[0] is None
    assert not any(tmp_path.iterdir())  # unknown answers are not cached


def test_rdap_network_error_and_bad_names(tmp_path, monkeypatch):
    monkeypatch.setattr(dangling, "CACHE_DIR", tmp_path)

    def boom(url):
        raise TimeoutError
    assert rdap_registered("vendor.com", fetch=boom) == (None, "lookup failed: TimeoutError")
    assert rdap_registered("../etc/passwd", fetch=boom)[0] is None  # never used as a file name or URL


def test_rdap_setting_on_by_default_off_in_tests(monkeypatch):
    rec = _rec(req("https://cdn.oldwidget.com/w.js", "s1", failed=NXD))

    def never(url):
        raise AssertionError("no network call expected")
    assert check_dangling(rec, fetch=never)[0].registered is None  # check_dangling itself asks only when told
    from tracemap.config import Settings
    assert Settings().rdap_lookups is False  # conftest: tests never go online
    monkeypatch.delenv("TRACEMAP_RDAP")
    assert Settings().rdap_lookups is True


def test_rdap_404_from_rdap_org_itself_is_unknown(tmp_path, monkeypatch):
    # rdap.org has no registry for some top-level domains (e.g. .de) and answers 404 without redirecting
    monkeypatch.setattr(dangling, "CACHE_DIR", tmp_path)
    assert rdap_registered("oldwidget.de", fetch=lambda u: (404, None, False)) == (None, "no RDAP service for this top-level domain")
    assert rdap_registered("oldwidget.com", fetch=lambda u: (404, None, True))[0] is False


@pytest.mark.parametrize("domain", ["tm-gone.invalid", "shop.localhost", "x.test", "a.example"])
def test_reserved_test_names_are_never_looked_up(domain):
    def never(url):
        raise AssertionError("must not be sent to rdap.org")
    reg, st = rdap_registered(domain, fetch=never)
    assert reg is None and "reserved" in st


def test_rdap_on_is_only_asked_when_the_crawl_did_not_answer(tmp_path, monkeypatch):
    monkeypatch.setattr(dangling, "CACHE_DIR", tmp_path)
    calls = []
    rec = _rec(req("https://cdn.oldwidget.com/w.js", "s1", failed=NXD),
               req("https://mt.vendor.com/x", "x1", "XHR", failed=NXD), req("https://api.vendor.com/y", "y1", "XHR"))
    got = {d.domain: d.registered for d in check_dangling(rec, rdap=True, fetch=_fetch(404, calls=calls))}
    assert got == {"oldwidget.com": False, "vendor.com": True}
    assert calls == ["https://rdap.org/domain/oldwidget.com"]


def _codes(rec, **kw):
    return {f.code: f for f in security_findings(SecurityChecks(dangling=check_dangling(rec, **kw)))}


def test_findings_severity(tmp_path, monkeypatch):
    monkeypatch.setattr(dangling, "CACHE_DIR", tmp_path)
    script = req("https://cdn.oldwidget.com/w.js", "s1", failed=NXD)
    img = req("https://px.deadpixel.com/p.gif", "i1", "Image", failed=NXD)
    fs = _codes(_rec(script, img))
    assert fs["DANGLING_SCRIPT_DOMAIN"].severity == "medium" and fs["DANGLING_DOMAIN"].severity == "low"
    assert "CWE-829" in fs["DANGLING_SCRIPT_DOMAIN"].detail and fs["DANGLING_SCRIPT_DOMAIN"].request_ids == ["s1"]
    fs = _codes(_rec(script, img), rdap=True, fetch=_fetch(404))
    assert fs["DANGLING_SCRIPT_DOMAIN"].severity == "high" and fs["DANGLING_DOMAIN"].severity == "medium"
    assert "NOT registered" in fs["DANGLING_SCRIPT_DOMAIN"].detail


def test_registered_domain_with_dead_script_host_is_low():
    rec = _rec(req("https://old.vendor.com/w.js", "s1", failed=NXD), req("https://www.vendor.com/", "d1", "Image"))
    assert _codes(rec)["DANGLING_SCRIPT_DOMAIN"].severity == "low"


def test_no_dangling_no_findings():
    assert not {"DANGLING_SCRIPT_DOMAIN", "DANGLING_DOMAIN"} & set(_codes(_rec(req("https://www.tracker.com/t.js", "ok"))))
