"""Script-change detection between two scans (tracemap/security/diff.py)."""

import json
import subprocess
import sys

import pytest

from security_helpers import req
from tracemap.contracts import CrawlRecord, DetectedParty, PageVisit, ScanResult, Script, Visit
from tracemap.security.diff import diff_refs, diff_scans, format_diff, page_key, script_key

SITE = "https://shop.example.in"


def scan(scripts, *, t=0.0, headers=None, pages=("/", "/login"), sensitive=("/login",)):
    """scripts: list of (page_path, url, body) ; body None = inline."""
    pvs = [PageVisit(index=i, url=SITE + p, final_url=SITE + p, http_status=200,
                     script_tags=[], sensitive=["password_field"] if p in sensitive else [])
           for i, p in enumerate(pages)]
    idx = {p: i for i, p in enumerate(pages)}
    ss = []
    for n, (p, url, body) in enumerate(scripts):
        ss.append(Script(url=url or f"inline:{SITE}{p}#{n}", sha256=f"h-{body}", size=len(body or "x"),
                         inline=url is None, page_index=idx[p]))
    doc = req(SITE + "/", "doc0", "Document", headers=headers or {})
    v = Visit(profile="A", started_at=t, pages=pvs, requests=[doc], scripts=ss)
    return CrawlRecord(crawl_id="c", input_url=SITE + "/", site="example.in", started_at=t, visits=[v])


BASE = [("/", SITE + "/static/app.3f2a91c0.js", "app1"),
        ("/", "https://www.tracker.com/t.js", "t1"),
        ("/login", "https://cdn.payments.com/pay.js", "pay1"),
        ("/login", None, "inline1")]


def test_script_key_ignores_build_hashes_and_query():
    assert script_key("https://x.in/static/js/app.77b0e1d2.js?v=3") == script_key("https://x.in/static/js/app.3f2a91c0.js")
    assert script_key("https://x.in/assets/index-BqT5h_9z.js") == "x.in/assets/index-*.js"
    assert script_key("https://code.jquery.com/jquery-3.7.1.min.js") == "code.jquery.com/jquery-3.7.1.min.js"
    assert script_key("https://a.com/x.js") != script_key("https://b.com/x.js")
    assert page_key("https://x.in/login/?next=/") == "/login" and page_key("https://x.in") == "/"


def test_identical_scans_have_no_changes():
    d = diff_scans(scan(BASE), scan(BASE, t=1))
    assert d.changes == [] and d.unchanged == 3 and d.alerts == [] and d.header_changes == []
    assert d.pages_compared == ["/", "/login"] and d.inline_a == d.inline_b == 1
    assert "No script or security-header changes" in format_diff(d)


def test_rebuilt_bundle_is_changed_not_added_and_removed():
    b = [("/", SITE + "/static/app.77b0e1d2.js", "app2")] + BASE[1:]
    d = diff_scans(scan(BASE), scan(b, t=1))
    (c,) = d.changes
    assert c.status == "changed" and not c.third_party and not c.sensitive
    assert c.url_a.endswith("app.3f2a91c0.js") and c.url_b.endswith("app.77b0e1d2.js")
    assert d.alerts == []  # the site's own code on an ordinary page: listed, not alerted


def test_new_third_party_on_login_page_is_an_alert():
    b = BASE + [("/login", "https://cdn.skim-example.com/k.js", "evil")]
    d = diff_scans(scan(BASE), scan(b, t=1))
    (c,) = d.changes
    assert (c.status, c.domain, c.third_party, c.sensitive) == ("added", "skim-example.com", True, True)
    assert d.new_domains == ["skim-example.com"]
    assert len(d.alerts) == 1 and "/login" in d.alerts[0] and "skim-example.com now runs" in d.alerts[0]


def test_changed_third_party_script_on_login_page_is_an_alert():
    b = BASE[:2] + [("/login", "https://cdn.payments.com/pay.js", "pay2-tampered"), BASE[3]]
    d = diff_scans(scan(BASE), scan(b, t=1))
    assert [c.status for c in d.changes] == ["changed"] and d.new_domains == []
    assert d.alerts == ["Login/payment page /login: payments.com changed its script (https://cdn.payments.com/pay.js)."]


def test_removed_script_and_gone_domain():
    d = diff_scans(scan(BASE), scan([BASE[0], BASE[2], BASE[3]], t=1))
    assert [(c.status, c.domain) for c in d.changes] == [("removed", "tracker.com")]
    assert d.gone_domains == ["tracker.com"] and d.alerts == []


def test_same_owner_domain_is_not_third_party():
    b = BASE + [("/", "https://static.shop-cdn.example.in/x.js", "x")]
    res = ScanResult(scan_id="b", url=SITE, site="example.in", mode="full", created_at=1,
                     parties=[DetectedParty(domain="shop-cdn.example.in", owner="Shop", same_owner_as_site=True)])
    d = diff_scans(scan(BASE), scan(b, t=1), res_b=res)
    assert d.changes[0].third_party is False and d.new_domains == []


def test_only_pages_visited_by_both_scans_are_compared():
    b = BASE + [("/offers", "https://ads.other.com/a.js", "a")]
    d = diff_scans(scan(BASE), scan(b, t=1, pages=("/", "/login", "/offers")))
    assert d.changes == [] and d.pages_only_b == ["/offers"]


def test_script_with_one_matching_body_among_several_is_unchanged():
    # A/B tests or rotating ad code: two bodies seen in one scan, one of them seen again later
    a = BASE + [("/", "https://www.tracker.com/t.js", "t2")]
    assert diff_scans(scan(a), scan(BASE, t=1)).changes == []


def test_header_changes():
    a = scan(BASE, headers={"Content-Security-Policy": "default-src 'self'", "X-Frame-Options": "DENY"})
    b = scan(BASE, t=1, headers={"X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})
    d = diff_scans(a, b)
    assert {(h.name, h.before, h.after) for h in d.header_changes} == {
        ("content-security-policy", "default-src 'self'", None), ("referrer-policy", None, "no-referrer")}
    assert d.alerts == ["Security header content-security-policy removed."]


def test_different_sites_are_refused():
    other = scan(BASE)
    other.site, other.input_url = "other.com", "https://other.com/"
    with pytest.raises(ValueError):
        diff_scans(scan(BASE), other)


def _save(folder, rec):
    folder.mkdir()
    (folder / "crawl.json").write_text(rec.model_dump_json(), encoding="utf-8")


def test_diff_refs_orders_old_to_new(tmp_path):
    _save(tmp_path / "new", scan(BASE + [("/login", "https://cdn.skim-example.com/k.js", "e")], t=200))
    _save(tmp_path / "old", scan(BASE, t=100))
    d = diff_refs(str(tmp_path / "new"), str(tmp_path / "old"))
    assert (d.scan_a, d.scan_b) == ("old", "new") and d.changes[0].status == "added"


def test_cli_json_and_exit_code(tmp_path):
    _save(tmp_path / "a", scan(BASE, t=100))
    _save(tmp_path / "b", scan(BASE + [("/login", "https://cdn.skim-example.com/k.js", "e")], t=200))
    out = tmp_path / "d.json"
    run = subprocess.run([sys.executable, "-m", "tracemap", "diff", str(tmp_path / "a"), str(tmp_path / "b"),
                          "--json", str(out), "--fail-on-alert"], capture_output=True, text=True)
    assert run.returncode == 2, run.stderr
    assert "ALERTS" in run.stdout and "skim-example.com" in run.stdout
    assert json.loads(out.read_text())["new_domains"] == ["skim-example.com"]
    run = subprocess.run([sys.executable, "-m", "tracemap", "diff", str(tmp_path / "a"), str(tmp_path / "a")],
                         capture_output=True, text=True)
    assert run.returncode == 0


def test_missing_scan_is_a_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        diff_refs(str(tmp_path / "nope"), str(tmp_path / "nope2"))


def test_csp_nonce_is_not_a_change():
    a = scan(BASE, headers={"Content-Security-Policy": "script-src 'self' 'nonce-8946236586767212443'"})
    b = scan(BASE, t=1, headers={"Content-Security-Policy": "script-src 'self' 'nonce-3563063380875384570'"})
    assert diff_scans(a, b).header_changes == []
    c = scan(BASE, t=2, headers={"Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'nonce-1'"})
    assert diff_scans(a, c).alerts == ["Security header content-security-policy changed."]
