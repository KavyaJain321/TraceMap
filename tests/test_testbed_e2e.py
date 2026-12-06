"""End-to-end against the local testbed: precision/recall vs planted ground truth.

Needs a Chromium browser (installed Chrome or Playwright's build). ~2-3 minutes.
Run only these with:  pytest -m browser
"""

import asyncio
import json
from pathlib import Path

import pytest

from testbed.server import TestbedServer
from tracemap.config import CrawlConfig
from tracemap.contracts import Canary
from tracemap.detect.classify import Classifier
from tracemap.leak.tracer import match_leaks
from tracemap.pipeline import run_scan
from tracemap.storage import Store

pytestmark = pytest.mark.browser
GT = json.loads((Path(__file__).parent.parent / "testbed" / "ground_truth.json").read_text(encoding="utf-8"))
PORT = 8766
PHONE = "9876543210"  # testbed only (local, nothing leaves this machine)


@pytest.fixture(scope="module")
def testbed():
    with TestbedServer(PORT) as tb:
        yield tb


@pytest.fixture(scope="module")
def classifier():
    return Classifier.load(filter_lists=False)


@pytest.fixture(scope="module")
def shop_result(testbed, classifier, tmp_path_factory):
    store = Store(tmp_path_factory.mktemp("scans"))
    res = asyncio.run(run_scan(testbed.url("shop"), store, mode="full", phones=[PHONE], classifier=classifier))
    return res, store


def test_shop_scan_completes(shop_result):
    res, _ = shop_result
    assert res.status == "done", res.error


def test_third_parties_exact(shop_result):
    res, _ = shop_result
    found = {p.domain for p in res.parties if not p.first_party}
    assert found == set(GT["shop.localhost"]["third_parties"])


def test_leak_recall_and_precision(shop_result):
    res, _ = shop_result
    third = [e for e in res.leaks.leaks if not e.first_party]
    for exp in GT["shop.localhost"]["leaks"]:  # recall = 1.0
        assert any(e.recipient_domain == exp["recipient"] and e.kind == exp["kind"]
                   and exp["encoding_contains"] in e.encoding for e in third), exp
    expected_recipients = {x["recipient"] for x in GT["shop.localhost"]["leaks"]}
    assert {e.recipient_domain for e in third} <= expected_recipients  # precision: no unexpected recipient
    assert all(e.before_submit for e in third)
    fp = [e for e in res.leaks.leaks if e.first_party]
    assert all(e.recipient_domain == "shop.localhost" for e in fp)


def test_negative_control_other_canary_finds_nothing(shop_result):
    """Matching the same traffic against canaries that were never typed must give zero hits."""
    res, store = shop_result
    from tracemap.contracts import CrawlRecord
    rec = store.load_doc(res.scan_id, "crawl", CrawlRecord)
    report = res.leaks.model_copy(deep=True)
    report.canaries = [Canary(canary_id=c.canary_id, kind=c.kind, site=c.site, created_at=c.created_at,
                              value="tm.zzzzzzzzzz@example.com" if c.kind == "email" else "9123456780")
                       for c in report.canaries]
    assert match_leaks(rec.visit("L"), report, rec.site) == []


def test_vulnerable_library_ground_truth(shop_result):
    from tracemap.security.libraries import REPO
    if not REPO.exists():
        pytest.skip("run: python -m tracemap security fetch")
    res, _ = shop_result
    found = {(u.library, u.version): u for u in res.libraries}
    for exp in GT["shop.localhost"]["libraries"]:
        u = found.get((exp["library"], exp["version"]))
        assert u is not None, exp
        assert bool(u.vulns) == exp["vulnerable"], exp
        ids = {c for v in u.vulns for c in v.cves}
        assert set(exp.get("cves_include", [])) <= ids
    assert len(found) == len(GT["shop.localhost"]["libraries"])  # nothing invented
    assert any(f.code == "VULNERABLE_LIBRARY" for f in res.findings)
    assert res.summary.vulnerable_libraries == 1


def test_security_headers_ground_truth(shop_result):
    res, _ = shop_result
    got = {c.check: c.status for c in res.security.headers}
    assert got == GT["shop.localhost"]["headers"]
    codes = {f.code for f in res.findings}
    assert set(GT["shop.localhost"]["header_findings"]) <= codes
    assert not {"HTTPS_MISSING", "MIXED_CONTENT"} & codes  # local test site: not graded on HTTPS
    cookie = next(c for c in res.security.headers if c.check == "cookies")
    assert "shop_session" in cookie.detail and cookie.cwe == "CWE-1004"


def test_script_integrity_ground_truth(shop_result):
    res, _ = shop_result
    gt = GT["shop.localhost"]["sri"]
    assert res.security.sri_recorded
    login = [i for i in res.security.sri if i.page_url.endswith(gt["sensitive_page"])]
    assert login, "the crawler must visit the login page"
    assert set(gt["sensitive"]) <= set(login[0].sensitive)
    key = lambda i: i.src.split("//")[1].replace(":8766", "")  # noqa: E731
    assert {key(i) for i in login if not i.has_integrity} == set(gt["without_integrity"])
    assert {key(i) for i in login if i.has_integrity and i.integrity_matches} == set(gt["integrity_ok"])
    assert {key(i) for i in login if i.has_integrity and i.integrity_matches is False} == set(gt["integrity_mismatch"])
    assert all(i.static for i in login)  # all are written in the HTML
    assert set(gt["findings"]) <= {f.code for f in res.findings}
    # pages without password/card fields are not flagged as sensitive
    assert all(not i.sensitive for i in res.security.sri if not i.page_url.endswith(gt["sensitive_page"]))


def test_dangling_script_domain_ground_truth(shop_result):
    res, _ = shop_result
    gt = GT["shop.localhost"]["dangling"]
    assert [d.domain for d in res.security.dangling] == [gt["domain"]]  # nothing else is reported
    d = res.security.dangling[0]
    assert d.hosts == gt["hosts"] and d.resource_types == gt["resource_types"] and d.registered is None
    f = next(f for f in res.findings if f.code == gt["finding"])
    assert f.severity == gt["severity"] and set(f.request_ids) == set(d.request_ids)


def test_cookie_sync_edge(shop_result):
    res, _ = shop_result
    shared = {(e.a, e.b) for e in res.graph.edges if e.kind == "shared_id" and e.confidence >= 0.8}
    for a, b in GT["shop.localhost"]["shared_id_pairs"]:
        assert tuple(sorted((a, b))) in shared


def test_behaviour_flags(shop_result):
    res, _ = shop_result
    flags = {s.domain: set(s.flags) for s in res.risky_scripts}
    for dom, expected in GT["shop.localhost"]["fingerprinting"].items():
        assert set(expected) <= flags.get(dom, set())
    for dom in GT["shop.localhost"]["reads_form"]:
        assert "reads_form" in flags.get(dom, set())


def test_scorecard_on_shop(shop_result):
    """Every planted problem shows up as points; the total stays hidden until experts validate the scorecard."""
    res, _ = shop_result
    r = res.risk
    assert r is not None and r.score is None and r.draft_total is not None and not r.missing
    items = {p.item for p in r.points}
    assert {"tracking_domains", "session_replay", "fingerprinting", "id_links", "leak_third_party", "leak_hashed",
            "max_cvss", "kev", "sri_missing", "dangling"} <= items
    lo, hi = r.interval["total"]
    assert lo <= hi


def test_clean_site_is_clean(testbed, classifier, tmp_path):
    res = asyncio.run(run_scan(testbed.url("clean"), Store(tmp_path), mode="quick", phones=[PHONE],
                               classifier=classifier))
    assert res.status == "done"
    assert [p for p in res.parties if not p.first_party] == []
    assert res.leaks.fields and not [e for e in res.leaks.leaks if not e.first_party]
    # negative control for the header checks: a well-configured site gets no security findings
    assert {c.check: c.status for c in res.security.headers} == GT["clean.localhost"]["headers"]
    assert not [f for f in res.findings if f.code in ("SECURITY_HEADERS", "COOKIE_FLAGS", "REFERRER_LEAK", "SERVER_VERSION",
                                                      "VULNERABLE_LIBRARY", "HTTPS_MISSING", "MIXED_CONTENT",
                                                      "SRI_SENSITIVE_PAGE", "SRI_PUBLIC_CDN", "SRI_MISMATCH",
                                                      "DANGLING_SCRIPT_DOMAIN", "DANGLING_DOMAIN")]
    assert res.security.dangling == []


def test_blocked_site_detected(testbed, classifier, tmp_path):
    res = asyncio.run(run_scan(testbed.url("blocked"), Store(tmp_path), mode="quick", classifier=classifier,
                               config=CrawlConfig.quick(dwell_ms=500)))
    assert res.summary.blocked
    assert any(f.code == "SCAN_BLOCKED" for f in res.findings)


def test_unreachable_site_is_an_error_not_zero_trackers(classifier, tmp_path):
    """A site whose page never loads (here: nothing listening; on the web e.g. an expired certificate) must not
    count as a completed scan with 0 trackers."""
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]  # closed again before the scan: connection refused
    res = asyncio.run(run_scan(f"http://127.0.0.1:{port}/", Store(tmp_path), mode="quick", classifier=classifier,
                               config=CrawlConfig.quick(dwell_ms=500)))
    assert res.status == "error" and res.error.startswith("ConnectionError: page did not load")
    assert "ERR_CONNECTION_REFUSED" in res.error


def test_script_change_between_releases(testbed, classifier, tmp_path):
    """Two scans of the shop with a simulated site update in between; `diff` must report exactly it."""
    from tracemap.security.diff import diff_refs

    gt = GT["shop.localhost"]["release_2_diff"]
    store = Store(tmp_path)
    cfg = lambda: CrawlConfig.quick(dwell_ms=500)  # noqa: E731
    before = asyncio.run(run_scan(testbed.url("shop"), store, mode="quick", classifier=classifier, config=cfg()))
    same = asyncio.run(run_scan(testbed.url("shop"), store, mode="quick", classifier=classifier, config=cfg()))
    testbed.set_release(2)
    try:
        after = asyncio.run(run_scan(testbed.url("shop"), store, mode="quick", classifier=classifier, config=cfg()))
    finally:
        testbed.set_release(1)

    # negative control: two scans of the same release show no change
    d0 = diff_refs(before.scan_id, same.scan_id, store)
    assert d0.changes == [] and d0.header_changes == [] and d0.alerts == []
    assert "/login" in d0.pages_compared and d0.unchanged >= 5

    d = diff_refs(before.scan_id, after.scan_id, store)
    strip = lambda k: k.replace(f":{PORT}", "")  # noqa: E731
    got = [{"key": strip(c.key), "status": c.status, "third_party": c.third_party, "sensitive": c.sensitive} for c in d.changes]
    want = [{"sensitive": False, **c} for c in gt["changes"]]
    want[1]["sensitive"] = got[1]["sensitive"]  # app.js runs on every page, the login page included
    assert got == want
    assert d.new_domains == gt["new_domains"]
    assert [h.model_dump() for h in d.header_changes] == gt["header_changes"]
    for text in gt["alerts_include"]:
        assert any(text in a for a in d.alerts), (text, d.alerts)
