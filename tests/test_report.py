"""Pilot report: sector aggregation, company prevalence, unlisted third parties."""

import csv

from tracemap.contracts import DetectedParty, ScanResult
from tracemap.measure.pilot import FIELDS
from tracemap.measure.report import build_report
from tracemap.storage import Store


def _scan(store, sid, url, parties):
    store.save_doc(sid, "result", ScanResult(scan_id=sid, url=url, site=url, mode="quick", status="done",
                                             created_at=0, parties=parties))


def test_build_report(tmp_path):
    store = Store(tmp_path)
    run = tmp_path / "pilot" / "p"
    run.mkdir(parents=True)
    g = DetectedParty(domain="google-analytics.com", owner="Google", category="analytics", is_tracker=True, sources=["ddg-tds"])
    unk = DetectedParty(domain="mystery.in", category="unknown", sources=[])
    own = DetectedParty(domain="cdn-of-site.com", owner="Site", same_owner_as_site=True)
    _scan(store, "s1", "a.gov.in", [DetectedParty(domain="a.gov.in", first_party=True), g, unk])
    _scan(store, "s2", "b.com", [DetectedParty(domain="b.com", first_party=True), g, own])
    rows = [
        {"url": "a.gov.in", "sector": "government", "scan_id": "s1", "status": "done", "blocked": "False", "trackers": 1,
         "third_parties": 2, "companies": 2, "shared_id_edges": 1, "consent_banner": "True", "leaks": 0, "seconds": 10},
        {"url": "b.com", "sector": "ecommerce", "scan_id": "s2", "status": "done", "blocked": "False", "trackers": 1,
         "third_parties": 2, "companies": 2, "shared_id_edges": 0, "consent_banner": "False", "leaks": 0, "seconds": 20},
        {"url": "c.bank", "sector": "banking", "scan_id": "s3", "status": "done", "blocked": "True", "trackers": 0,
         "third_parties": 0, "companies": 0, "shared_id_edges": 0, "consent_banner": "False", "leaks": 0, "seconds": 5},
    ]
    with open(run / "results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, restval="")
        w.writeheader()
        w.writerows(rows)
    rep = build_report(run, store)
    assert rep["totals"]["completed"] == 2 and rep["totals"]["blocked"] == 1
    assert rep["companies"][0] == {"company": "Google", "sites": 2, "by_sector": {"government": 1, "ecommerce": 1}}
    assert rep["unlisted"] == [{"domain": "mystery.in", "sites": 1}]
    assert rep["totals"]["third_party_observations"] == 3  # same-owner CDN excluded
    assert [s["sector"] for s in rep["sectors"]] == ["government", "banking", "ecommerce"]


def test_dashboard_issues_and_graph(tmp_path):
    import json

    from fastapi.testclient import TestClient

    from tracemap.api.app import create_app
    from tracemap.contracts import (DanglingDomain, HeaderCheck, RiskyScript, ScanSummary, SecurityChecks, SriIssue)
    from tracemap.measure.report import ISSUES, site_issues

    store = Store(tmp_path)
    run = tmp_path / "pilot" / "study_x"
    run.mkdir(parents=True)
    rich = ScanResult(scan_id="s1", url="https://a.in/", site="a.in", mode="full", status="done", created_at=0,
                      summary=ScanSummary(trackers=3, shared_id_edges=2, vulnerable_libraries=1, known_exploited=1),
                      parties=[DetectedParty(domain="a.in", first_party=True),
                               DetectedParty(domain="replay.com", category="session_replay", is_tracker=True),
                               DetectedParty(domain="a-cdn.com", same_owner_as_site=True)],
                      risky_scripts=[RiskyScript(src="https://fp.com/x.js", domain="fp.com", flags=["listens_keys", "canvas_fp"]),
                                     RiskyScript(src="https://a-cdn.com/y.js", domain="a-cdn.com", flags=["audio_fp"])],
                      security=SecurityChecks(headers=[HeaderCheck(check="csp", status="fail"), HeaderCheck(check="hsts", status="pass")],
                                              sri_recorded=True, sri=[SriIssue(page_url="https://a.in/login", sensitive=["password_field"],
                                                            src="https://t.com/t.js", domain="t.com")],
                                              dangling=[DanglingDomain(domain="dead.com")]))
    assert site_issues(rich) == {"trackers": True, "session_replay": True, "fingerprinting": True, "id_sharing": True, "leak": None,
                                 "vulnerable_library": True, "kev": True, "no_csp": True, "no_hsts": False, "sri": True, "dangling": True}
    own_fp_only = rich.model_copy(update={"risky_scripts": [rich.risky_scripts[1]], "parties": rich.parties[:1] + rich.parties[2:]})
    assert not site_issues(own_fp_only)["fingerprinting"] and not site_issues(own_fp_only)["session_replay"]
    plain = ScanResult(scan_id="s2", url="https://b.in/", site="b.in", mode="full", status="done", created_at=0,
                       security=SecurityChecks(headers=[HeaderCheck(check="csp", status="warn"), HeaderCheck(check="hsts", status="fail")],
                                               sri_recorded=True, sri=[SriIssue(page_url="https://b.in/pay", sensitive=["payment_field"], src="https://t.com/t.js",
                                                             domain="t.com", has_integrity=True)]))
    assert [k for k, v in site_issues(plain).items() if v] == ["no_hsts"]
    # checks that did not run are None, not False: old scans (no script tags), no headers, no form test
    old = plain.model_copy(update={"security": SecurityChecks()})
    assert {k for k, v in site_issues(old).items() if v is None} == {"sri", "no_csp", "no_hsts", "leak"}
    from tracemap.contracts import LeakReport
    tested = plain.model_copy(update={"leaks": LeakReport(tested=True), "summary": ScanSummary(leaks=2)})
    assert site_issues(tested)["leak"] is True
    store.save_doc("s1", "result", rich)
    store.save_doc("s2", "result", plain)
    rows = [{"url": "https://a.in/", "sector": "health", "scan_id": "s1", "status": "done", "blocked": "False"},
            {"url": "https://b.in/", "sector": "health", "scan_id": "s2", "status": "done", "blocked": "False"}]
    with open(run / "results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, restval="0")
        w.writeheader()
        w.writerows(rows)
    rep = build_report(run, store)
    assert rep["mode"] == "full" and rep["finished"] is False and rep["graph"] is None
    assert [i["key"] for i in rep["issues"]] == [i["key"] for i in ISSUES]
    assert rep["sectors"][0]["issues"]["no_hsts"] == 1 and rep["sectors"][0]["issues"]["trackers"] == 1
    assert rep["totals"]["issues"]["kev"] == 1 and rep["sites"][0]["issues"]["dangling"] is True
    assert rep["totals"]["issues_checked"]["sri"] == 2 and rep["totals"]["issues_checked"]["leak"] == 0
    assert rep["sectors"][0]["issues_checked"]["no_csp"] == 2
    (run / "summary.json").write_text("{}", encoding="utf-8")
    (run / "corpus_graph.json").write_text(json.dumps({
        "nodes": 3, "edges": 2, "q_best": 0.4, "hubs": [{"domain": f"d{i}.com"} for i in range(20)],
        "jackknife": {"ranges": {"z": [1, 2]}, "top_sites": [{"site": "a.in"}] * 5, "sites_with_links": 1, "runs": [1, 2, 3]}}), encoding="utf-8")
    rep = build_report(run, store)
    assert rep["finished"] and rep["graph"]["nodes"] == 3 and len(rep["graph"]["hubs"]) == 10
    assert rep["graph"]["jackknife"] == {"ranges": {"z": [1, 2]}, "top_sites": [{"site": "a.in"}] * 3, "sites_with_links": 1}

    c = TestClient(create_app(store))
    runs = c.get("/api/pilots").json()
    assert runs[0]["name"] == "study_x" and runs[0]["sites"] == 2 and runs[0]["finished"] and runs[0]["graph"]
    assert c.get("/api/pilots/study_x").json()["totals"]["issues"]["sri"] == 1
    assert c.get("/api/pilots/..").status_code == 404
