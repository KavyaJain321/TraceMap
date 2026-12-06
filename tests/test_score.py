"""Step 9: scorecard, sensitivity analysis, expert validation (Krippendorff's alpha), leak-risk model."""

import csv
import json
import random

import pytest

from tracemap.contracts import (CollusionEdge, DetectedParty, FieldFilled, HeaderCheck, LeakEvent, LeakReport,
                                LibraryUse, LibraryVuln, RiskyScript, ScanResult, ScanSummary, SecurityChecks,
                                SiteGraph, SriIssue)
from tracemap.score import experts, leak_model, scorecard
from tracemap.score.scorecard import ITEMS, SUBSCORES, Settings, aggregate, evaluate, features, risk_result, subscores
from tracemap.score.sensitivity import interval, run_sensitivity


def scan(sid="s1", site="shop.in", trackers=0, replay=False, fp=False, own_tracker=True, links=(), mode="full",
         leaks=None, cvss=None, kev=False, csp="pass", hsts="pass", headers=True, sri_missing=0, sri_recorded=True,
         dangling=False, cookies=0, sector_site=None):
    parties = [DetectedParty(domain=site, first_party=True, owner="Shop Co")]
    if own_tracker:  # the site's own analytics domain: never counted
        parties.append(DetectedParty(domain="shopcdn.in", same_owner_as_site=True, is_tracker=True, owner="Shop Co"))
    parties += [DetectedParty(domain=f"t{i}.com", is_tracker=True, owner=f"T{i}") for i in range(trackers)]
    if replay:
        parties.append(DetectedParty(domain="replay.io", category="session_replay", owner="Replay"))
    scripts = [RiskyScript(src="https://fp.net/x.js", domain="fp.net", flags=["canvas_fp"])] if fp else []
    scripts.append(RiskyScript(src="https://shopcdn.in/a.js", domain="shopcdn.in", flags=["canvas_fp"]))  # own: ignored
    edges = [CollusionEdge(a=a, b=b, kind="shared_id", confidence=c) for a, b, c in links]
    edges.append(CollusionEdge(a="g.com", b="yt.com", kind="shared_id", confidence=0.9, same_entity=True))
    edges.append(CollusionEdge(a=site, b="t0.com", kind="shared_id", confidence=0.9))  # the site itself: ignored
    libs = []
    if cvss is not None or kev:
        libs = [LibraryUse(library="jquery", version="1.12.4",
                           vulns=[LibraryVuln(id="CVE-1", cvss_score=cvss, kev=kev)])]
    lr = LeakReport()
    if leaks is not None:
        lr = LeakReport(tested=True, fields=[FieldFilled(canary_id="c", kind="email", page_url="u", frame_url="u",
                                                         descriptor="email", typed_at=0)],
                        leaks=[LeakEvent(canary_id="c", kind="email", field="email", recipient_domain=d,
                                         recipient_host=d, recipient_owner=d.upper(), channel="url", encoding=enc,
                                         request_id="r", request_url="u", ms_after_typing=10, first_party=fpty)
                               for d, enc, fpty in leaks])
    sec = SecurityChecks(headers=[HeaderCheck(check="csp", status=csp), HeaderCheck(check="hsts", status=hsts)] if headers else [],
                         sri_recorded=sri_recorded,
                         sri=[SriIssue(page_url="u", sensitive=["password"], src=f"https://x{i}.com/a.js", domain=f"x{i}.com")
                              for i in range(sri_missing)])
    if dangling:
        from tracemap.contracts import DanglingDomain
        sec.dangling = [DanglingDomain(domain="gone.example")]
    return ScanResult(scan_id=sid, url=f"https://{site}/", site=site, mode=mode, status="done", created_at=0,
                      parties=parties, risky_scripts=scripts, graph=SiteGraph(edges=edges), libraries=libs,
                      leaks=lr, security=sec, summary=ScanSummary(tracking_cookies=cookies, third_parties=trackers))


def test_points_tables_are_monotone_and_add_up_to_100():
    for it in ITEMS:
        ts = [t for t, _ in it.bins]
        ps = [p for _, p in it.bins]
        assert ts == sorted(ts) and ps == sorted(ps) and len(set(ts)) == len(ts), it.key
    for sub in SUBSCORES:
        assert sum(it.bins[-1][1] for it in ITEMS if it.subscore == sub) == 100, sub


def test_clean_site_scores_zero():
    out = evaluate(features(scan()))
    assert out["tracking"] == 0 and out["id_flow"] == 0 and out["supply_chain"] == 0
    assert out["leakage"] is None and out["privacy"] == 0 and out["total"] == 0


def test_points_follow_the_evidence():
    res = scan(trackers=12, replay=True, fp=True, cookies=7,
               links=[("t1.com", "t2.com", 0.8), ("t2.com", "t3.com", 0.6), ("t3.com", "t4.com", 0.4)],
               cvss=7.5, kev=True, csp="fail", sri_missing=3, dangling=True)
    subs, pts = subscores(features(res))
    assert subs["tracking"] == 38 + 20 + 15 + 7  # 12 trackers (own CDN left out), replay, fingerprinting, 7 cookies
    assert subs["id_flow"] == 40 + 20  # 2 pairs at >= 0.5 (same-company and own-site links left out); T1, T2, T3
    assert subs["supply_chain"] == 25 + 20 + 15 + 10 + 20  # CVSS 7.5, KEV, 3 unchecked scripts, no CSP, dead domain
    assert subs["leakage"] is None
    assert {p.item for p in pts} >= {"tracking_domains", "kev", "dangling"}
    assert sum(p.points for p in pts) == sum(v for v in subs.values() if v is not None)


def test_checks_that_did_not_run_are_not_zero():
    quick = evaluate(features(scan(mode="quick", links=[("a.com", "b.com", 0.9)])))
    assert quick["id_flow"] is None  # quick scans cannot confirm ID sharing
    noh = subscores(features(scan(headers=False, csp="fail", sri_recorded=False, sri_missing=2)))[0]
    assert noh["supply_chain"] == 0  # headers and SRI not recorded: no points either way
    leak = evaluate(features(scan(leaks=[("ads.com", "sha256", False), ("cdp.com", "plain", False),
                                         ("shop.in", "plain", True)])))
    assert leak["leakage"] == 60 + 15 + 15  # two other companies, one hashed; the first-party leak not counted
    none = evaluate(features(scan(leaks=[])))
    assert none["leakage"] == 0  # tested, nothing leaked


def test_aggregation_and_weights():
    subs = {"tracking": 80.0, "id_flow": 0.0, "leakage": None, "supply_chain": 40.0}
    assert aggregate(subs) == pytest.approx(40.0)  # leakage not tested: mean of the other three
    assert aggregate(subs, Settings(weights=(2, 1, 1, 1))) == pytest.approx((160 + 0 + 40) / 4)
    lo, mid, hi = (aggregate(subs, Settings(power=p)) for p in (0.5, 1.0, 2.0))
    assert lo < mid < hi  # power mean: < 1 lets a high subscore offset a low one less, > 1 leans to the worst
    assert aggregate({"tracking": None, "id_flow": None, "leakage": None, "supply_chain": None}) is None


def test_threshold_scale_and_id_confidence_factors():
    f = features(scan(trackers=6, links=[("a.com", "b.com", 0.45)]))
    assert subscores(f)[0]["tracking"] == 30
    assert subscores(f, Settings(threshold_scale=1.25))[0]["tracking"] == 20  # needs 7.5 trackers for 30 now
    assert subscores(f)[0]["id_flow"] == 0
    assert subscores(f, Settings(id_min_conf=0.4))[0]["id_flow"] == 25 + 10


def test_risk_result_hides_the_total_until_validated(tmp_path, monkeypatch):
    res = scan(trackers=4, cvss=5.0)
    monkeypatch.setattr(scorecard, "VALIDATION_FILE", tmp_path / "validation.json")
    rr = risk_result(res, draws=100)
    assert rr.score is None and not rr.validated and rr.draft_total is not None
    assert rr.missing == ["leakage"] and rr.subscores["tracking"] == 20 and rr.subscores["supply_chain"] == 15
    lo, hi = rr.interval["total"]
    assert 0 <= lo <= hi <= 100 and lo <= rr.draft_total + 1e-9 and rr.reasons
    (tmp_path / "validation.json").write_text(json.dumps({"passed": True}))
    rr = risk_result(res, draws=100)
    assert rr.validated and rr.score == rr.draft_total


def test_sensitivity_indices():
    rng = random.Random(1)
    feats = [features(scan(sid=f"s{i}", trackers=rng.randint(0, 25), replay=rng.random() < 0.3,
                           cvss=rng.choice([None, 5.0, 9.8]), csp=rng.choice(["pass", "fail"])))
             for i in range(12)]
    out = run_sensitivity(feats, n=64)
    s = out["sobol"]
    assert out["sites"] == 12 and out["samples"] == 64 * (7 + 2)
    assert s["id_min_conf"]["ST"] == pytest.approx(0, abs=0.02)  # no ID links anywhere: the threshold cannot matter
    assert s["w_leakage"]["ST"] == pytest.approx(0, abs=0.02)  # no form tests
    assert max(v["ST"] for v in s.values()) > 0.1
    for site in out["per_site"]:
        assert site["rank_90"][0] <= site["rank_90"][1] and site["score_90"][0] <= site["score_90"][1]
    assert "error" in run_sensitivity(feats[:2], n=8)
    iv = interval(feats[0], draws=50)
    assert set(iv) == {"privacy", "security", "total"}


# ---------------------------------------------------------------- expert validation

def test_krippendorff_alpha_matches_published_example():
    # Krippendorff (2011), "Computing Krippendorff's alpha-reliability": 4 coders, 12 units, missing values
    N = None
    A = [1, 2, 3, 3, 2, 1, 4, 1, 2, N, N, N]
    B = [1, 2, 3, 3, 2, 2, 4, 1, 2, 5, N, 3]
    C = [N, 3, 3, 3, 2, 3, 4, 2, 2, 5, 1, N]
    D = [1, 2, 3, 3, 2, 4, 4, 1, 2, 5, 1, N]
    units = [[A[i], B[i], C[i], D[i]] for i in range(12)]
    ka = experts.krippendorff_alpha
    assert ka(units, "nominal") == pytest.approx(0.743, abs=1e-3)
    assert ka(units, "ordinal") == pytest.approx(0.815, abs=1e-3)
    assert ka(units, "interval") == pytest.approx(0.849, abs=1e-3)
    assert ka([[3, 3, 3], [5, 5, 5], [1, 1, None]]) == pytest.approx(1.0)
    assert ka([[2, 2], [2, 2]]) is None  # one value only: undefined


def _scans(n_per=10):
    sectors = ["government", "banking", "health", "ecommerce", "edtech"]
    return [{"url": f"https://{s}{i}.in/", "sector": s, "scan_id": f"{s}{i}", "total": float(i * 7 % 50)}
            for s in sectors for i in range(n_per)]


def test_expert_sample_is_balanced_reproducible_and_blind(tmp_path):
    chosen = experts.pick(_scans())
    assert len(chosen) == 30 and experts.pick(_scans()) == chosen
    for s in {c["sector"] for c in chosen}:
        mine = sorted(c["total"] for c in chosen if c["sector"] == s)
        assert len(mine) == 6 and mine[0] < mine[-1]  # spread over low and high draft scores
    paths = experts.write_sheets(chosen, ["A", "B", "C"], out=tmp_path)
    orders = []
    for p in paths:
        with open(p, encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        assert set(rows[0]) == {"site_id", "url", "case_file", "privacy_risk", "security_risk", "notes"}  # no score
        orders.append([r["site_id"] for r in rows])
    assert sorted(orders[0]) == sorted(orders[1]) and len({tuple(o) for o in orders}) == 3


def test_expert_agreement_and_validation_gate(tmp_path):
    from tracemap.storage import Store
    store = Store(tmp_path / "data")
    out = tmp_path / "labels"
    out.mkdir()
    sites = []
    for i in range(12):
        res = scan(sid=f"v{i}", site=f"s{i}.in", trackers=i * 2, cvss=None if i % 3 else 9.8, csp="fail" if i > 6 else "pass")
        store.save_doc(res.scan_id, "result", res)
        sites.append(res)
    with open(out / "sites.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["site_id", "url", "sector", "scan_id"])
        for i, r in enumerate(sites):
            w.writerow([f"S{i:02d}", r.url, "x", r.scan_id])

    def sheet(name, noise):
        with open(out / f"rater_{name}.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["site_id", "url", "case_file", "privacy_risk", "security_risk", "notes"])
            for i, r in enumerate(sites):
                f_ = evaluate(features(r))
                p = min(7, max(1, round(1 + f_["privacy"] / 3.5) + noise(i)))
                s = min(7, max(1, round(1 + f_["security"] / 7) + noise(i + 1)))
                w.writerow([f"S{i:02d}", r.url, "", p, s, ""])
    sheet("A", lambda i: 0)
    sheet("B", lambda i: (i % 2))
    sheet("C", lambda i: -(i % 3 == 0))
    vf = tmp_path / "validation.json"
    rep = experts.agree(store, out=out, validation_file=vf)
    q = rep["questions"]["privacy_risk"]
    assert q["alpha_interval"] > 0.8 and q["tau_b_vs_score"] > 0.8 and q["p_one_sided"] < 0.01
    assert q["p_one_sided"] > 0  # kept to 3 significant digits, not rounded to 0 (0.0 once read as 'missing')
    assert rep["passed"] and json.loads(vf.read_text())["passed"]
    assert "Passed" in experts.report_md(rep)
    sheet("C", lambda i: random.Random(i).randint(-4, 4))  # one rater guessing: agreement falls
    sheet("B", lambda i: random.Random(i + 99).randint(-4, 4))
    rep = experts.agree(store, out=out, validation_file=vf)
    assert not rep["passed"] and not json.loads(vf.read_text())["passed"]
    (out / "rater_A.csv").write_text("site_id,url,case_file,privacy_risk,security_risk,notes\nS00,u,,9,1,\n")
    with pytest.raises(ValueError):
        experts.read_ratings(out)


# ---------------------------------------------------------------- leak-risk model

def test_leak_model_needs_enough_labels():
    rows = [{"site": f"s{i}", "label": i % 2, **{k: 0 for k in leak_model.FEATURES}} for i in range(10)]
    out = leak_model.evaluate(rows)
    assert out["sites"] == 10 and out["status"].startswith("not enough labels")


def test_leak_model_beats_tracker_count_when_signal_is_elsewhere():
    rng = random.Random(7)
    rows = []
    for i in range(120):
        replay = int(rng.random() < 0.4)
        trackers = rng.randint(0, 30)
        y = int(rng.random() < (0.8 if replay else 0.1))  # leakage goes with session recording, not tracker count
        rows.append({"site": f"s{i}", "tracking_domains": trackers, "third_parties": trackers + rng.randint(0, 5),
                     "companies": trackers // 2, "tracking_cookies": rng.randint(0, 10), "session_replay": replay,
                     "fingerprinting": int(rng.random() < 0.3), "cloaked": 0, "id_links": rng.randint(0, 3),
                     "consent_banner": int(rng.random() < 0.2), "sector": rng.choice(["a", "b"]), "label": y})
    out = leak_model.evaluate(rows, ebm_params={"outer_bags": 2, "n_jobs": 1})  # smaller ensemble: test speed
    assert out["status"] == "trained" and out["beats_baseline"]
    assert out["ebm"]["auc"] > 0.75 and out["baseline_tracking_domains"]["auc"] < 0.65
    assert next(iter(out["term_importance"])) == "session_replay"
    lo, hi = out["ebm"]["auc_ci95"]
    assert lo < out["ebm"]["auc"] < hi
    assert sum(b["n"] for b in out["ebm"]["reliability"]) == 120


def test_leak_model_rows_use_only_tested_scans():
    tested = scan(leaks=[("ads.com", "plain", False)])
    r = leak_model.row(tested, "health")
    assert r["label"] == 1 and r["sector"] == "health" and set(leak_model.FEATURES) <= set(r)
    assert leak_model.row(scan(leaks=[]), "x")["label"] == 0
