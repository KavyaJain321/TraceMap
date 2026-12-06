"""Repeat-scan stability statistics, checked against published values, and the run comparison."""

import csv
import random

import pytest

from tracemap.contracts import CollusionEdge, DetectedParty, HeaderCheck, ScanResult, ScanSummary, SecurityChecks, SiteGraph
from tracemap.measure.pilot import FIELDS
from tracemap.measure.stability import (bootstrap_ci, busy_seconds, compare, fleiss_kappa, icc_2_1, jaccard, kendall_w, load_run,
                                        report_md)
from tracemap.storage import Store

# Shrout & Fleiss (1979), Table 2: 6 targets rated by 4 judges; ICC(2,1) = 0.29.
SF = [[9, 2, 5, 8], [6, 1, 3, 2], [8, 4, 6, 8], [7, 1, 2, 6], [10, 5, 6, 9], [6, 2, 4, 7]]


def test_icc_matches_shrout_fleiss():
    assert icc_2_1(SF) == pytest.approx(0.2898, abs=1e-3)
    assert icc_2_1([[1, 1], [5, 5], [9, 9]]) == pytest.approx(1.0)
    assert icc_2_1([[3, 3]]) is None


def test_fleiss_kappa_matches_reference_example():
    # Fleiss (1971) style worked example: 10 subjects, 14 raters, 5 categories -> kappa = 0.210
    counts = [[0, 0, 0, 0, 14], [0, 2, 6, 4, 2], [0, 0, 3, 5, 6], [0, 3, 9, 2, 0], [2, 2, 8, 1, 1],
              [7, 7, 0, 0, 0], [3, 2, 6, 3, 0], [2, 5, 3, 2, 2], [6, 5, 2, 1, 0], [0, 2, 2, 3, 7]]
    assert fleiss_kappa(counts) == pytest.approx(0.210, abs=1e-3)
    assert fleiss_kappa([[2, 0], [0, 2], [2, 0]]) == pytest.approx(1.0)
    assert fleiss_kappa([[2, 0], [2, 0]]) is None  # no variation at all: undefined


def test_kendall_w_equals_mean_spearman_relation():
    rng = random.Random(3)
    n, m = 25, 3
    data = [[rng.random() for _ in range(m)] for _ in range(n)]

    def spearman(a, b):
        ra = sorted(range(n), key=lambda i: a[i]); rb = sorted(range(n), key=lambda i: b[i])
        pa = {i: r for r, i in enumerate(ra)}; pb = {i: r for r, i in enumerate(rb)}
        return 1 - 6 * sum((pa[i] - pb[i]) ** 2 for i in range(n)) / (n * (n * n - 1))
    cols = [[row[j] for row in data] for j in range(m)]
    rho = sum(spearman(cols[a], cols[b]) for a in range(m) for b in range(a + 1, m)) / 3
    assert kendall_w(data) == pytest.approx((rho * (m - 1) + 1) / m)  # mean rho = (mW - 1)/(m - 1)
    assert kendall_w([[1, 1], [2, 2], [3, 3]]) == pytest.approx(1.0)
    assert kendall_w([[1, 1], [1, 1], [2, 2]]) == pytest.approx(1.0)  # ties handled


def test_busy_time_skips_idle_pauses():
    assert busy_seconds([]) is None
    assert busy_seconds([(0, 100), (105, 200)]) == 200  # 5 s politeness delay counts
    assert busy_seconds([(0, 100), (50, 120), (1000, 1100)]) == 220  # overlap merged; 880 s idle pause left out


def test_jaccard_and_bootstrap():
    assert jaccard(set(), set()) == 1.0 and jaccard({1, 2}, {2, 3}) == pytest.approx(1 / 3)
    ci = bootstrap_ci(SF * 5, icc_2_1, boot=200)
    assert ci[0] < 0.29 < ci[1]
    assert bootstrap_ci(SF[:2], icc_2_1) is None


def _res(sid, url, trackers, links=(), csp="pass", created=1000.0, secs=100.0):
    parties = [DetectedParty(domain=url, first_party=True), DetectedParty(domain="own-cdn.com", same_owner_as_site=True, is_tracker=True)]
    parties += [DetectedParty(domain=d, is_tracker=True, owner=d.upper()) for d in trackers]
    edges = [CollusionEdge(a=a, b=b, kind="shared_id", confidence=0.8) for a, b in links]
    edges.append(CollusionEdge(a="x.com", b="y.com", kind="shared_id", confidence=0.3))  # below threshold
    return ScanResult(scan_id=sid, url=f"https://{url}/", site=url, mode="full", status="done", created_at=created,
                      finished_at=created + secs, parties=parties, graph=SiteGraph(edges=edges),
                      summary=ScanSummary(trackers=len(trackers), third_parties=len(trackers) + 1),
                      security=SecurityChecks(headers=[HeaderCheck(check="csp", status=csp)]))


def _run(store, tmp_path, name, results, blocked=()):
    d = tmp_path / "pilot" / name
    d.mkdir(parents=True)
    with open(d / "results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, restval="")
        w.writeheader()
        for r in results:
            store.save_doc(r.scan_id, "result", r)
            w.writerow({"url": r.url, "sector": "health" if "h" in r.site else "banking", "scan_id": r.scan_id,
                        "status": "done", "blocked": str(r.site in blocked)})
    return d


def test_compare_two_runs(tmp_path):
    store = Store(tmp_path)
    a = _run(store, tmp_path, "seq", [
        _res("a1", "h1.in", ["t1.com", "t2.com", "t3.com"], [("t1.com", "t2.com")], created=0, secs=100),
        _res("a2", "h2.in", ["t1.com"], created=100, secs=100),
        _res("a3", "b3.in", ["t1.com", "t4.com"], csp="fail", created=200, secs=100),
        _res("a4", "b4.in", ["t9.com"], created=300, secs=100)])
    b = _run(store, tmp_path, "par", [
        _res("b1", "h1.in", ["t1.com", "t2.com"], [("t2.com", "t1.com")], created=0, secs=100),
        _res("b2", "h2.in", ["t1.com"], created=0, secs=100),
        _res("b3", "b3.in", ["t1.com", "t4.com"], csp="fail", created=0, secs=100),
        _res("b4", "b4.in", ["t9.com"], created=0, secs=100)], blocked={"b4.in"})
    ra, rb = load_run(a, store), load_run(b, store)
    assert ra["completed"] == 4 and rb["completed"] == 3 and rb["blocked"] == 1
    assert ra["wall_minutes"] == pytest.approx(400 / 60, abs=0.1) and ra["speedup"] == pytest.approx(1.0)
    assert rb["speedup"] == pytest.approx(3.0)  # three 100 s scans in 100 s of wall time
    c = compare([ra, rb], boot=50)
    assert c["common_sites"] == 3  # the site blocked in one run is left out
    assert c["jaccard"]["trackers"]["median"] == pytest.approx(1.0)
    assert c["jaccard"]["trackers"]["mean"] == pytest.approx((2 / 3 + 1 + 1) / 3, abs=1e-3)  # own CDN not counted
    assert c["jaccard"]["id_links"]["mean"] == pytest.approx(1.0)  # same pair in either order; low-confidence edge ignored
    assert c["issues"]["no_csp"]["prevalence_by_run"] == [1, 1] and c["issues"]["no_csp"]["fleiss_kappa"] == pytest.approx(1.0)
    assert c["issues"]["trackers"]["fleiss_kappa"] is None  # every site has trackers in both runs
    assert c["mean_by_run_trackers"] == [2.0, pytest.approx(5 / 3, abs=0.01)]
    assert c["least_stable"][0]["url"] == "https://h1.in/" and c["least_stable"][0]["trackers"] == [3, 2]
    assert c["tracker_churn_first_vs_last"]["only_in_first"] == [("t3.com", 1)]
    assert c["icc_total_score"]["icc_2_1"] is not None and "icc_privacy_score" in c  # draft scorecard, run to run
    md = report_md(c)
    assert "Total score (draft scorecard)" in md and "Effective speed-up" in md and "3.0x" in md and "ICC(2,1)" in md and "Fleiss" in md


def test_compare_needs_two_common_sites(tmp_path):
    store = Store(tmp_path)
    a = _run(store, tmp_path, "one", [_res("c1", "h1.in", ["t1.com"])])
    c = compare([load_run(a, store), load_run(a, store)])
    assert c["common_sites"] == 1 and "jaccard" not in c
    assert "Sites completed in every run: 1." in report_md(c)
