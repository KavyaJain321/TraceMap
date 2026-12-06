"""Step 9: sector statistics (Kruskal-Wallis, Dunn with Holm, Cliff's delta with BCa CI, negative-binomial GLM)."""

import random

import pytest

from tracemap.measure import sector_stats as ss


def test_dunn_two_groups_equals_kruskal_wallis_with_ties():
    # with two groups, Dunn's z squared is the tie-corrected Kruskal-Wallis H
    g = {"a": [1, 2, 2, 3, 5, 5, 8], "b": [2, 4, 5, 6, 7, 9, 9, 10]}
    kw = ss.kruskal(g)
    d = ss.dunn(g)
    assert len(d) == 1 and d[0]["z"] ** 2 == pytest.approx(kw["H"], abs=1e-3)
    assert d[0]["p_holm"] == pytest.approx(kw["p"], rel=1e-3)
    assert kw["epsilon2"] == pytest.approx(kw["H"] / (len(g["a"]) + len(g["b"]) - 1), abs=1e-3)


def test_holm_adjustment_over_all_pairs():
    rng = random.Random(3)
    g = {k: [rng.gauss(m, 1) for _ in range(15)] for k, m in (("a", 0), ("b", 0.2), ("c", 3))}
    d = {(x["a"], x["b"]): x for x in ss.dunn(g)}
    assert len(d) == 3
    ps = sorted(x["p"] for x in d.values())
    adj = sorted(x["p_holm"] for x in d.values())
    assert adj[0] == pytest.approx(min(1, 3 * ps[0]))  # smallest p times the number of pairs
    assert all(a >= p for a, p in zip(adj, ps))
    assert d[("a", "c")]["p_holm"] < 0.001 and d[("a", "b")]["p_holm"] > 0.05


def test_cliffs_delta_and_ci():
    assert ss.cliffs_delta([4, 5, 6], [1, 2, 3]) == 1.0
    assert ss.cliffs_delta([1, 2, 3], [1, 2, 3]) == 0.0
    assert ss.cliffs_delta([1, 2], [2, 3]) == pytest.approx(-0.75)
    rng = random.Random(5)
    x = [rng.gauss(1, 1) for _ in range(30)]
    y = [rng.gauss(0, 1) for _ in range(30)]
    lo, hi = ss.cliffs_ci(x, y, boot=500)
    assert lo < ss.cliffs_delta(x, y) < hi and lo > -1 and hi <= 1
    assert ss.cliffs_ci([1], [2]) is None and ss.cliffs_ci([1, 1], [1, 1]) is None


def _rows(seed=11):
    import numpy as np
    rng = np.random.default_rng(seed)
    rows = []
    for sector, mu in (("government", 3.0), ("health", 9.0), ("ecommerce", 15.0)):
        for band, f in (("top10k", 1.0), ("top1m", 0.5)):
            for i in range(60):
                lam = rng.gamma(4.0, mu * f / 4.0)  # negative-binomial counts: gamma-Poisson mixture
                rows.append({"url": f"https://{sector}{band}{i}.in/", "sector": sector, "band": band,
                             "tracking_domains": int(rng.poisson(lam)), "zeros": 0 if sector == "government" else int(rng.poisson(2))})
    return rows


def test_negative_binomial_glm_recovers_rate_ratios():
    g = ss.nb_glm(_rows(), "tracking_domains")
    assert g["reference"] == "government, top10k" and g["n"] == 360
    h, e, b = g["terms"]["C(sector)[T.health]"], g["terms"]["C(sector)[T.ecommerce]"], g["terms"]["C(band)[T.top1m]"]
    assert h["ci95"][0] < 3.0 < h["ci95"][1] and e["ci95"][0] < 5.0 < e["ci95"][1]
    assert b["ci95"][0] < 0.5 < b["ci95"][1]
    assert 0.1 < g["alpha"] < 0.5  # true dispersion 1/4


def test_glm_not_estimable_when_a_sector_is_all_zero():
    g = ss.nb_glm(_rows(), "zeros")
    assert "error" in g and "government" in g["error"]


def test_analyze_and_report():
    rows = _rows()
    for r in rows:
        r.update({"third_parties": r["tracking_domains"] + 2, "id_links": r["zeros"], "privacy": float(r["tracking_domains"]),
                  "security": None if r["sector"] == "health" else 10.0})
    rep = ss.analyze(rows, boot=200)
    assert rep["sites"] == 360 and list(rep["sectors"]) == ["government", "health", "ecommerce"]
    t = rep["outcomes"]["tracking_domains"]
    assert t["kruskal_wallis"]["p"] < 1e-6 and len(t["pairs"]) == 3 and "nb_glm" in t
    assert "nb_glm" not in rep["outcomes"]["privacy"]
    assert rep["outcomes"]["security"]["median"]["health"] is None  # not computed there: left out, not 0
    md = ss.report_md(rep, "test")
    assert "Kruskal-Wallis" in md and "Cliff's delta" in md and "not estimable" in md


def test_bands_from_list_file(tmp_path, monkeypatch):
    from tracemap.measure import corpus
    monkeypatch.setattr(corpus, "RAW", tmp_path / "no-crux.csv.gz")  # CrUX fallback off: list file only
    p = tmp_path / "list.csv"
    p.write_text("# comment\nurl,sector,name,rank,band\nhttps://a.in/,health,A,1000,top10k\n", encoding="utf-8")
    out = ss.bands_for(["https://a.in/", "https://nowhere-xyz-test.invalid/"], p)
    assert out["https://a.in/"] == "top10k" and out["https://nowhere-xyz-test.invalid/"] == "unranked"
