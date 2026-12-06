"""Corpus-level graph: building from scan results, communities, consensus, NMI/ARI, null models."""

from __future__ import annotations

import random

import networkx as nx
import pytest

from tracemap.collusion import corpus_graph as cg
from tracemap.contracts import CollusionEdge, DetectedParty, ScanResult, SiteGraph


def _res(site: str, edges: list[tuple[str, str, float, bool]], owners: dict[str, str] | None = None,
         own: list[str] = ()) -> ScanResult:
    owners = owners or {}
    doms = {d for a, b, *_ in edges for d in (a, b)} - {site}
    parties = [DetectedParty(domain=site, first_party=True)] + \
              [DetectedParty(domain=d, owner=owners.get(d), same_owner_as_site=d in own) for d in sorted(doms)]
    es = [CollusionEdge(a=a, b=b, kind="shared_id", confidence=c, same_entity=s) for a, b, c, s in edges]
    es.append(CollusionEdge(a=site, b="x.com", kind="loads"))
    return ScanResult(scan_id=site, url=f"https://{site}/", site=site, mode="full", created_at=0,
                      parties=parties, graph=SiteGraph(edges=es))


def test_corpus_graph_counts_sites_and_filters():
    owners = {"g-ads.com": "G", "g-an.com": "G", "fb.com": "F"}
    r1 = _res("a.in", [("g-ads.com", "g-an.com", 0.9, True), ("fb.com", "g-ads.com", 0.8, False),
                       ("a.in", "fb.com", 0.9, False), ("fb.com", "lowconf.com", 0.3, False)], owners)
    r2 = _res("b.in", [("g-ads.com", "g-an.com", 0.9, True), ("b-cdn.in", "fb.com", 0.9, False)], owners, own=["b-cdn.in"])
    g = cg.corpus_graph([r1, r2], min_conf=0.5)
    assert {tuple(sorted(e)) for e in g.edges()} == {("g-ads.com", "g-an.com"), ("fb.com", "g-ads.com")}
    assert g["g-ads.com"]["g-an.com"]["weight"] == 2 and g["g-ads.com"]["g-an.com"]["sites"] == ["a.in", "b.in"]
    assert "a.in" not in g and "b-cdn.in" not in g and "lowconf.com" not in g  # own site, site's own CDN, low confidence
    assert g.nodes["g-an.com"]["owner"] == "G"
    cross = cg.corpus_graph([r1, r2], min_conf=0.5, cross_owner_only=True)
    assert {tuple(sorted(e)) for e in cross.edges()} == {("fb.com", "g-ads.com")}
    assert "lowconf.com" in cg.corpus_graph([r1], min_conf=0.2)


def test_ownership_partition():
    g = nx.Graph([("a1", "a2"), ("a2", "x")])
    nx.set_node_attributes(g, {"a1": "A", "a2": "A", "x": None}, "owner")
    p = cg.ownership(g)
    assert p["a1"] == p["a2"] != p["x"]


def test_nmi_and_ari():
    a = {"1": 0, "2": 0, "3": 1, "4": 1}
    assert cg.nmi(a, a) == pytest.approx(1.0) and cg.ari(a, a) == pytest.approx(1.0)
    relabelled = {"1": 7, "2": 7, "3": 3, "4": 3}
    assert cg.nmi(a, relabelled) == pytest.approx(1.0) and cg.ari(a, relabelled) == pytest.approx(1.0)
    crossed = {"1": 0, "2": 1, "3": 0, "4": 1}
    assert cg.nmi(a, crossed) == pytest.approx(0.0, abs=1e-9) and cg.ari(a, crossed) < 0
    # large random partitions: NMI near 0, ARI near 0
    rng = random.Random(1)
    x = {str(i): rng.randrange(4) for i in range(2000)}
    y = {str(i): rng.randrange(4) for i in range(2000)}
    assert cg.nmi(x, y) < 0.01 and abs(cg.ari(x, y)) < 0.01
    assert cg.nmi({"1": 0}, {"2": 0}) is None


def _two_clusters(seed: int = 0) -> nx.Graph:
    """Two dense groups of 8 joined by one link, owners matching the groups."""
    g = nx.Graph()
    for grp in "AB":
        nodes = [f"{grp}{i}" for i in range(8)]
        g.add_edges_from(((a, b) for i, a in enumerate(nodes) for b in nodes[i + 1:]), weight=1)
        for n in nodes:
            g.nodes[n]["owner"] = f"Owner{grp}"
    g.add_edge("A0", "B0", weight=1)
    for a, b in g.edges():
        g[a][b]["same_entity"] = a[0] == b[0]
    return g


def test_detect_finds_planted_groups_and_splits_disconnected():
    g = _two_clusters()
    p = cg.detect(g, seed=1)
    assert len(set(p.values())) == 2 and p["A3"] == p["A5"] != p["B2"]
    # the fallback never returns a community made of disconnected pieces
    h = nx.Graph([("a", "b"), ("c", "d")])
    comms = cg._split_disconnected(h, [{"a", "b", "c", "d"}])
    assert sorted(map(sorted, comms)) == [["a", "b"], ["c", "d"]]
    lonely = nx.Graph([("a", "b")])
    lonely.add_node("z")
    assert set(cg.detect(lonely, 1)) == {"a", "b", "z"}


@pytest.mark.parametrize("leiden", [True, False])
def test_both_methods_find_the_planted_groups(monkeypatch, leiden):
    if leiden and not cg._leiden_available():
        pytest.skip("graspologic-native not installed")
    monkeypatch.setattr(cg, "_leiden_available", lambda: leiden)
    g = _two_clusters()
    parts = [cg.detect(g, seed=s) for s in range(5)]
    assert all(len(set(p.values())) == 2 and p["A1"] == p["A7"] != p["B4"] for p in parts)
    assert cg.detect(g, 3) == cg.detect(g, 3)  # same seed, same result
    a = cg.analyse(g, seeds=5, nulls=5)
    assert a["method"].startswith("leiden" if leiden else "louvain")


def test_consensus_keeps_pairs_seen_together_in_most_runs():
    runs = [{"a": 0, "b": 0, "c": 1}, {"a": 0, "b": 0, "c": 0}, {"a": 1, "b": 1, "c": 0}]
    p = cg.consensus(runs)
    assert p["a"] == p["b"] != p["c"]


def test_rewired_keeps_degrees():
    g = _two_clusters()
    for i, (a, b) in enumerate(g.edges()):
        g[a][b]["weight"] = 1 + i % 3
    h = cg.rewired(g, seed=3)
    assert dict(h.degree()) == dict(g.degree())
    assert {d["weight"] for *_, d in h.edges(data=True)} == {1}  # unweighted null
    assert set(map(frozenset, h.edges())) != set(map(frozenset, g.edges()))


def test_analyse_planted_structure_beats_null_and_matches_owners():
    a = cg.analyse(_two_clusters(), seeds=10, nulls=20)
    assert a["communities_consensus"] == 2 and a["seed_stability_ari"] == pytest.approx(1.0)
    assert a["nmi_vs_ownership_known_owner"] == pytest.approx(1.0) and a["ari_vs_ownership_all"] == pytest.approx(1.0)
    assert a["null_model"]["z"] > 2 and a["null_model"]["p_upper"] < 0.1
    assert a["cross_owner_edge_share"] == pytest.approx(1 / 57, abs=1e-3)
    assert a["hubs"][0]["domain"] in ("A0", "B0") and ("louvain" in a["method"] or "leiden" in a["method"])
    md = cg.report_md(a, 0.5)
    assert "NMI" in md and "| Hub |" in md


def test_analyse_random_graph_is_not_more_modular_than_its_nulls():
    g = nx.gnm_random_graph(40, 120, seed=4)
    g = nx.relabel_nodes(g, {i: f"d{i}" for i in g})
    nx.set_edge_attributes(g, 1, "weight")
    nx.set_edge_attributes(g, False, "same_entity")
    a = cg.analyse(g, seeds=5, nulls=30)
    assert abs(a["null_model"]["z"]) < 3


def test_empty_graph():
    a = cg.analyse(nx.Graph(), seeds=3, nulls=3)
    assert a["nodes"] == 0 and "q_best" not in a
    assert "0 domains" in cg.report_md(a, 0.5)


def test_jackknife_finds_a_site_that_drives_the_graph():
    owners = {"g-ads.com": "G", "g-an.com": "G", "fb.com": "F"}
    clique = ["x1.com", "x2.com", "x3.com", "x4.com", "x5.com"]
    big = _res("big.in", [(a, b, 0.9, False) for i, a in enumerate(clique) for b in clique[i + 1:]], owners)
    small = [_res(f"s{i}.in", [("g-ads.com", "g-an.com", 0.9, True), ("fb.com", "g-ads.com", 0.8, False)], owners)
             for i in range(3)]
    j = cg.jackknife([big] + small, seeds=3, nulls=3)
    assert j["edges"] == 12 and j["sites_with_links"] == 4
    assert j["top_sites"][0] == {"site": "big.in", "links_touched": 10, "share": round(10 / 12, 3)}
    drop_big = next(r for r in j["runs"] if r["left_out"] == "big.in")
    assert drop_big["edges"] == 2 and drop_big["cross_owner_edge_share"] == 0.5
    assert all(r["edges"] == 12 for r in j["runs"] if r["left_out"] != "big.in")  # small sites share their links
    assert j["ranges"]["cross_owner_edge_share"] == [0.5, round(11 / 12, 3)]
    md = cg.jackknife_md(j)
    assert "big.in 10 (83%)" in md and "Leave-one-site-out" in md
    assert "no links" in cg.jackknife_md(cg.jackknife([], seeds=1, nulls=1))
