"""Corpus-level ID-sharing graph, communities, null models and comparison with company ownership.

    python -m tracemap graph --run var/pilot/pilot_50_full [--min-conf 0.5] [--seeds 100] [--nulls 100]

Nodes are third-party registrable domains (the scanned site itself and domains of the site's own
company are left out). Two domains are joined when, on at least one site, the same per-user identifier
reached both (a shared_id edge with confidence >= min_conf). Edge weight = number of sites.

Questions (PLAN step 6; Bashir & Wilson 2018 asked the same for ad exchanges):
  * Is the graph more clustered than chance?  Modularity Q of the best partition vs Q of degree-preserving
    rewired graphs (configuration-model null, double-edge swaps): z-score.
  * Are the clusters just companies?  NMI and ARI between the communities and the ownership partition
    (domains of one owner = one group). High NMI: ID sharing mostly stays inside companies;
    low NMI: identifiers cross company borders.
  * Are the communities stable?  Mean pairwise ARI over 100 seeds, and a consensus partition (pairs of
    domains placed together in at least half of the runs).

Community detection: Leiden (graspologic-native) when it is installed; otherwise networkx's Louvain,
with every community that is not connected split into its connected parts (the guarantee Leiden adds
over Louvain). The report states which one was used.
"""

from __future__ import annotations

import csv
import json
import math
import random
import statistics
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path

import networkx as nx

from ..contracts import ScanResult

Partition = dict[str, int]


# ------------------------------------------------------------------------------------ build

def corpus_graph(results: list[ScanResult], min_conf: float = 0.5, cross_owner_only: bool = False) -> nx.Graph:
    g = nx.Graph()
    owners: dict[str, str | None] = {}
    for res in results:
        own_site = {p.domain for p in res.parties if p.first_party or p.same_owner_as_site} | {res.site}
        for p in res.parties:
            if p.domain not in own_site and p.owner:
                owners.setdefault(p.domain, p.owner)
        seen: set[tuple[str, str]] = set()
        for e in res.graph.edges:
            if e.kind != "shared_id" or e.confidence < min_conf or e.a in own_site or e.b in own_site:
                continue
            if cross_owner_only and e.same_entity:
                continue
            k = tuple(sorted((e.a, e.b)))
            if k in seen:
                continue
            seen.add(k)
            if g.has_edge(*k):
                g[k[0]][k[1]]["weight"] += 1
                g[k[0]][k[1]]["sites"].append(res.site)
            else:
                g.add_edge(*k, weight=1, sites=[res.site], same_entity=e.same_entity)
    for n in g:
        g.nodes[n]["owner"] = owners.get(n)
    return g


def ownership(g: nx.Graph) -> Partition:
    """Domains of one known owner share a group; a domain with no known owner is its own group."""
    ids: dict[str, int] = {}
    out = {}
    for n in sorted(g):
        key = g.nodes[n].get("owner") or f"?{n}"
        out[n] = ids.setdefault(key, len(ids))
    return out


# ------------------------------------------------------------------------------------ communities

def _split_disconnected(g: nx.Graph, comms: list[set]) -> list[set]:
    out = []
    for c in comms:
        out += [set(x) for x in nx.connected_components(g.subgraph(c))]
    return out


def _leiden_available() -> bool:
    try:
        import graspologic_native  # noqa: F401
        return True
    except ImportError:
        return False


def detect(g: nx.Graph, seed: int, resolution: float = 1.0) -> Partition:
    if _leiden_available():
        import graspologic_native as gn
        edges = [(str(a), str(b), float(d.get("weight", 1))) for a, b, d in g.edges(data=True)]
        res = gn.leiden(edges=edges, seed=seed, resolution=resolution, use_modularity=True)
        parts = next(x for x in (res if isinstance(res, tuple) else (res,)) if isinstance(x, dict))  # node -> community
        comms: dict[int, set] = defaultdict(set)
        for n, c in parts.items():
            comms[c].add(n)
        found = list(comms.values())
    else:
        found = _split_disconnected(g, nx.community.louvain_communities(g, weight="weight", resolution=resolution, seed=seed))
    found += [{n} for n in g if not any(n in c for c in found)]
    return {n: i for i, c in enumerate(sorted(found, key=lambda c: (-len(c), min(c)))) for n in c}


def modularity(g: nx.Graph, part: Partition) -> float:
    if g.number_of_edges() == 0:
        return 0.0
    comms: dict[int, set] = defaultdict(set)
    for n, c in part.items():
        comms[c].add(n)
    return nx.community.modularity(g, comms.values(), weight="weight")


def consensus(parts: list[Partition], threshold: float = 0.5) -> Partition:
    """Domains placed together in >= threshold of the runs end up together (connected components)."""
    nodes = sorted(parts[0])
    together = Counter()
    for p in parts:
        by: dict[int, list[str]] = defaultdict(list)
        for n in nodes:
            by[p[n]].append(n)
        for members in by.values():
            for a, b in combinations(members, 2):
                together[(a, b)] += 1
    h = nx.Graph()
    h.add_nodes_from(nodes)
    h.add_edges_from(k for k, v in together.items() if v / len(parts) >= threshold)
    comps = sorted(nx.connected_components(h), key=lambda c: (-len(c), min(c)))
    return {n: i for i, c in enumerate(comps) for n in c}


# ------------------------------------------------------------------------------------ comparison

def _entropy(counts) -> float:
    n = sum(counts)
    return -sum(c / n * math.log(c / n) for c in counts if c)


def nmi(a: Partition, b: Partition) -> float | None:
    """Normalised mutual information (arithmetic mean of the two entropies), on the nodes both cover."""
    nodes = sorted(set(a) & set(b))
    if not nodes:
        return None
    ha, hb = _entropy(Counter(a[n] for n in nodes).values()), _entropy(Counter(b[n] for n in nodes).values())
    joint = _entropy(Counter((a[n], b[n]) for n in nodes).values())
    mi = ha + hb - joint
    if ha + hb == 0:
        return 1.0
    return max(0.0, 2 * mi / (ha + hb))


def ari(a: Partition, b: Partition) -> float | None:
    nodes = sorted(set(a) & set(b))
    n = len(nodes)
    if n < 2:
        return None
    c2 = lambda x: x * (x - 1) / 2  # noqa: E731
    pairs = sum(c2(v) for v in Counter((a[x], b[x]) for x in nodes).values())
    sa = sum(c2(v) for v in Counter(a[x] for x in nodes).values())
    sb = sum(c2(v) for v in Counter(b[x] for x in nodes).values())
    expected = sa * sb / c2(n)
    top = (sa + sb) / 2
    return 1.0 if top == expected else (pairs - expected) / (top - expected)


# ------------------------------------------------------------------------------------ nulls

def unweighted(g: nx.Graph) -> nx.Graph:
    h = nx.Graph()
    h.add_nodes_from(g)
    h.add_edges_from(g.edges(), weight=1)
    return h


def rewired(g: nx.Graph, seed: int) -> nx.Graph:
    """Configuration-model null: same nodes and degrees, links rewired by double-edge swaps
    (10 swaps per link). Unweighted: shuffling site counts onto random links would let a few heavy
    links dominate modularity, which no longer tests the structure."""
    h = unweighted(g)
    m = h.number_of_edges()
    if m >= 2 and len(h) >= 4:
        try:
            nx.double_edge_swap(h, nswap=10 * m, max_tries=1000 * m, seed=seed)
        except nx.NetworkXAlgorithmError:
            pass  # graph too small/dense to swap further: keep what was rewired
    nx.set_edge_attributes(h, 1, "weight")  # swapped-in links have no attributes
    return h


def null_test(g: nx.Graph, n: int = 100, seed: int = 20261206, tries: int = 10) -> dict:
    """Best unweighted modularity of the real graph vs of n rewired graphs (same method, best of
    `tries` seeds each): z-score and one-sided p-value."""
    def best_q(h: nx.Graph, s: int) -> float:
        return max(modularity(h, detect(h, s + t)) for t in range(tries))
    q_obs = best_q(unweighted(g), seed)
    qs = [best_q(rewired(g, seed + i), seed + 1000 * (i + 1)) for i in range(n)]
    mu = statistics.fmean(qs) if qs else 0.0
    sd = statistics.pstdev(qs) if len(qs) > 1 else 0.0
    return {"nulls": n, "q_unweighted": round(q_obs, 4), "q_null_mean": round(mu, 4), "q_null_sd": round(sd, 4),
            "z": round((q_obs - mu) / sd, 2) if sd > 0 else None,
            "p_upper": round((1 + sum(q >= q_obs for q in qs)) / (1 + len(qs)), 4)}


# ------------------------------------------------------------------------------------ analysis

def analyse(g: nx.Graph, seeds: int = 100, nulls: int = 100, seed: int = 20261206) -> dict:
    method = "leiden (graspologic-native)" if _leiden_available() else "louvain (networkx) + split disconnected"
    out = {"nodes": g.number_of_nodes(), "edges": g.number_of_edges(), "method": method,
           "components": nx.number_connected_components(g) if len(g) else 0,
           "density": round(nx.density(g), 4) if len(g) > 1 else 0.0,
           "same_owner_edges": sum(bool(d.get("same_entity")) for _, _, d in g.edges(data=True))}
    if g.number_of_edges() == 0:
        return out
    runs = [detect(g, seed + i) for i in range(seeds)]
    qs = [modularity(g, p) for p in runs]
    best = runs[max(range(len(runs)), key=lambda i: qs[i])]
    cons = consensus(runs)
    own = ownership(g)
    known = {n: own[n] for n in g if g.nodes[n].get("owner")}
    sample = list(combinations(range(len(runs)), 2))
    random.Random(seed).shuffle(sample)
    stab = [ari(runs[i], runs[j]) for i, j in sample[:500]]
    btw = nx.betweenness_centrality(g, weight=None)
    deg = dict(g.degree())
    wdeg = dict(g.degree(weight="weight"))
    comms: dict[int, list[str]] = defaultdict(list)
    for n, c in cons.items():
        comms[c].append(n)
    out.update({
        "seeds": seeds,
        "q_best": round(max(qs), 4), "q_mean": round(statistics.fmean(qs), 4),
        "communities_best": len(set(best.values())), "communities_consensus": len(comms),
        "seed_stability_ari": round(statistics.fmean(stab), 3) if stab else None,
        "null_model": null_test(g, nulls, seed) if nulls else None,
        "ownership_groups": len(set(own.values())),
        "nmi_vs_ownership_all": round(nmi(cons, own), 3),
        "ari_vs_ownership_all": _r(ari(cons, own)),
        "nmi_vs_ownership_known_owner": _r(nmi({n: cons[n] for n in known}, known)),
        "ari_vs_ownership_known_owner": _r(ari({n: cons[n] for n in known}, known)),
        "known_owner_nodes": len(known),
        "cross_owner_edge_share": round(sum(not d.get("same_entity") for _, _, d in g.edges(data=True)) / g.number_of_edges(), 3),
        "hubs": [{"domain": n, "owner": g.nodes[n].get("owner"), "degree": deg[n], "sites_weighted_degree": wdeg[n],
                  "betweenness": round(btw[n], 4)} for n in sorted(g, key=lambda n: (-deg[n], n))[:15]],
        "communities": [{"size": len(m), "owners": dict(Counter(g.nodes[n].get("owner") or "unknown" for n in m).most_common(5)),
                         "members": sorted(m, key=lambda n: -deg[n])[:12]}
                        for _, m in sorted(comms.items(), key=lambda kv: -len(kv[1]))[:15]],
    })
    return out


def _r(x: float | None, nd: int = 3) -> float | None:
    return None if x is None else round(x, nd)


_JK_KEYS = ("q_best", "nmi_vs_ownership_known_owner", "ari_vs_ownership_known_owner", "cross_owner_edge_share")


def jackknife(results: list[ScanResult], min_conf: float = 0.5, cross_owner_only: bool = False,
              seeds: int = 20, nulls: int = 30, seed: int = 20261206) -> dict:
    """Leave-one-site-out: does any single site drive the results?

    For every site that adds at least one link, rebuild the graph without it and re-run the analysis
    (fewer seeds and nulls than the main run, to keep it fast). Reports how many links each site touches
    and the min/max of Q, null-model z, NMI/ARI vs ownership and cross-company share over the runs."""
    g = corpus_graph(results, min_conf=min_conf, cross_owner_only=cross_owner_only)
    touch = Counter(s for _, _, d in g.edges(data=True) for s in d["sites"])
    runs = []
    for site in sorted(touch, key=lambda s: (-touch[s], s)):
        h = corpus_graph([r for r in results if r.site != site], min_conf=min_conf, cross_owner_only=cross_owner_only)
        a = analyse(h, seeds=seeds, nulls=nulls, seed=seed)
        runs.append({"left_out": site, "links_touched": touch[site], "edges": a["edges"],
                     "z": (a.get("null_model") or {}).get("z"), **{k: a.get(k) for k in _JK_KEYS}})
    ranges = {}
    for k in ("z",) + _JK_KEYS:
        v = [r[k] for r in runs if r[k] is not None]
        ranges[k] = [round(min(v), 3), round(max(v), 3)] if v else None
    return {"edges": g.number_of_edges(), "sites_with_links": len(touch), "seeds": seeds, "nulls": nulls,
            "top_sites": [{"site": s, "links_touched": n, "share": round(n / g.number_of_edges(), 3)}
                          for s, n in touch.most_common(5)] if touch else [],
            "ranges": ranges, "runs": runs}


def jackknife_md(j: dict) -> str:
    if not j["runs"]:
        return "\nLeave-one-site-out: no links.\n"
    top = ", ".join(f"{t['site']} {t['links_touched']} ({t['share']:.0%})" for t in j["top_sites"])
    rg = j["ranges"]
    fmt = lambda k: "n/a" if rg[k] is None else f"{rg[k][0]} to {rg[k][1]}"
    return ("\nLeave-one-site-out (each of the " f"{j['sites_with_links']} sites with links dropped in turn; "
            f"{j['seeds']} seeds, {j['nulls']} nulls per run). Links touching each site, largest: {top} of {j['edges']}. "
            f"Ranges: Q {fmt('q_best')}; null-model z {fmt('z')}; NMI (known owner) {fmt('nmi_vs_ownership_known_owner')}; "
            f"ARI (known owner) {fmt('ari_vs_ownership_known_owner')}; cross-company share {fmt('cross_owner_edge_share')}.\n")


def report_md(a: dict, min_conf: float) -> str:
    lines = [f"Corpus ID-sharing graph (shared_id edges with confidence >= {min_conf}): {a['nodes']} domains, "
             f"{a['edges']} links, {a['components']} connected parts, density {a['density']}; "
             f"{a['same_owner_edges']} links inside one company."]
    if "q_best" not in a:
        return "\n".join(lines) + "\n"
    nm = a["null_model"] or {}
    lines += ["", f"Communities ({a['method']}, {a['seeds']} seeds): best modularity Q = {a['q_best']} (mean {a['q_mean']}); "
              f"{a['communities_best']} communities in the best run, {a['communities_consensus']} in the consensus; "
              f"seed stability (mean pairwise ARI) {a['seed_stability_ari']}."]
    if nm:
        lines.append(f"Null model, unweighted (Q = {nm['q_unweighted']}) vs {nm['nulls']} degree-preserving rewirings: Q = {nm['q_null_mean']} +/- {nm['q_null_sd']}, "
                     f"z = {nm['z']}, p = {nm['p_upper']}.")
    lines += [f"Ownership: {a['ownership_groups']} groups. Consensus communities vs ownership: NMI {a['nmi_vs_ownership_all']}, "
              f"ARI {a['ari_vs_ownership_all']} (all domains); NMI {a['nmi_vs_ownership_known_owner']}, ARI "
              f"{a['ari_vs_ownership_known_owner']} ({a['known_owner_nodes']} domains with a known owner). "
              f"Share of links between different companies: {a['cross_owner_edge_share']}.",
              "", "| Hub | Owner | Degree | Sites (weighted) | Betweenness |", "|---|---|---|---|---|"]
    lines += [f"| {h['domain']} | {h['owner'] or '-'} | {h['degree']} | {h['sites_weighted_degree']} | {h['betweenness']} |" for h in a["hubs"]]
    lines += ["", "Largest consensus communities:", ""]
    lines += [f"- {c['size']} domains; owners {c['owners']}; e.g. {', '.join(c['members'][:8])}" for c in a["communities"]]
    return "\n".join(lines) + "\n"


def load_results(run: Path, store) -> list[ScanResult]:
    out = []
    with (run / "results.csv").open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r.get("status") == "done" and r.get("scan_id"):
                res = store.load_doc(r["scan_id"], "result", ScanResult)
                if res is not None:
                    out.append(res)
    return out


def main(args) -> None:
    from ..config import settings
    from ..storage import Store

    run = Path(args.run)
    results = load_results(run, Store(settings.data_dir))
    g = corpus_graph(results, min_conf=args.min_conf, cross_owner_only=args.cross_owner_only)
    a = analyse(g, seeds=args.seeds, nulls=args.nulls)
    a.update({"run": str(run), "sites": len(results), "min_conf": args.min_conf, "cross_owner_only": args.cross_owner_only})
    md = report_md(a, args.min_conf)
    if getattr(args, "jackknife", False):
        a["jackknife"] = jackknife(results, args.min_conf, args.cross_owner_only)
        md += jackknife_md(a["jackknife"])
    (run / "corpus_graph.json").write_text(json.dumps(a, indent=1), encoding="utf-8")
    h = g.copy()
    for _, _, d in h.edges(data=True):
        d["sites"] = ";".join(d["sites"])
    for n in h:
        h.nodes[n]["owner"] = h.nodes[n].get("owner") or ""
    nx.write_graphml(h, run / "corpus_graph.graphml")  # opens in Gephi / Cytoscape
    (run / "corpus_graph.md").write_text(md, encoding="utf-8")
    print(f"{len(results)} sites")
    print(md)
    print(f"saved {run / 'corpus_graph.json'}, .md, .graphml")
