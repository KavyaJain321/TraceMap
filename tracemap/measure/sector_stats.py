"""Sector statistics for a run (step 9): do sectors differ, by how much, and does popularity explain it?

    python -m tracemap stats --run var/pilot/<run> [--list data/corpus/study_1500.csv] [--boot 2000]

Per outcome (tracking domains, third parties, cross-company ID links, privacy and security subscores):
    Kruskal-Wallis H across sectors, with epsilon-squared (H / (n - 1)) as the effect size
    Dunn's pairwise test (tie-corrected z), p-values Holm-adjusted over all pairs
    Cliff's delta per pair with a 95% BCa bootstrap CI (P(X > Y) - P(X < Y))
For the count outcomes: a negative-binomial GLM, count ~ sector + popularity band, reported as
incidence-rate ratios against the first sector (government), with 95% CIs.

Popularity band: from the site list's `band` column (the study list has one) or, failing that, from
the CrUX India list in data/raw/crux (rank buckets as in corpus.py). Sites in neither get "unranked".
Only completed, not bot-blocked scans are used. Effect sizes are reported, not just p-values.
"""

from __future__ import annotations

import csv
import itertools
import json
import math
from collections import defaultdict
from pathlib import Path

from ..contracts import ScanResult
from ..score.scorecard import evaluate, features
from ..util.domains import etld1
from .pilot import read_rows

OUTCOMES = [("tracking_domains", "Tracking domains", True), ("third_parties", "Third parties", True),
            ("id_links", "Cross-company ID links", True), ("privacy", "Privacy subscore (draft)", False),
            ("security", "Security subscore (draft)", False)]
SECTOR_ORDER = ["government", "banking", "health", "ecommerce", "edtech", "education"]
BAND_ORDER = ["top10k", "top50k", "top100k", "top1m", "unranked"]


def site_values(res: ScanResult) -> dict:
    f = features(res)
    ev = evaluate(f)
    return {"tracking_domains": f["tracking_domains"], "third_parties": res.summary.third_parties,
            "id_links": sum(1 for lk in f["id_links"] if lk[1] >= 0.5), "privacy": ev["privacy"],
            "security": ev["security"]}


def bands_for(urls: list[str], list_csv: Path | None) -> dict[str, str]:
    out = {}
    if list_csv and list_csv.exists():
        with open(list_csv, encoding="utf-8") as f:
            for r in csv.DictReader(line for line in f if not line.startswith("#")):
                if r.get("band"):
                    out[r["url"].strip()] = r["band"]
    missing = [u for u in urls if u not in out]
    if missing:
        from .corpus import RAW, band_of, load_crux
        if RAW.exists():
            crux = load_crux()
            for u in missing:
                hit = crux.get(etld1(u))
                if hit:
                    out[u] = band_of(hit[0])
    return {u: out.get(u, "unranked") for u in urls}


def load(run_dir: Path, store, list_csv: Path | None = None) -> list[dict]:
    rows = []
    for r in read_rows(run_dir / "results.csv"):
        if r.get("status") != "done" or r.get("blocked") == "True" or not r.get("scan_id"):
            continue
        res = store.load_doc(r["scan_id"], "result", ScanResult)
        if res is not None and res.status == "done":
            rows.append({"url": r["url"], "sector": r.get("sector", ""), **site_values(res)})
    bands = bands_for([r["url"] for r in rows], list_csv)
    for r in rows:
        r["band"] = bands[r["url"]]
    return rows


# ---------------------------------------------------------------- tests and effect sizes

def _ranks(xs: list[float]) -> tuple[list[float], list[int]]:
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    r, ties, i = [0.0] * len(xs), [], 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        for k in range(i, j + 1):
            r[order[k]] = (i + j) / 2 + 1
        if j > i:
            ties.append(j - i + 1)
        i = j + 1
    return r, ties


def dunn(groups: dict[str, list[float]]) -> list[dict]:
    """Dunn (1964) pairwise z on mean ranks with the tie correction; Holm-adjusted p (statsmodels)."""
    from scipy.stats import norm
    from statsmodels.stats.multitest import multipletests
    names = [g for g in groups if groups[g]]
    allv = [v for g in names for v in groups[g]]
    n = len(allv)
    r, ties = _ranks(allv)
    mean_rank, pos = {}, 0
    for g in names:
        mean_rank[g] = sum(r[pos:pos + len(groups[g])]) / len(groups[g])
        pos += len(groups[g])
    tie_term = sum(t ** 3 - t for t in ties) / (12 * (n - 1))
    out = []
    for a, b in itertools.combinations(names, 2):
        se = math.sqrt((n * (n + 1) / 12 - tie_term) * (1 / len(groups[a]) + 1 / len(groups[b])))
        z = (mean_rank[a] - mean_rank[b]) / se if se else 0.0
        out.append({"a": a, "b": b, "z": z, "p": float(2 * norm.sf(abs(z)))})
    if out:
        adj = multipletests([o["p"] for o in out], method="holm")[1]
        for o, p in zip(out, adj):
            o["p_holm"] = float(p)
    return out


def cliffs_delta(x: list[float], y: list[float]) -> float:
    gt = sum(1 for a in x for b in y if a > b)
    lt = sum(1 for a in x for b in y if a < b)
    return (gt - lt) / (len(x) * len(y))


def cliffs_ci(x: list[float], y: list[float], boot: int = 2000, seed: int = 20261206) -> list[float] | None:
    """95% BCa bootstrap CI (scipy.stats.bootstrap, independent resampling of the two groups)."""
    import numpy as np
    from scipy.stats import bootstrap
    if len(x) < 2 or len(y) < 2 or len(set(x) | set(y)) < 2:
        return None

    def stat(a, b, axis=-1):
        d = np.sign(a[..., :, None] - b[..., None, :])
        return d.mean(axis=(-2, -1))
    try:
        res = bootstrap((np.asarray(x, float), np.asarray(y, float)), stat, n_resamples=boot, method="BCa",
                        vectorized=True, random_state=np.random.default_rng(seed))
    except Exception:
        return None
    lo, hi = float(res.confidence_interval.low), float(res.confidence_interval.high)
    return None if math.isnan(lo) or math.isnan(hi) else [round(lo, 3), round(hi, 3)]


def kruskal(groups: dict[str, list[float]]) -> dict:
    from scipy.stats import kruskal as kw
    gs = [v for v in groups.values() if v]
    n = sum(len(v) for v in gs)
    if len(gs) < 2 or len({x for v in gs for x in v}) < 2:
        return {"H": None, "p": None, "epsilon2": None, "n": n}
    h, p = kw(*gs)
    return {"H": round(float(h), 3), "p": float(p), "epsilon2": round(float(h) / (n - 1), 3), "n": n}


def nb_glm(rows: list[dict], outcome: str) -> dict:
    """count ~ C(sector) + C(band), negative binomial with the dispersion estimated (statsmodels)."""
    import numpy as np
    import pandas as pd
    import statsmodels.formula.api as smf
    df = pd.DataFrame(rows)
    sectors = [s for s in SECTOR_ORDER if s in set(df["sector"])] + sorted(set(df["sector"]) - set(SECTOR_ORDER))
    df["sector"] = pd.Categorical(df["sector"], categories=sectors)
    bands = [b for b in BAND_ORDER if b in set(df["band"])]
    df["band"] = pd.Categorical(df["band"], categories=bands)  # reference: the most popular band present
    zero = [s for s in sectors if df.loc[df["sector"] == s, outcome].sum() == 0]
    if zero:
        return {"formula": f"{outcome} ~ C(sector) + C(band)",
                "error": f"not estimable: every {', '.join(zero)} site has 0, so a rate ratio against it is "
                         "unbounded; use the Kruskal-Wallis and Cliff's delta results"}
    zero_b = [b for b in bands if df.loc[df["band"] == b, outcome].sum() == 0]
    use_band = len(bands) > 1 and not zero_b
    formula = f"{outcome} ~ C(sector)" + (" + C(band)" if use_band else "")
    try:
        m = smf.negativebinomial(formula, df).fit(disp=False, maxiter=200)
    except Exception as e:  # e.g. perfect separation on tiny samples
        return {"formula": formula, "error": f"{type(e).__name__}: {e}"}
    ci = m.conf_int()
    terms = {}
    for name in m.params.index:
        if name in ("Intercept", "alpha"):
            continue
        terms[name] = {"irr": round(float(np.exp(m.params[name])), 3),
                       "ci95": [round(float(np.exp(ci.loc[name, 0])), 3), round(float(np.exp(ci.loc[name, 1])), 3)],
                       "p": float(m.pvalues[name])}
    out = {"formula": formula, "reference": sectors[0] + (f", {bands[0]}" if use_band else ""), "n": int(m.nobs),
           "alpha": round(float(m.params["alpha"]), 3), "converged": bool(m.mle_retvals.get("converged", True)),
           "terms": terms, "bands": {b: int(v) for b, v in df["band"].value_counts().items()}}
    if zero_b:
        out["note"] = f"popularity band left out: every {', '.join(zero_b)} site has 0"
    return out


def analyze(rows: list[dict], boot: int = 2000) -> dict:
    sectors = [s for s in SECTOR_ORDER if any(r["sector"] == s for r in rows)]
    sectors += sorted({r["sector"] for r in rows} - set(sectors))
    out = {"sites": len(rows), "sectors": {s: sum(r["sector"] == s for r in rows) for s in sectors}, "outcomes": {}}
    for key, label, is_count in OUTCOMES:
        groups = {s: [r[key] for r in rows if r["sector"] == s and r[key] is not None] for s in sectors}
        o = {"label": label, "median": {s: (_median(v) if v else None) for s, v in groups.items()},
             "kruskal_wallis": kruskal(groups), "pairs": []}
        for d in dunn(groups):
            d["cliffs_delta"] = round(cliffs_delta(groups[d["a"]], groups[d["b"]]), 3)
            d["cliffs_ci95"] = cliffs_ci(groups[d["a"]], groups[d["b"]], boot)
            d["z"] = round(d["z"], 3)
            o["pairs"].append(d)
        if is_count:
            o["nb_glm"] = nb_glm(rows, key)
        out["outcomes"][key] = o
    return out


def _median(v: list[float]) -> float:
    v = sorted(v)
    n = len(v)
    return v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2


def _p(p: float | None) -> str:
    return "-" if p is None else ("< 0.001" if p < 0.001 else f"{p:.3f}")


def report_md(rep: dict, name: str = "") -> str:
    L = [f"# Sector statistics{': ' + name if name else ''}", "",
         f"{rep['sites']} completed sites: " + ", ".join(f"{s} {n}" for s, n in rep["sectors"].items()) + ".", ""]
    for key, o in rep["outcomes"].items():
        kw = o["kruskal_wallis"]
        L += [f"## {o['label']}", "",
              "Medians: " + ", ".join(f"{s} {m:g}" for s, m in o["median"].items() if m is not None) + ".", "",
              f"Kruskal-Wallis H = {kw['H']}, p = {_p(kw['p'])}, epsilon-squared = {kw['epsilon2']} (n = {kw['n']}).", ""]
        if o["pairs"]:
            L += ["| Pair | Cliff's delta | 95% CI (BCa) | Dunn z | p (Holm) |", "|---|---|---|---|---|"]
            for d in o["pairs"]:
                ci = "-" if not d["cliffs_ci95"] else f"{d['cliffs_ci95'][0]} to {d['cliffs_ci95'][1]}"
                L.append(f"| {d['a']} vs {d['b']} | {d['cliffs_delta']} | {ci} | {d['z']} | {_p(d.get('p_holm'))} |")
            L.append("")
        g = o.get("nb_glm")
        if g and "terms" in g:
            L += [f"Negative-binomial GLM `{g['formula']}` (reference: {g['reference']}; n = {g['n']}; "
                  f"dispersion alpha = {g['alpha']}{'' if g['converged'] else '; did not converge'}"
                  f"{'; ' + g['note'] if g.get('note') else ''}):", "",
                  "| Term | Rate ratio | 95% CI | p |", "|---|---|---|---|"]
            for t, v in g["terms"].items():
                L.append(f"| {t} | {v['irr']} | {v['ci95'][0]} to {v['ci95'][1]} | {_p(v['p'])} |")
            L.append("")
        elif g:
            L += [f"Negative-binomial GLM `{g['formula']}`: {g['error']}", ""]
    return "\n".join(L)


def main(args) -> None:
    from ..config import settings
    from ..storage import Store
    run = Path(args.run)
    rows = load(run, Store(settings.data_dir), Path(args.list) if args.list else None)
    rep = analyze(rows, boot=args.boot)
    (run / "sector_stats.json").write_text(json.dumps(rep, indent=2, default=str), encoding="utf-8")
    md = report_md(rep, run.name)
    (run / "sector_stats.md").write_text(md, encoding="utf-8")
    print(md)
    print(f"saved {run / 'sector_stats.json'}, .md")
