"""Uncertainty and sensitivity analysis of the scorecard (OECD/JRC composite-indicator handbook style).

The scorecard rests on choices that could reasonably have been made differently. Each one is a factor:

    w_tracking, w_id_flow, w_leakage, w_supply_chain   subscore weights, each 0.5-1.5 x nominal
    threshold_scale                                    count thresholds above 1 scaled 0.75-1.25
    id_min_conf                                        confidence a shared-ID link needs, 0.3-0.7 (nominal 0.5)
    aggregation                                        power mean exponent p = 2^u, u in -1..1: p = 1 is the
                                                       arithmetic mean (nominal); p = 0.5 lets a high subscore
                                                       offset a low one less; p = 2 leans towards the worst one.
                                                       (A geometric mean was tried and dropped: one subscore of 0,
                                                       common for ID sharing, pulls the whole score to 0.)

Per site: the 5th-95th percentile of each score over random draws of all factors ("62 [55-68]").
Per run: Sobol indices (SALib, Saltelli sampling) of the mean absolute rank shift against the nominal
ranking, i.e. which choice moves the site ranking most (first-order S1 and total ST), and each site's
90% rank range.
"""

from __future__ import annotations

import random

from .scorecard import NOMINAL, Settings, evaluate

PROBLEM = {
    "num_vars": 7,
    "names": ["w_tracking", "w_id_flow", "w_leakage", "w_supply_chain", "threshold_scale", "id_min_conf",
              "aggregation"],
    "bounds": [[0.5, 1.5]] * 4 + [[0.75, 1.25], [0.3, 0.7], [-1.0, 1.0]],
}
OUTPUTS = ("privacy", "security", "total")


def settings_from(x) -> Settings:
    return Settings(weights=(float(x[0]), float(x[1]), float(x[2]), float(x[3])), threshold_scale=float(x[4]),
                    id_min_conf=float(x[5]), power=2.0 ** float(x[6]))


def _pct(xs: list[float], q: float) -> float:
    xs = sorted(xs)
    k = (len(xs) - 1) * q
    lo = int(k)
    return xs[lo] + (xs[min(lo + 1, len(xs) - 1)] - xs[lo]) * (k - lo)


def interval(f: dict, draws: int = 500, seed: int = 20261206, q: tuple[float, float] = (0.05, 0.95)) -> dict:
    """5th-95th percentile of privacy, security and total for one site under random factor draws."""
    rng = random.Random(seed)
    vals: dict[str, list[float]] = {k: [] for k in OUTPUTS}
    for _ in range(draws):
        x = [rng.uniform(a, b) for a, b in PROBLEM["bounds"]]
        out = evaluate(f, settings_from(x))
        for k in OUTPUTS:
            if out[k] is not None:
                vals[k].append(out[k])
    return {k: ((_pct(v, q[0]), _pct(v, q[1])) if v else (None, None)) for k, v in vals.items()}


def _ranks(xs: list[float]) -> list[float]:
    """Rank 1 = highest risk; ties share the average rank."""
    order = sorted(range(len(xs)), key=lambda i: -xs[i])
    r = [0.0] * len(xs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        for k in range(i, j + 1):
            r[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return r


def run_sensitivity(feats: list[dict], n: int = 256, output: str = "total", seed: int = 20261206) -> dict:
    """Sobol indices of the mean absolute rank shift, plus each site's 90% score and rank range."""
    import numpy as np
    from SALib.analyze import sobol as sobol_analyze
    from SALib.sample import sobol as sobol_sample

    nominal = [evaluate(f, NOMINAL)[output] for f in feats]
    keep = [i for i, v in enumerate(nominal) if v is not None]
    feats = [feats[i] for i in keep]
    nominal = [nominal[i] for i in keep]
    if len(feats) < 3:
        return {"sites": len(feats), "error": "need at least 3 scored sites"}
    r0 = _ranks(nominal)
    X = sobol_sample.sample(PROBLEM, n, calc_second_order=False, seed=seed)
    Y = np.empty(len(X))
    scores = np.empty((len(X), len(feats)))
    ranks = np.empty((len(X), len(feats)))
    for j, x in enumerate(X):
        st = settings_from(x)
        s = [evaluate(f, st)[output] for f in feats]
        r = _ranks(s)
        scores[j], ranks[j] = s, r
        Y[j] = sum(abs(a - b) for a, b in zip(r, r0)) / len(r)
    Si = sobol_analyze.analyze(PROBLEM, Y, calc_second_order=False, seed=seed)
    idx = {name: {"S1": round(float(Si["S1"][i]), 3), "S1_conf": round(float(Si["S1_conf"][i]), 3),
                  "ST": round(float(Si["ST"][i]), 3), "ST_conf": round(float(Si["ST_conf"][i]), 3)}
           for i, name in enumerate(PROBLEM["names"])}
    sites = []
    for i, f in enumerate(feats):
        sites.append({"index": keep[i], "nominal": round(nominal[i], 1), "rank": r0[i],
                      "score_90": [round(float(np.percentile(scores[:, i], 5)), 1),
                                   round(float(np.percentile(scores[:, i], 95)), 1)],
                      "rank_90": [float(np.percentile(ranks[:, i], 5)), float(np.percentile(ranks[:, i], 95))]})
    return {"output": output, "sites": len(feats), "samples": len(X),
            "mean_rank_shift": {"mean": round(float(Y.mean()), 2), "p95": round(float(np.percentile(Y, 95)), 2)},
            "sobol": idx, "per_site": sites}
