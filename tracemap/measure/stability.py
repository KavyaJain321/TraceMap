"""Repeat-scan stability: do two or more runs over the same sites measure the same thing?

    python -m tracemap stability RUN_A RUN_B [RUN_C ...] [--out DIR] [--boot 1000]

RUN is a folder under var/pilot (or a path). Only sites completed (and not bot-blocked) in every run
are compared. Reported, all in pure Python:

- Jaccard overlap per site of third-party domains, tracking domains and cross-company ID links
  (shared_id edges with confidence >= 0.5), averaged over run pairs; median, IQR and mean over sites.
- ICC(2,1) (two-way random effects, absolute agreement, single run; Shrout & Fleiss 1979) for the
  tracker and third-party counts, with a percentile bootstrap 95% CI over sites.
- Kendall's W (with tie correction) for how the runs rank sites by tracker count.
- Fleiss' kappa and raw agreement for every dashboard issue (sites where the check ran in all runs).
- Per run: wall-clock time while scans were running (idle pauses over 2 min left out), summed scan time and
  the effective speed-up (summed / wall).

The 200-site x 3 repeat subset of the study uses this; so does the check that parallel workers
measure the same as one-at-a-time scanning.
"""

from __future__ import annotations

import json
import math
import random
import statistics
from collections import Counter
from itertools import combinations
from pathlib import Path

from ..contracts import ScanResult
from ..score.scorecard import evaluate, features as score_features
from .pilot import read_rows
from .report import ISSUES, SECTOR_ORDER, site_issues

# ------------------------------------------------------------------ statistics


def icc_2_1(data: list[list[float]]) -> float | None:
    """ICC(2,1): rows = sites, columns = runs. None if undefined (fewer than 2 sites or no variance)."""
    n = len(data)
    k = len(data[0]) if n else 0
    if n < 2 or k < 2:
        return None
    grand = sum(map(sum, data)) / (n * k)
    rows = [sum(r) / k for r in data]
    cols = [sum(data[i][j] for i in range(n)) / n for j in range(k)]
    ssr = k * sum((m - grand) ** 2 for m in rows)
    ssc = n * sum((m - grand) ** 2 for m in cols)
    sst = sum((x - grand) ** 2 for r in data for x in r)
    sse = sst - ssr - ssc
    msr, msc, mse = ssr / (n - 1), ssc / (k - 1), sse / ((n - 1) * (k - 1))
    den = msr + (k - 1) * mse + k * (msc - mse) / n
    return None if den <= 0 else (msr - mse) / den


def fleiss_kappa(counts: list[list[int]]) -> float | None:
    """counts[i][j] = raters (runs) putting subject i in category j; every row sums to the same n."""
    if not counts:
        return None
    n = sum(counts[0])
    big_n = len(counts)
    if n < 2:
        return None
    p_j = [sum(r[j] for r in counts) / (big_n * n) for j in range(len(counts[0]))]
    p_i = [(sum(c * c for c in r) - n) / (n * (n - 1)) for r in counts]
    p_bar, p_e = statistics.fmean(p_i), sum(p * p for p in p_j)
    return None if p_e >= 1 else (p_bar - p_e) / (1 - p_e)


def _ranks(xs: list[float]) -> tuple[list[float], int]:
    """Average ranks (1-based) and the tie term sum(t^3 - t)."""
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    ranks = [0.0] * len(xs)
    ties = 0
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        for t in range(i, j + 1):
            ranks[order[t]] = (i + j) / 2 + 1
        size = j - i + 1
        ties += size ** 3 - size
        i = j + 1
    return ranks, ties


def kendall_w(data: list[list[float]]) -> float | None:
    """Kendall's coefficient of concordance; rows = sites (ranked), columns = runs (raters)."""
    n = len(data)
    m = len(data[0]) if n else 0
    if n < 2 or m < 2:
        return None
    ranked = [_ranks([data[i][j] for i in range(n)]) for j in range(m)]
    totals = [sum(ranked[j][0][i] for j in range(m)) for i in range(n)]
    mean = statistics.fmean(totals)
    s = sum((r - mean) ** 2 for r in totals)
    den = m * m * (n ** 3 - n) - m * sum(t for _, t in ranked)
    return None if den <= 0 else 12 * s / den


def jaccard(a: set, b: set) -> float:
    return 1.0 if not a and not b else len(a & b) / len(a | b)


def bootstrap_ci(rows: list, stat, boot: int = 1000, seed: int = 20261206) -> list[float] | None:
    """Percentile 95% CI of stat(rows) over resampled rows (sites)."""
    if len(rows) < 3 or boot <= 0:
        return None
    rng = random.Random(seed)
    vals = []
    for _ in range(boot):
        v = stat([rows[rng.randrange(len(rows))] for _ in rows])
        if v is not None and not math.isnan(v):
            vals.append(v)
    if len(vals) < boot * 0.5:
        return None
    vals.sort()
    return [round(vals[int(0.025 * (len(vals) - 1))], 3), round(vals[int(0.975 * (len(vals) - 1))], 3)]


def _summary(xs: list[float]) -> dict:
    if not xs:
        return {"n": 0}
    q = statistics.quantiles(xs, n=4) if len(xs) > 1 else [xs[0]] * 3
    return {"n": len(xs), "median": round(statistics.median(xs), 3), "iqr": [round(q[0], 3), round(q[2], 3)],
            "mean": round(statistics.fmean(xs), 3), "share_identical": round(sum(x == 1.0 for x in xs) / len(xs), 3)}


# ------------------------------------------------------------------ per-site features


def features(res: ScanResult) -> dict:
    own = {p.domain for p in res.parties if p.first_party or p.same_owner_as_site}
    third = {p.domain for p in res.parties if p.domain not in own}
    return {
        "third_parties": third,
        "trackers": {p.domain for p in res.parties if p.is_tracker and p.domain not in own},
        "id_links": {frozenset((e.a, e.b)) for e in res.graph.edges
                     if e.kind == "shared_id" and e.confidence >= 0.5 and not e.same_entity},
        "n_trackers": res.summary.trackers, "n_third": res.summary.third_parties,
        "issues": site_issues(res),
        **{f"score_{k}": v for k, v in evaluate(score_features(res)).items() if k in ("privacy", "security", "total")},
    }


def busy_seconds(times: list[tuple[float, float]], gap: float = 120.0) -> float | None:
    """Wall-clock time during which scans were running: intervals closer than `gap` seconds are merged, so
    the politeness delay counts, but an idle pause (e.g. before a later --retry-errors pass) does not."""
    if not times:
        return None
    total, (start, end) = 0.0, sorted(times)[0]
    for s, e in sorted(times)[1:]:
        if s > end + gap:
            total, start = total + end - start, s
        end = max(end, e)
    return total + end - start


def load_run(run_dir: Path, store) -> dict:
    rows = read_rows(run_dir / "results.csv")
    sites, times = {}, []
    for r in rows:
        if r.get("status") != "done" or r.get("blocked") == "True" or not r.get("scan_id"):
            continue
        res = store.load_doc(r["scan_id"], "result", ScanResult)
        if res is None or res.status != "done":
            continue
        sites[r["url"]] = {"sector": r.get("sector", ""), "f": features(res)}
        if res.finished_at:
            times.append((res.created_at, res.finished_at))
    wall = busy_seconds(times)
    summed = sum(t[1] - t[0] for t in times)
    return {"name": run_dir.name, "rows": len(rows), "sites": sites,
            "completed": len(sites), "blocked": sum(r.get("blocked") == "True" for r in rows),
            "errors": sum(r.get("status") != "done" for r in rows),
            "median_seconds": round(statistics.median([t[1] - t[0] for t in times]), 1) if times else None,
            "wall_minutes": round(wall / 60, 1) if wall else None,
            "speedup": round(summed / wall, 2) if wall else None}


# ------------------------------------------------------------------ comparison


def compare(runs: list[dict], boot: int = 1000) -> dict:
    common = sorted(set.intersection(*(set(r["sites"]) for r in runs))) if runs else []
    k = len(runs)
    out: dict = {"runs": [{x: r[x] for x in ("name", "rows", "completed", "blocked", "errors", "median_seconds",
                                               "wall_minutes", "speedup")} for r in runs],
                 "common_sites": len(common)}
    if len(common) < 2 or k < 2:
        return out
    f = {u: [r["sites"][u]["f"] for r in runs] for u in common}
    pairs = list(combinations(range(k), 2))
    out["jaccard"] = {key: _summary([statistics.fmean(jaccard(f[u][a][key], f[u][b][key]) for a, b in pairs) for u in common])
                      for key in ("third_parties", "trackers", "id_links")}
    # sites with ID links in any run: how often the same links come back
    with_links = [u for u in common if any(x["id_links"] for x in f[u])]
    out["jaccard"]["id_links_sites_with_links"] = _summary(
        [statistics.fmean(jaccard(f[u][a]["id_links"], f[u][b]["id_links"]) for a, b in pairs) for u in with_links])
    for key, label in (("n_trackers", "trackers"), ("n_third", "third_parties"), ("score_privacy", "privacy_score"),
                       ("score_security", "security_score"), ("score_total", "total_score")):
        data = [[float(x[key]) for x in f[u]] for u in common if all(x.get(key) is not None for x in f[u])]
        if len(data) < 2:
            continue
        out[f"icc_{label}"] = {"icc_2_1": None if (v := icc_2_1(data)) is None else round(v, 3),
                               "ci95": bootstrap_ci(data, icc_2_1, boot)}
        out[f"kendall_w_{label}"] = None if (w := kendall_w(data)) is None else round(w, 3)
        out[f"mean_by_run_{label}"] = [round(statistics.fmean(d[j] for d in data), 2) for j in range(k)]
    issues = {}
    for i in ISSUES:
        vals = [[x["issues"].get(i["key"]) for x in f[u]] for u in common]
        vals = [v for v in vals if all(b is not None for b in v)]
        if not vals:
            continue
        counts = [[sum(bool(b) for b in v), sum(not b for b in v)] for v in vals]
        kap = fleiss_kappa(counts)
        issues[i["key"]] = {"label": i["label"], "sites": len(vals),
                            "prevalence_by_run": [sum(bool(v[j]) for v in vals) for j in range(k)],
                            "all_runs_agree": round(sum(len(set(v)) == 1 for v in vals) / len(vals), 3),
                            "fleiss_kappa": None if kap is None else round(kap, 3)}
    out["issues"] = issues
    sectors = sorted({runs[0]["sites"][u]["sector"] for u in common},
                     key=lambda s: SECTOR_ORDER.index(s) if s in SECTOR_ORDER else 99)
    out["sector_median_trackers"] = {s: [statistics.median(f[u][j]["n_trackers"] for u in common
                                                           if runs[0]["sites"][u]["sector"] == s) for j in range(k)]
                                     for s in sectors}
    # the sites whose tracker sets moved most: what to look at first
    out["least_stable"] = sorted(({"url": u, "jaccard_trackers": round(statistics.fmean(
        jaccard(f[u][a]["trackers"], f[u][b]["trackers"]) for a, b in pairs), 3),
        "trackers": [x["n_trackers"] for x in f[u]]} for u in common), key=lambda d: d["jaccard_trackers"])[:8]
    gained = Counter()
    lost = Counter()
    for u in common:
        a, b = f[u][0]["trackers"], f[u][-1]["trackers"]
        gained.update(b - a)
        lost.update(a - b)
    out["tracker_churn_first_vs_last"] = {"only_in_last": gained.most_common(8), "only_in_first": lost.most_common(8)}
    return out


def report_md(c: dict) -> str:
    names = [r["name"] for r in c["runs"]]
    lines = [f"# Repeat-scan stability: {' vs '.join(names)}", "",
             "| Run | Rows | Completed | Blocked | Errors | Median s/site | Wall time | Effective speed-up |",
             "|---|---|---|---|---|---|---|---|"]
    for r in c["runs"]:
        wall = f"{r['wall_minutes']} min" if r["wall_minutes"] is not None else "-"
        lines.append(f"| {r['name']} | {r['rows']} | {r['completed']} | {r['blocked']} | {r['errors']} | "
                     f"{r['median_seconds']} | {wall} | {r['speedup']}x |")
    lines += ["", f"Sites completed in every run: {c['common_sites']}."]
    if "jaccard" not in c:
        return "\n".join(lines) + "\n"
    j = c["jaccard"]
    lines += ["", "**Same companies seen?** Jaccard overlap per site (1 = identical sets), averaged over run pairs:", "",
              "| Set | Sites | Median | IQR | Mean | Identical |", "|---|---|---|---|---|---|"]
    for key, label in (("third_parties", "Third-party domains"), ("trackers", "Tracking domains"),
                       ("id_links", "Cross-company ID links (all sites)"),
                       ("id_links_sites_with_links", "Cross-company ID links (sites with any)")):
        s = j[key]
        if s["n"]:
            lines.append(f"| {label} | {s['n']} | {s['median']} | {s['iqr'][0]}-{s['iqr'][1]} | {s['mean']} | {s['share_identical']:.0%} |")
    lines += ["", "**Same numbers?**", ""]
    for label in ("trackers", "third_parties", "privacy_score", "security_score", "total_score"):
        if f"icc_{label}" not in c:
            continue
        icc = c[f"icc_{label}"]
        ci = f" (95% CI {icc['ci95'][0]}-{icc['ci95'][1]})" if icc["ci95"] else ""
        what = f"{label.replace('_', ' ').capitalize()} count" if not label.endswith("_score") else             f"{label.replace('_score', '').capitalize()} score (draft scorecard)"
        lines.append(f"- {what}: ICC(2,1) = {icc['icc_2_1']}{ci}; "
                     f"Kendall's W for the site ranking = {c[f'kendall_w_{label}']}; mean per run {c[f'mean_by_run_{label}']}.")
    lines += ["", "**Same verdicts?** Dashboard issues (sites where the check ran in every run):", "",
              "| Issue | Sites | Sites with it, per run | All runs agree | Fleiss' kappa |", "|---|---|---|---|---|"]
    for v in c["issues"].values():
        lines.append(f"| {v['label']} | {v['sites']} | {', '.join(map(str, v['prevalence_by_run']))} | "
                     f"{v['all_runs_agree']:.0%} | {v['fleiss_kappa'] if v['fleiss_kappa'] is not None else 'n/a (no variation)'} |")
    lines += ["", "Sector median tracking domains per run: " + "; ".join(
        f"{s} {', '.join(str(x) for x in v)}" for s, v in c["sector_median_trackers"].items()) + ".", "",
        "Least stable sites (tracking-domain overlap): " + "; ".join(
        f"{d['url']} {d['jaccard_trackers']} ({'/'.join(map(str, d['trackers']))})" for d in c["least_stable"]) + ".", "",
        "Tracking domains seen only in the last run: " + ", ".join(f"{d} ({n})" for d, n in c["tracker_churn_first_vs_last"]["only_in_last"])
        + "; only in the first: " + ", ".join(f"{d} ({n})" for d, n in c["tracker_churn_first_vs_last"]["only_in_first"]) + "."]
    return "\n".join(lines) + "\n"


def main(args) -> None:
    from ..config import settings
    from ..storage import Store

    store = Store(settings.data_dir)
    dirs = [Path(r) if Path(r).exists() else settings.data_dir / "pilot" / r for r in args.runs]
    for d in dirs:
        if not (d / "results.csv").exists():
            raise SystemExit(f"no results.csv in {d}")
    c = compare([load_run(d, store) for d in dirs], boot=args.boot)
    out = Path(args.out) if args.out else dirs[-1]
    stem = "stability_" + "_vs_".join(d.name for d in dirs)
    (out / f"{stem}.json").write_text(json.dumps(c, indent=1, default=list), encoding="utf-8")
    md = report_md(c)
    (out / f"{stem}.md").write_text(md, encoding="utf-8")
    print(md)
    print(f"saved {out / stem}.json, .md")
