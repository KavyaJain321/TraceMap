"""Expert validation of the scorecard: 30 sites rated by 3 team members without seeing any score.

    python -m tracemap score experts sample --run var/pilot/<run> --raters A B C
        data/labels/score/sites.csv           the 30 sites (6 per sector, spread over low/middle/high
                                              draft scores), with scan ids; raters do not open this file
        data/labels/score/rater_<name>.csv    one sheet per rater, sites in a different random order each

    Each rater opens every case file (the app shows no score) and fills, from the evidence only:
        privacy_risk   1-7  how much the site exposes visitors' data to other companies
        security_risk  1-7  how exposed the site's own pages are to script attacks

    python -m tracemap score experts agree
        Krippendorff's alpha (interval, also ordinal) among raters, per question; pass bar 0.667.
        Kendall's tau-b between the draft privacy/security score and the mean rating (one-sided p).
        Writes data/labels/score/validation.json. The total is shown in the app only when both
        alphas reach 0.667 and both taus are positive with p < 0.05.

The points tables are not changed after seeing the ratings: a failed validation is reported as is.
"""

from __future__ import annotations

import csv
import json
import random
import time
from collections import defaultdict
from pathlib import Path

from ..config import REPO_ROOT
from ..contracts import ScanResult
from ..measure.pilot import read_rows
from .scorecard import VALIDATION_FILE, evaluate, features

OUT = REPO_ROOT / "data" / "labels" / "score"
SEED = 20261206
QUESTIONS = ("privacy_risk", "security_risk")
PASS_ALPHA = 0.667


# ---------------------------------------------------------------- Krippendorff's alpha

def krippendorff_alpha(units: list[list[float | None]], level: str = "interval") -> float | None:
    """Krippendorff (2011), 'Computing Krippendorff's alpha-reliability'. units[u] = the values the raters
    gave unit u (None = not rated). Units with fewer than 2 values are not pairable and are skipped."""
    units = [[v for v in u if v is not None] for u in units]
    units = [u for u in units if len(u) >= 2]
    values = sorted({v for u in units for v in u})
    if len(values) < 2:
        return None
    ix = {v: i for i, v in enumerate(values)}
    k = len(values)
    o = [[0.0] * k for _ in range(k)]
    for u in units:
        m = len(u)
        for i, a in enumerate(u):
            for j, b in enumerate(u):
                if i != j:
                    o[ix[a]][ix[b]] += 1 / (m - 1)
    nc = [sum(row) for row in o]
    n = sum(nc)

    def d2(c: int, e: int) -> float:
        if level == "nominal":
            return 0.0 if c == e else 1.0
        if level == "interval":
            return (values[c] - values[e]) ** 2
        if level == "ordinal":
            lo, hi = min(c, e), max(c, e)
            return (sum(nc[lo:hi + 1]) - (nc[c] + nc[e]) / 2) ** 2
        raise ValueError(level)

    do = sum(o[c][e] * d2(c, e) for c in range(k) for e in range(k))
    de = sum(nc[c] * nc[e] * d2(c, e) for c in range(k) for e in range(k)) / (n - 1)
    return None if de == 0 else 1 - do / de


# ---------------------------------------------------------------- sample and sheets

def _done_scans(run_dir: Path, store) -> list[dict]:
    out = []
    for r in read_rows(run_dir / "results.csv"):
        if r.get("status") != "done" or r.get("blocked") == "True":
            continue
        res = store.load_doc(r["scan_id"], "result", ScanResult)
        if res is not None and res.status == "done":
            out.append({"url": r["url"], "sector": r.get("sector", ""), "scan_id": r["scan_id"],
                        "total": evaluate(features(res))["total"]})
    return out


def pick(scans: list[dict], per_sector: int = 6, seed: int = SEED) -> list[dict]:
    """per_sector sites from each sector, spread evenly over the low/middle/high thirds of the draft total
    (so raters see the whole range), chosen at random within each third."""
    rng = random.Random(seed)
    by = defaultdict(list)
    for s in scans:
        by[s["sector"]].append(s)
    chosen = []
    for sec in sorted(by):
        ss = sorted(by[sec], key=lambda s: (s["total"], s["url"]))
        thirds = [ss[i * len(ss) // 3:(i + 1) * len(ss) // 3] for i in range(3)]
        take = [per_sector // 3 + (1 if i < per_sector % 3 else 0) for i in range(3)]
        got = []
        for t, n in zip(thirds, take):
            got += rng.sample(t, min(n, len(t)))
        rest = [s for s in ss if s not in got]
        got += rng.sample(rest, min(per_sector - len(got), len(rest)))
        chosen += got
    return chosen


def write_sheets(chosen: list[dict], raters: list[str], out: Path = OUT, app: str = "http://127.0.0.1:8000",
                 seed: int = SEED) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "sites.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["site_id", "url", "sector", "scan_id"])
        for i, s in enumerate(chosen, 1):
            w.writerow([f"S{i:02d}", s["url"], s["sector"], s["scan_id"]])
    paths = []
    for name in raters:
        order = list(enumerate(chosen, 1))
        random.Random(f"{seed}-{name}").shuffle(order)
        p = out / f"rater_{name}.csv"
        with open(p, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["site_id", "url", "case_file", *QUESTIONS, "notes"])
            for i, s in order:
                w.writerow([f"S{i:02d}", s["url"], f"{app}/#/scan/{s['scan_id']}", "", "", ""])
        paths.append(p)
    return paths


# ---------------------------------------------------------------- agreement and validation

def read_ratings(out: Path = OUT) -> dict[str, dict[str, dict[str, float]]]:
    """{rater: {site_id: {question: value}}}; blank cells are left out; values must be 1-7."""
    got = {}
    for p in sorted(out.glob("rater_*.csv")):
        name = p.stem[len("rater_"):]
        got[name] = {}
        with open(p, encoding="utf-8") as f:
            for r in csv.DictReader(f):
                for q in QUESTIONS:
                    v = (r.get(q) or "").strip()
                    if not v:
                        continue
                    x = float(v)
                    if not 1 <= x <= 7:
                        raise ValueError(f"{p.name} {r['site_id']} {q}: {v} is not 1-7")
                    got[name].setdefault(r["site_id"], {})[q] = x
    return got


def kendall(x: list[float], y: list[float]) -> tuple[float | None, float | None]:
    """Kendall's tau-b and its one-sided p-value (H1: tau > 0)."""
    from scipy.stats import kendalltau
    if len(x) < 3:
        return None, None
    t = kendalltau(x, y, variant="b", alternative="greater")
    return (None, None) if t.statistic != t.statistic else (float(t.statistic), float(t.pvalue))


def agree(store, out: Path = OUT, validation_file: Path = VALIDATION_FILE, note: str | None = None) -> dict:
    sites = {}
    with open(out / "sites.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            sites[r["site_id"]] = r
    ratings = {k: v for k, v in read_ratings(out).items() if v}  # sheets left blank do not count as raters
    raters = sorted(ratings)
    report = {"raters": raters, "sites": len(sites), "checked_at": time.strftime("%Y-%m-%d"), "questions": {}}
    score_key = {"privacy_risk": "privacy", "security_risk": "security"}
    for q in QUESTIONS:
        units = [[ratings[r].get(sid, {}).get(q) for r in raters] for sid in sites]
        alpha_i = krippendorff_alpha(units, "interval")
        alpha_o = krippendorff_alpha(units, "ordinal")
        xs, ys = [], []
        for sid, s in sites.items():
            vals = [ratings[r][sid][q] for r in raters if q in ratings[r].get(sid, {})]
            res = store.load_doc(s["scan_id"], "result", ScanResult)
            if len(vals) < 2 or res is None:
                continue
            sc = evaluate(features(res))[score_key[q]]
            if sc is not None:
                xs.append(sc)
                ys.append(sum(vals) / len(vals))
        tau, p = kendall(xs, ys)
        report["questions"][q] = {
            "alpha_interval": None if alpha_i is None else round(alpha_i, 3),
            "alpha_ordinal": None if alpha_o is None else round(alpha_o, 3),
            "rated_sites": sum(sum(v is not None for v in u) >= 2 for u in units),
            "tau_b_vs_score": None if tau is None else round(tau, 3), "p_one_sided": None if p is None else float(f"{p:.3g}"),
            "sites_compared": len(xs)}
    qs = report["questions"].values()
    report["passed"] = len(raters) >= 3 and all(
        v["alpha_interval"] is not None and v["alpha_interval"] >= PASS_ALPHA and v["tau_b_vs_score"] is not None
        and v["tau_b_vs_score"] > 0 and v["p_one_sided"] is not None and v["p_one_sided"] < 0.05  # p can round to 0.0
        for v in qs)
    if note:
        report["note"] = note
    report["rule"] = (f"at least 3 raters; Krippendorff's alpha (interval) >= {PASS_ALPHA} for both questions; "
                      "Kendall's tau-b between score and mean rating > 0 with one-sided p < 0.05 for both")
    validation_file.parent.mkdir(parents=True, exist_ok=True)
    validation_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def report_md(rep: dict) -> str:
    lines = [f"# Scorecard validation ({rep['checked_at']})", "",
             f"Raters: {', '.join(rep['raters'])}. Sites: {rep['sites']}.", "",
             "| Question | Rated by 2+ | Krippendorff's alpha (interval) | (ordinal) | Kendall's tau-b vs score | p (one-sided) |",
             "|---|---|---|---|---|---|"]
    for q, v in rep["questions"].items():
        lines.append(f"| {q} | {v['rated_sites']} | {v['alpha_interval']} | {v['alpha_ordinal']} | "
                     f"{v['tau_b_vs_score']} | {v['p_one_sided']} |")
    lines += ["", f"**{'Passed' if rep['passed'] else 'Not passed'}** ({rep['rule']})."]
    if rep.get("note"):
        lines += ["", f"Note: {rep['note']}"]
    return "\n".join(lines) + "\n"
