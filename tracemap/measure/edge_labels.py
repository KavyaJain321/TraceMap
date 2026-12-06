"""Hand labels for ID-sharing edges, and the edge-confidence model trained on them (PANEL_REVIEW B6).

    python -m tracemap edges sheet --run var/pilot/pilot_50_full   # ~300 candidates -> two coder sheets
    python -m tracemap edges agree                                  # after both coders: kappa + adjudication list
    python -m tracemap edges train                                  # after adjudication: model + evaluation

Files (data/labels/edges/):
  edge_candidates.jsonl   every sampled candidate with its hidden features, stratum and sampling weight
  sheet_coder1.csv        the sheet for coder 1 (own random order)
  sheet_coder2.csv        the same rows for coder 2 (another random order)
  adjudication.csv        written by "agree": rows where the coders differ, to be settled together
  labels_final.csv        written by "agree": agreed rows + settled rows (candidate_id,label)
  edge_model_report.json / .md / reliability.svg   written by "train"

The sheets show the evidence (value, where each party held it, how it travelled, example requests) but
never TraceMap's own verdict (the A/B/A2 outcome or confidence), so the labels are independent of the
rule they are used to test. Coding rules: docs/edge_labelling.md.
"""

from __future__ import annotations

import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from ..collusion.candidates import EdgeCandidate, candidates, features
from ..collusion.edge_model import MODEL_PATH, cross_validate, fit
from ..config import REPO_ROOT
from ..contracts import CrawlRecord, ScanResult
from ..util.domains import etld1
from .corpus import cohen_kappa

OUT = REPO_ROOT / "data" / "labels" / "edges"
SEED = 20261206
SENT = {"redirect", "url_param", "path", "post_body"}
SHEET_COLS = ["candidate_id", "site", "party_a", "owner_a", "party_b", "owner_b", "value", "where_at_a", "where_at_b",
              "how_sent", "pages_seen", "example_requests", "label", "reason", "notes"]
LABELS = {"yes", "no", "unsure"}
_WHERE = {"q": "URL parameter", "path": "URL path segment", "c": "cookie sent", "p": "POST field", "jar": "cookie stored",
          "local": "localStorage", "session": "sessionStorage"}
_HOW = {"redirect": "in a redirect URL", "url_param": "in a URL parameter", "path": "in a URL path", "post_body": "in a POST body",
        "cookie": "in a Cookie header", "cookie_jar": "stored as a cookie", "storage": "stored in web storage"}


# ------------------------------------------------------------------------------------ candidates

def stratum(c: EdgeCandidate) -> str:
    status = "rejected" if c.status.startswith("rejected") else c.status
    return f"{status}/{'sent' if SENT & set(c.channels) else 'stored'}"


def _site_of(rec: CrawlRecord, res: ScanResult | None) -> str:
    landing = next((v.pages[0].final_url for v in rec.visits if v.pages and v.pages[0].final_url), None)
    return etld1(landing or rec.input_url) or (res.site if res else "") or rec.site


def collect(run: Path, store) -> list[EdgeCandidate]:
    """All candidates from the finished scans of a pilot/study run (results.csv)."""
    out = []
    with (run / "results.csv").open(encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r.get("status") == "done" and r.get("scan_id")]
    for r in rows:
        rec = store.load_doc(r["scan_id"], "crawl", CrawlRecord)
        res = store.load_doc(r["scan_id"], "result", ScanResult)
        if rec is None or res is None:
            continue
        rec.site = _site_of(rec, res)
        out += candidates(rec, res.parties, r["scan_id"])
    return out


def allocate(sizes: dict[str, int], n: int) -> dict[str, int]:
    """Equal share per stratum; strata with fewer candidates give their unused share to the others."""
    alloc = {k: 0 for k in sizes}
    left = n
    open_ = sorted(k for k, s in sizes.items() if s > 0)
    while left > 0 and open_:
        share = max(1, left // len(open_))
        for k in list(open_):
            take = min(share, sizes[k] - alloc[k], left)
            alloc[k] += take
            left -= take
            if alloc[k] >= sizes[k]:
                open_.remove(k)
            if left == 0:
                break
    return alloc


def sample(cands: list[EdgeCandidate], n: int = 300, seed: int = SEED, per_value: int = 2) -> list[dict]:
    """Stratified sample (A/B/A2 outcome x sent/stored). At most `per_value` party pairs per value
    per site, and sites taken in turn within a stratum, so a few busy sites cannot fill the sheet.
    Returns [{"candidate": EdgeCandidate, "stratum": s, "weight": population/sampled}]."""
    rng = random.Random(seed)
    population = Counter(stratum(c) for c in cands)
    pool = sorted(cands, key=lambda c: c.candidate_id)
    rng.shuffle(pool)
    kept, per = [], Counter()
    for c in pool:
        if per[(c.site, c.value)] < per_value:
            per[(c.site, c.value)] += 1
            kept.append(c)
    by_stratum: dict[str, list[EdgeCandidate]] = defaultdict(list)
    for c in kept:
        by_stratum[stratum(c)].append(c)
    alloc = allocate({k: len(v) for k, v in by_stratum.items()}, n)
    out = []
    for s in sorted(by_stratum):
        by_site: dict[str, list[EdgeCandidate]] = defaultdict(list)
        for c in by_stratum[s]:
            by_site[c.site].append(c)
        sites = sorted(by_site)
        rng.shuffle(sites)
        picked: list[EdgeCandidate] = []
        while len(picked) < alloc[s]:
            for site in sites:
                if by_site[site] and len(picked) < alloc[s]:
                    picked.append(by_site[site].pop())
        w = population[s] / len(picked) if picked else 0.0
        out += [{"candidate": c, "stratum": s, "weight": round(w, 4)} for c in picked]
    return out


# ------------------------------------------------------------------------------------ sheets

def _where(slots: list[str]) -> str:
    out = []
    for s in slots:
        kind, _, key = (s.split("|", 1)[1] if "|" in s else s).partition(":")
        out.append(f"{_WHERE.get(kind, kind)} {key}".strip())
    return "; ".join(out)


def sheet_row(c: EdgeCandidate) -> dict:
    return {"candidate_id": c.candidate_id, "site": c.site, "party_a": c.a, "owner_a": c.owner_a or "",
            "party_b": c.b, "owner_b": c.owner_b or "", "value": c.value, "where_at_a": _where(c.slots_a),
            "where_at_b": _where(c.slots_b), "how_sent": "; ".join(_HOW.get(x, x) for x in c.channels),
            "pages_seen": c.pages, "example_requests": " | ".join(c.example_urls), "label": "", "reason": "", "notes": ""}


def write_sheets(picked: list[dict], out: Path = OUT, seed: int = SEED) -> None:
    out.mkdir(parents=True, exist_ok=True)
    with (out / "edge_candidates.jsonl").open("w", encoding="utf-8") as f:
        for p in picked:
            c = p["candidate"]
            f.write(json.dumps({**c.model_dump(), "stratum": p["stratum"], "weight": p["weight"],
                                "features": features(c)}) + "\n")
    rows = [sheet_row(p["candidate"]) for p in picked]
    for i, name in ((1, "sheet_coder1.csv"), (2, "sheet_coder2.csv")):
        order = rows[:]
        random.Random(seed + i).shuffle(order)
        with (out / name).open("w", encoding="utf-8-sig", newline="") as f:  # BOM: opens cleanly in Excel
            w = csv.DictWriter(f, SHEET_COLS)
            w.writeheader()
            w.writerows(order)


# ------------------------------------------------------------------------------------ agreement

def _read_labels(path: Path) -> dict[str, dict]:
    with path.open(encoding="utf-8-sig") as f:
        return {r["candidate_id"]: r for r in csv.DictReader(f)}


def _norm(x: str) -> str:
    x = (x or "").strip().lower()
    return {"y": "yes", "n": "no", "u": "unsure", "?": "unsure"}.get(x, x)


def agreement(l1: dict[str, dict], l2: dict[str, dict]) -> dict:
    ids = sorted(k for k in set(l1) & set(l2) if _norm(l1[k]["label"]) in LABELS and _norm(l2[k]["label"]) in LABELS)
    a = [_norm(l1[k]["label"]) for k in ids]
    b = [_norm(l2[k]["label"]) for k in ids]
    both = [(x, y) for x, y in zip(a, b) if "unsure" not in (x, y)]
    return {
        "labelled_by_both": len(ids),
        "agree": sum(x == y for x, y in zip(a, b)),
        "kappa_3way": round(cohen_kappa(a, b), 3) if ids else None,
        "kappa_yes_no": round(cohen_kappa([x for x, _ in both], [y for _, y in both]), 3) if both else None,
        "yes_no_pairs": len(both),
        "confusion": {f"{x}/{y}": n for (x, y), n in sorted(Counter(zip(a, b)).items())},
        "ids": ids, "a": a, "b": b,
    }


def agree(out: Path = OUT) -> dict:
    l1, l2 = _read_labels(out / "sheet_coder1.csv"), _read_labels(out / "sheet_coder2.csv")
    ag = agreement(l1, l2)
    settled = {}
    adj = out / "adjudication.csv"
    if adj.exists():  # keep decisions already written into an earlier adjudication file
        settled = {k: _norm(r.get("final_label", "")) for k, r in _read_labels(adj).items() if _norm(r.get("final_label", "")) in LABELS}
    final, disputes = {}, []
    for k, x, y in zip(ag["ids"], ag["a"], ag["b"]):
        if x == y:
            final[k] = x
        elif k in settled:
            final[k] = settled[k]
        else:
            disputes.append({**{c: l1[k][c] for c in SHEET_COLS if c not in ("label", "reason", "notes")},
                             "coder1": x, "coder1_reason": l1[k].get("reason", ""), "coder2": y,
                             "coder2_reason": l2[k].get("reason", ""), "final_label": ""})
    if disputes or not adj.exists():
        with adj.open("w", encoding="utf-8-sig", newline="") as f:
            cols = [c for c in SHEET_COLS if c not in ("label", "reason", "notes")] + \
                   ["coder1", "coder1_reason", "coder2", "coder2_reason", "final_label"]
            w = csv.DictWriter(f, cols)
            w.writeheader()
            w.writerows(disputes)
    with (out / "labels_final.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["candidate_id", "label"])
        w.writerows(sorted(final.items()))
    ag.update({"final": len(final), "open_disputes": len(disputes)})
    return ag


# ------------------------------------------------------------------------------------ training

def load_training(out: Path = OUT) -> tuple[list[dict], list[int], list[str], list[float], list[float], list[str]]:
    """(features, y, site, baseline confidence, sampling weight, candidate ids); 'unsure' rows are left out."""
    with (out / "labels_final.csv").open(encoding="utf-8") as f:
        labels = {r["candidate_id"]: r["label"] for r in csv.DictReader(f)}
    rows, y, groups, base, wts, ids = [], [], [], [], [], []
    with (out / "edge_candidates.jsonl").open(encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            lab = labels.get(d["candidate_id"])
            if lab not in ("yes", "no"):
                continue
            rows.append(d["features"])
            y.append(int(lab == "yes"))
            groups.append(d["site"])
            base.append(d["heuristic_confidence"])
            wts.append(d.get("weight", 1.0))
            ids.append(d["candidate_id"])
    return rows, y, groups, base, wts, ids


def reliability_svg(curves: dict[str, list[dict]], path: Path) -> None:
    """Reliability diagram: mean predicted confidence vs observed share of 'yes' per bin (dot size = rows)."""
    W, H, P = 420, 420, 50
    sx = lambda v: P + v * (W - 2 * P)  # noqa: E731
    sy = lambda v: H - P - v * (H - 2 * P)  # noqa: E731
    colours = ["#1f6feb", "#d1242f"]
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="sans-serif" font-size="12">',
             f'<rect width="{W}" height="{H}" fill="white"/>',
             f'<line x1="{sx(0)}" y1="{sy(0)}" x2="{sx(1)}" y2="{sy(1)}" stroke="#999" stroke-dasharray="4 4"/>',
             f'<line x1="{sx(0)}" y1="{sy(0)}" x2="{sx(1)}" y2="{sy(0)}" stroke="#333"/>',
             f'<line x1="{sx(0)}" y1="{sy(0)}" x2="{sx(0)}" y2="{sy(1)}" stroke="#333"/>']
    for t in (0, 0.25, 0.5, 0.75, 1):
        parts.append(f'<text x="{sx(t)}" y="{sy(0) + 16}" text-anchor="middle">{t}</text>')
        parts.append(f'<text x="{sx(0) - 8}" y="{sy(t) + 4}" text-anchor="end">{t}</text>')
    parts.append(f'<text x="{W / 2}" y="{H - 10}" text-anchor="middle">predicted confidence</text>')
    parts.append(f'<text x="14" y="{H / 2}" text-anchor="middle" transform="rotate(-90 14 {H / 2})">share labelled "yes"</text>')
    for i, (name, bins) in enumerate(curves.items()):
        col = colours[i % len(colours)]
        pts = " ".join(f"{sx(b['mean_predicted']):.1f},{sy(b['observed']):.1f}" for b in bins)
        if pts:
            parts.append(f'<polyline points="{pts}" fill="none" stroke="{col}" stroke-width="2"/>')
        for b in bins:
            r = 3 + min(9, b["n"] ** 0.5)
            parts.append(f'<circle cx="{sx(b["mean_predicted"]):.1f}" cy="{sy(b["observed"]):.1f}" r="{r:.1f}" '
                         f'fill="{col}" fill-opacity="0.5"/>')
        parts.append(f'<rect x="{P + 10}" y="{P + 4 + 18 * i}" width="12" height="12" fill="{col}"/>')
        parts.append(f'<text x="{P + 28}" y="{P + 14 + 18 * i}">{name}</text>')
    parts.append("</svg>")
    path.write_text("\n".join(parts), encoding="utf-8")


def train(out: Path = OUT, model_path: Path = MODEL_PATH, l2: float = 1.0, k: int = 5) -> dict:
    rows, y, groups, base, wts, _ = load_training(out)
    if len(set(y)) < 2:
        raise ValueError("need both 'yes' and 'no' labels to train")
    cv = cross_validate(rows, y, groups, base, k=k, l2=l2)
    model = fit(rows, y, l2=l2)
    model.meta.update({"trained_on": len(y), "sites": len(set(groups)), "cv": {kk: cv[kk] for kk in ("model", "baseline_heuristic")}})
    model.save(model_path)
    cv.pop("predictions")
    # population-weighted (undoing the stratified sampling): how often a shared-ID edge as the graph
    # currently draws it (A/B/A2 passed) is a real per-user ID
    shown = [(yi, wi) for yi, wi, b in zip(y, wts, base) if b > 0]
    cv["weighted_precision_of_current_edges"] = round(sum(yi * wi for yi, wi in shown) / sum(wi for _, wi in shown), 3) if shown else None
    cv["coefficients"] = sorted(({"feature": n, "weight": round(w, 3)} for n, w in zip(model.names, model.weights)),
                                key=lambda d: -abs(d["weight"]))
    cv["intercept"] = round(model.bias, 3)
    cv["l2"] = l2
    (out / "edge_model_report.json").write_text(json.dumps(cv, indent=1), encoding="utf-8")
    reliability_svg({"model (site-grouped CV)": cv["model"]["reliability"],
                     "current fixed rule": cv["baseline_heuristic"]["reliability"]}, out / "reliability.svg")
    (out / "edge_model_report.md").write_text(report_md(cv), encoding="utf-8")
    return cv


def report_md(cv: dict) -> str:
    m, b = cv["model"], cv["baseline_heuristic"]
    lines = [f"Labelled edges used: {cv['n']} ({cv['positives']} yes) from {cv['sites']} sites; "
             f"{cv['folds']}-fold cross-validation grouped by site.", "",
             "| | Brier (lower is better) | Log loss | AUC |", "|---|---|---|---|",
             f"| Logistic regression | {m['brier']} | {m['log_loss']} | {m['auc']} |",
             f"| Current fixed rule (0.8 / 0.45 / 0.3) | {b['brier']} | {b['log_loss']} | {b['auc']} |", "",
             f"Weighted share of current graph edges that are real per-user IDs: {cv.get('weighted_precision_of_current_edges')}",
             "", "Reliability (model): bin, rows, mean predicted, observed share yes", ""]
    lines += [f"- {r['bin']}: {r['n']}, {r['mean_predicted']}, {r['observed']}" for r in m["reliability"]]
    lines += ["", f"Coefficients (L2 = {cv['l2']}, intercept {cv['intercept']}):", ""]
    lines += [f"- {c['feature']}: {c['weight']}" for c in cv["coefficients"]]
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------------------ CLI

def main(args) -> None:
    from ..config import settings
    from ..storage import Store

    out = Path(args.out)
    if args.command == "sheet":
        cands = collect(Path(args.run), Store(settings.data_dir))
        picked = sample(cands, n=args.n)
        write_sheets(picked, out)
        pop = Counter(stratum(c) for c in cands)
        got = Counter(p["stratum"] for p in picked)
        print(f"{len(cands)} candidate edges from {len({c.site for c in cands})} sites; sampled {len(picked)} "
              f"from {len({p['candidate'].site for p in picked})} sites")
        for s in sorted(pop):
            print(f"  {s:24} {pop[s]:6} -> {got[s]}")
        print(f"sheets: {out / 'sheet_coder1.csv'} and {out / 'sheet_coder2.csv'} (rules: docs/edge_labelling.md)")
    elif args.command == "agree":
        ag = agree(out)
        print(f"labelled by both: {ag['labelled_by_both']}, agree {ag['agree']}; "
              f"kappa (yes/no/unsure) = {ag['kappa_3way']}, kappa (yes/no only, {ag['yes_no_pairs']} rows) = {ag['kappa_yes_no']}")
        print(f"confusion coder1/coder2: {ag['confusion']}")
        print(f"final labels: {ag['final']}; open disputes: {ag['open_disputes']} -> {out / 'adjudication.csv'} "
              "(fill final_label together, then run agree again)")
    else:
        cv = train(out, l2=args.l2)
        print(report_md(cv))
        print(f"model -> {MODEL_PATH}; report -> {out / 'edge_model_report.md'}, {out / 'reliability.svg'}")
