"""Leak-risk model: predicts canary-verified leakage from passive features (step 9, PANEL_REVIEW A3.1).

Why: the form test needs a form and ethics approval, so many sites will never have one. A model trained
on the sites that were tested gives the others an evidence-based estimate, and shows which passive
signals go with leakage.

    label     a typed canary (email/phone) reached another company before submit (LeakReport, verified)
    rows      one per site: scans where the form test ran and at least one field was filled
    features  passive only, from the normal visits: tracking domains, third parties, companies, tracking
              cookies, session recording, fingerprinting, cloaking, cross-company ID links, cookie banner,
              sector. Form-reading and key-reading flags are left out: they are only recorded during the
              form test, so untested sites would never have them.
    model     InterpretML Explainable Boosting Machine without interactions (an additive glass-box
              model: each feature's effect can be plotted and read)
    checks    site-grouped stratified 5-fold CV; AUC with a 95% bootstrap CI over sites; Brier score;
              reliability bins; baseline = the number of tracking domains on its own (pass bar: the EBM
              beats it, PANEL_REVIEW B6)

Not trained yet: real labels need the form test on real sites, which waits for ethics approval.
`python -m tracemap score leakmodel --run var/pilot/<run>` reports how many labelled sites there are.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from ..contracts import ScanResult
from ..measure.pilot import read_rows
from .scorecard import features as score_features

FEATURES = ["tracking_domains", "third_parties", "companies", "tracking_cookies", "session_replay",
            "fingerprinting", "cloaked", "id_links", "consent_banner", "sector"]
MIN_SITES, MIN_PER_CLASS = 40, 8


def row(res: ScanResult, sector: str = "") -> dict:
    f = score_features(res)
    s = res.summary
    return {"site": res.site, "tracking_domains": f["tracking_domains"], "third_parties": s.third_parties,
            "companies": s.companies, "tracking_cookies": s.tracking_cookies, "session_replay": f["session_replay"],
            "fingerprinting": f["fingerprinting"], "cloaked": f["cloaked"],
            "id_links": sum(1 for lk in f["id_links"] if lk[1] >= 0.5), "consent_banner": int(s.consent_banner),
            "sector": sector or "unknown", "label": f["leak_third_party"]}


def labelled_rows(run_dirs: list[Path], store) -> list[dict]:
    """One row per site (the newest tested scan wins) from the scans where the form test filled a field."""
    by_site = {}
    for d in run_dirs:
        for r in read_rows(d / "results.csv"):
            if r.get("status") != "done" or not r.get("scan_id"):
                continue
            res = store.load_doc(r["scan_id"], "result", ScanResult)
            if res is None or not (res.leaks.tested and res.leaks.fields):
                continue
            by_site[res.site] = (res.created_at, row(res, r.get("sector", "")))
    return [v[1] for v in sorted(by_site.values(), key=lambda v: v[0])]


def _auc(y: list[int], s: list[float]) -> float | None:
    from sklearn.metrics import roc_auc_score
    return float(roc_auc_score(y, s)) if 0 < sum(y) < len(y) else None


def _boot_auc(y, s, boot=1000, seed=20261206):
    rng = random.Random(seed)
    vals = []
    for _ in range(boot):
        ix = [rng.randrange(len(y)) for _ in y]
        a = _auc([y[i] for i in ix], [s[i] for i in ix])
        if a is not None:
            vals.append(a)
    vals.sort()
    return [round(vals[int(0.025 * len(vals))], 3), round(vals[int(0.975 * len(vals)) - 1], 3)] if vals else None


def reliability(y: list[int], p: list[float], bins: int = 5) -> list[dict]:
    out = []
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        ix = [i for i, v in enumerate(p) if lo <= v < hi or (b == bins - 1 and v == 1.0)]
        if ix:
            out.append({"bin": f"{lo:.1f}-{hi:.1f}", "n": len(ix), "mean_predicted": round(sum(p[i] for i in ix) / len(ix), 3),
                        "observed": round(sum(y[i] for i in ix) / len(ix), 3)})
    return out


def evaluate(rows: list[dict], folds: int = 5, seed: int = 20261206, ebm_params: dict | None = None) -> dict:
    """Out-of-fold predictions with site-grouped folds; compares the EBM with the tracker-count baseline."""
    y = [r["label"] for r in rows]
    n, pos = len(rows), sum(y)
    out = {"sites": n, "leaking_sites": pos, "not_leaking_sites": n - pos}
    if n < MIN_SITES or min(pos, n - pos) < MIN_PER_CLASS:
        out["status"] = (f"not enough labels: need {MIN_SITES} tested sites with at least {MIN_PER_CLASS} "
                         f"in each class (form tests on real sites wait for ethics approval)")
        return out
    import pandas as pd
    from interpret.glassbox import ExplainableBoostingClassifier
    from sklearn.metrics import brier_score_loss
    from sklearn.model_selection import StratifiedGroupKFold

    X = pd.DataFrame([{k: r[k] for k in FEATURES} for r in rows])
    X["sector"] = X["sector"].astype("category")
    groups = [r["site"] for r in rows]
    k = min(folds, pos, n - pos)
    oof = [0.0] * n
    for tr, te in StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=seed).split(X, y, groups):
        m = ExplainableBoostingClassifier(interactions=0, random_state=seed, **(ebm_params or {}))
        m.fit(X.iloc[tr], [y[i] for i in tr])
        for i, p in zip(te, m.predict_proba(X.iloc[te])[:, 1]):
            oof[i] = float(p)
    base = [r["tracking_domains"] for r in rows]
    final = ExplainableBoostingClassifier(interactions=0, random_state=seed, **(ebm_params or {})).fit(X, y)
    imp = dict(zip(final.term_names_, (float(v) for v in final.term_importances())))
    a_m, a_b = _auc(y, oof), _auc(y, base)
    out.update({
        "status": "trained", "folds": k,
        "ebm": {"auc": round(a_m, 3), "auc_ci95": _boot_auc(y, oof), "brier": round(float(brier_score_loss(y, oof)), 4),
                "reliability": reliability(y, oof)},
        "baseline_tracking_domains": {"auc": round(a_b, 3), "auc_ci95": _boot_auc(y, base)},
        "beats_baseline": a_m > a_b,
        "term_importance": dict(sorted(((k2, round(v, 4)) for k2, v in imp.items()), key=lambda kv: -kv[1])),
    })
    out["_model"] = final
    return out


def save(result: dict, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    model = result.pop("_model", None)
    if model is not None:
        import joblib
        joblib.dump(model, out_dir / "leak_risk_ebm.joblib")
    p = out_dir / "leak_risk.json"
    p.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return p
