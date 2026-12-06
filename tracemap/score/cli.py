"""`python -m tracemap score ...`: scorecard for a run, sensitivity analysis, expert validation, leak model."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from ..config import settings
from ..contracts import ScanResult
from ..measure.pilot import read_rows
from ..storage import Store
from .scorecard import ITEMS, LABELS, SUBSCORES, VERSION, evaluate, features, validation
from .sensitivity import PROBLEM, interval, run_sensitivity


def _run_dir(name: str) -> Path:
    p = Path(name)
    return p if p.exists() else settings.data_dir / "pilot" / name


def score_run(run: Path, store: Store, n: int = 256) -> dict:
    rows, feats = [], []
    for r in read_rows(run / "results.csv"):
        if r.get("status") != "done" or r.get("blocked") == "True" or not r.get("scan_id"):
            continue
        res = store.load_doc(r["scan_id"], "result", ScanResult)
        if res is None or res.status != "done":
            continue
        f = features(res)
        ev, iv = evaluate(f), interval(f)
        rows.append({"url": r["url"], "sector": r.get("sector", ""), "scan_id": r["scan_id"],
                     **{k: ev[k] for k in SUBSCORES}, "privacy": ev["privacy"], "security": ev["security"],
                     "total_draft": ev["total"], "total_90_low": iv["total"][0], "total_90_high": iv["total"][1]})
        feats.append(f)
    with open(run / "scores.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else ["url"])
        w.writeheader()
        for row in rows:
            w.writerow({k: (round(v, 1) if isinstance(v, float) else ("" if v is None else v)) for k, v in row.items()})
    sens = {o: run_sensitivity(feats, n=n, output=o) for o in ("total", "privacy")}
    for o, s in sens.items():
        for site in s.get("per_site", []):
            site["url"] = rows[site["index"]]["url"]
    out = {"version": VERSION, "sites": len(rows), "validated": bool(validation().get("passed")), "sensitivity": sens}
    (run / "sensitivity.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    md = report_md(run.name, rows, out)
    (run / "sensitivity.md").write_text(md, encoding="utf-8")
    return {"rows": rows, "report": out, "md": md}


def report_md(name: str, rows: list[dict], rep: dict) -> str:
    L = [f"# Scorecard and sensitivity analysis: {name}", "",
         f"Scorecard version {rep['version']}, {rep['sites']} sites. "
         + (("Passed the rating check: " + (validation().get("note") or "validated by expert ratings") + ".")
            if rep["validated"] else
            "**Draft: not yet validated by expert ratings**, so the app does not show the total."), "",
         "## Points tables", "", "| Subscore | Item | Points (value at least: points) |", "|---|---|---|"]
    for it in ITEMS:
        L.append(f"| {LABELS[it.subscore]} | {it.label} | " + ", ".join(f"{t:g}: {p}" for t, p in it.bins) + " |")
    for o in ("total", "privacy"):
        s = rep["sensitivity"][o]
        if "error" in s:
            L += ["", f"## Sensitivity of the {o} ranking", "", s["error"]]
            continue
        L += ["", f"## Sensitivity of the {o} ranking", "",
              f"{s['samples']} factor combinations (Saltelli/Sobol sampling). Mean absolute rank shift against the "
              f"nominal ranking: {s['mean_rank_shift']['mean']} places on average, {s['mean_rank_shift']['p95']} at the "
              f"95th percentile, out of {s['sites']} sites.", "",
              "| Factor | Range | First-order S1 | Total ST |", "|---|---|---|---|"]
        for nm, (a, b) in zip(PROBLEM["names"], PROBLEM["bounds"]):
            v = s["sobol"][nm]
            L.append(f"| {nm} | {a:g} to {b:g} | {v['S1']} ± {v['S1_conf']} | {v['ST']} ± {v['ST_conf']} |")
        L += ["", "| Site | Score | 90% range | Rank | 90% rank range |", "|---|---|---|---|---|"]
        for site in sorted(s["per_site"], key=lambda x: x["rank"]):
            L.append(f"| {site['url']} | {site['nominal']} | {site['score_90'][0]}-{site['score_90'][1]} | "
                     f"{site['rank']:g} | {site['rank_90'][0]:g}-{site['rank_90'][1]:g} |")
    return "\n".join(L) + "\n"


def main(args) -> None:
    store = Store(settings.data_dir)
    if args.command == "run":
        out = score_run(_run_dir(args.run), store, n=args.n)
        print(out["md"])
        print(f"saved {_run_dir(args.run) / 'scores.csv'}, sensitivity.json, sensitivity.md")
    elif args.command == "experts":
        from . import experts
        if args.step == "sample":
            chosen = experts.pick(experts._done_scans(_run_dir(args.run), store))
            for p in experts.write_sheets(chosen, args.raters, app=args.app):
                print(f"wrote {p}")
            print(f"wrote {experts.OUT / 'sites.csv'} ({len(chosen)} sites; raters must not open it)")
        else:
            rep = experts.agree(store, note=args.note)
            print(experts.report_md(rep))
            print(f"saved {experts.VALIDATION_FILE}")
    elif args.command == "leakmodel":
        from . import leak_model
        rows = leak_model.labelled_rows([_run_dir(r) for r in args.runs], store)
        res = leak_model.evaluate(rows)
        p = leak_model.save(res, settings.data_dir / "models")
        print(json.dumps(res, indent=2))
        print(f"saved {p}")
