"""TraceMap command line.

    python -m tracemap scan <url> [--quick] [--no-leak] [--consent optOut]
    python -m tracemap serve [--port 8000]
    python -m tracemap lists fetch
    python -m tracemap pilot data/corpus/pilot_50.csv
    python -m tracemap edges sheet|agree|train
    python -m tracemap graph [--jackknife]
    python -m tracemap evidence <scan_id> | --verify <zip>
    python -m tracemap stability RUN_A RUN_B [RUN_C]
    python -m tracemap score run|experts|leakmodel
    python -m tracemap stats --run RUN
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from .config import settings


def _scan(args) -> None:
    from .pipeline import run_scan
    from .storage import Store

    store = Store(settings.data_dir)
    phones = [p.strip() for p in args.phone.split(",")] if args.phone else None

    def progress(ev: dict) -> None:
        print(f"  [{ev.get('stage')}] {ev.get('message')}")

    res = asyncio.run(run_scan(args.url, store, mode="quick" if args.quick else "full", leak_test=not args.no_leak,
                               consent_mode=args.consent, device=args.device, phones=phones, progress=progress))
    print(f"\n{res.status.upper()}  {res.url}  scan_id={res.scan_id}")
    s = res.summary
    print(f"  third parties={s.third_parties} trackers={s.trackers} companies={s.companies} "
          f"leaks={s.leaks} to {s.leak_recipients} recipients, shared-ID links={s.shared_id_edges}, "
          f"risky scripts={s.risky_scripts}, banner={'yes' if s.consent_banner else 'no'}")
    for f in res.findings:
        print(f"  - [{f.severity}] {f.title}")
    print(f"\nSaved under {settings.data_dir / 'scans' / res.scan_id}")


def _analyze(args) -> None:
    from .pipeline import reanalyze
    from .storage import Store

    store = Store(settings.data_dir)
    ids = args.scan_ids or [r["scan_id"] for r in store.list_scans(10_000) if r["status"] == "done"]
    for sid in ids:
        try:
            res = reanalyze(store, sid)
        except FileNotFoundError as e:
            print(f"  skip {sid}: {e}")
            continue
        s = res.summary
        print(f"  {sid} {res.site}: trackers={s.trackers} leaks={s.leaks} id-links={s.shared_id_edges} findings={len(res.findings)}")


def _serve(args) -> None:
    import uvicorn

    from .api.app import create_app

    if args.allow_local:
        settings.allow_local_targets = True
        print("Local targets allowed (testbed mode). Do not expose this server to a network.")
    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")


def main() -> None:
    sys.stdout.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="python -m tracemap")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="full scan of one URL")
    s.add_argument("url")
    s.add_argument("--quick", action="store_true", help="one profile, 2 subpages (fast, ID edges unconfirmed)")
    s.add_argument("--no-leak", action="store_true", help="skip the form leak test")
    s.add_argument("--consent", choices=["none", "optIn", "optOut"], default="none")
    s.add_argument("--device", choices=["mobile", "desktop"], default="mobile")
    s.add_argument("--phone", help="team-owned 10-digit number(s) for phone canaries (default: env TRACEMAP_CANARY_PHONES)")
    s.set_defaults(fn=_scan)

    a = sub.add_parser("analyze", help="re-run detection/graph/findings on saved scans (no browser)")
    a.add_argument("scan_ids", nargs="*", help="default: all stored scans")
    a.set_defaults(fn=_analyze)

    v = sub.add_parser("serve", help="run the API + web UI")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8000)
    v.add_argument("--allow-local", action="store_true", help="allow scanning *.localhost (for the testbed demo)")
    v.set_defaults(fn=_serve)

    lst = sub.add_parser("lists", help="fetch/show tracker lists")
    lst.add_argument("command", choices=["fetch", "show"])
    lst.set_defaults(fn=lambda a: (sys.argv.__setitem__(slice(1, None), [a.command]),
                                   __import__("tracemap.detect.lists", fromlist=["main"]).main()))

    p = sub.add_parser("pilot", help="run a batch of scans from a CSV (url,sector)")
    p.add_argument("csv")
    p.add_argument("--quick", action="store_true")
    p.add_argument("--no-leak", action="store_true")
    p.add_argument("--limit", type=int)
    p.add_argument("--delay", type=float, default=5.0, help="seconds between sites (politeness)")
    p.add_argument("--name", help="run folder name under var/pilot (default: the CSV file name)")
    p.add_argument("--workers", type=int, default=1, help="sites scanned at once, each in its own process and browser (study: 4)")
    p.add_argument("--interleave", action="store_true", help="take sites round-robin across sectors")
    p.add_argument("--retry-errors", action="store_true", help="scan again the sites that failed in this run")
    p.set_defaults(fn=lambda a: __import__("tracemap.measure.pilot", fromlist=["main"]).main(a))

    c = sub.add_parser("corpus", help="build the study corpus from the CrUX India list")
    c.add_argument("command", choices=["fetch", "build", "agree", "subset"],
                   help="subset: draw the repeat-scan stability sites from study_1500.csv")
    c.add_argument("--per-sector", type=int, default=400, help="candidates drawn per sector (build)")
    c.add_argument("--n", type=int, default=200, help="sites in the stability subset (subset)")
    c.set_defaults(fn=lambda a: __import__("tracemap.measure.corpus", fromlist=["main"]).main(a))

    sec = sub.add_parser("security", help="JavaScript library / CVE check data and reports")
    sec.add_argument("command", choices=["fetch", "report", "export", "validate"],
                     help="export/validate: compare the library check with the official retire.js tool")
    sec.add_argument("--run", default="var/pilot/pilot_50", help="pilot/study run folder")
    sec.add_argument("--retire-json", help="retire.js JSON output (validate)")
    sec.set_defaults(fn=lambda a: __import__("tracemap.security.report", fromlist=["main"]).main(a))

    d = sub.add_parser("diff", help="script/header changes between two scans of one site (PCI DSS 6.4.3/11.6.1)")
    d.add_argument("scan_a", help="scan id or scan folder")
    d.add_argument("scan_b", help="scan id or scan folder")
    d.add_argument("--json", help="also write the diff as JSON to this file")
    d.add_argument("--fail-on-alert", action="store_true", help="exit with code 2 if there are alerts (for scheduled monitoring)")
    d.set_defaults(fn=lambda a: __import__("tracemap.security.diff", fromlist=["main"]).main(a))

    e = sub.add_parser("edges", help="hand labels for ID-sharing edges and the edge-confidence model")
    e.add_argument("command", choices=["sheet", "agree", "train"],
                   help="sheet: sample candidates into two coder sheets; agree: Cohen's kappa + adjudication; train: model")
    e.add_argument("--run", default="var/pilot/pilot_50_full", help="pilot/study run folder (sheet)")
    e.add_argument("--n", type=int, default=300, help="candidates to sample (sheet)")
    e.add_argument("--out", default="data/labels/edges")
    e.add_argument("--l2", type=float, default=1.0, help="L2 penalty (train)")
    e.set_defaults(fn=lambda a: __import__("tracemap.measure.edge_labels", fromlist=["main"]).main(a))

    st = sub.add_parser("stability", help="repeat-scan stability between runs over the same sites (ICC, Kendall's W, Fleiss' kappa, Jaccard)")
    st.add_argument("runs", nargs="+", help="two or more run folders (names under var/pilot, or paths)")
    st.add_argument("--out", help="folder for the report (default: the last run's folder)")
    st.add_argument("--boot", type=int, default=1000, help="bootstrap resamples for the ICC confidence intervals")
    st.set_defaults(fn=lambda a: __import__("tracemap.measure.stability", fromlist=["main"]).main(a))

    ev = sub.add_parser("evidence", help="evidence bundle for one scan: BagIt zip with HAR, screenshots, JSON, SHA-256 manifest")
    ev.add_argument("scan_id", nargs="?", help="scan id")
    ev.add_argument("--out", help="folder to write the zip to (default: current folder)")
    ev.add_argument("--verify", metavar="ZIP", help="check an existing bundle instead")
    ev.set_defaults(fn=lambda a: __import__("tracemap.evidence", fromlist=["main"]).main(a))

    gr = sub.add_parser("graph", help="corpus-level ID-sharing graph: communities, null models, NMI vs ownership")
    gr.add_argument("--run", default="var/pilot/pilot_50_full", help="pilot/study run folder")
    gr.add_argument("--min-conf", type=float, default=0.5, help="minimum shared_id edge confidence")
    gr.add_argument("--seeds", type=int, default=100, help="community-detection runs")
    gr.add_argument("--nulls", type=int, default=100, help="degree-preserving rewired graphs")
    gr.add_argument("--cross-owner-only", action="store_true", help="leave out links inside one company")
    gr.add_argument("--jackknife", action="store_true", help="leave-one-site-out sensitivity check (slower)")
    gr.set_defaults(fn=lambda a: __import__("tracemap.collusion.corpus_graph", fromlist=["main"]).main(a))

    sc = sub.add_parser("score", help="scorecard (draft until expert-validated), sensitivity analysis, expert ratings, leak-risk model")
    sc.add_argument("command", choices=["run", "experts", "leakmodel"],
                    help="run: scores + Sobol sensitivity for a run; experts: rating sheets / agreement; leakmodel: EBM")
    sc.add_argument("step", nargs="?", choices=["sample", "agree"], help="experts only: sample sheets or check agreement")
    sc.add_argument("--run", default="var/pilot/pilot_50_full", help="run folder or name under var/pilot (run, experts sample)")
    sc.add_argument("--runs", nargs="+", default=["pilot_50_full"], help="runs with form tests (leakmodel)")
    sc.add_argument("--raters", nargs="+", default=["A", "B", "C"], help="rater names for the sheets (experts sample)")
    sc.add_argument("--app", default="http://127.0.0.1:8000", help="app address for the case-file links (experts sample)")
    sc.add_argument("--n", type=int, default=256, help="Sobol base sample size (run)")
    sc.add_argument("--note", help="experts agree: who rated, shown next to the score (e.g. AI rater agents, provisional)")
    sc.set_defaults(fn=lambda a: __import__("tracemap.score.cli", fromlist=["main"]).main(a))

    ss = sub.add_parser("stats", help="sector statistics: Kruskal-Wallis, Dunn (Holm), Cliff's delta, negative-binomial GLM")
    ss.add_argument("--run", default="var/pilot/pilot_50_full", help="run folder")
    ss.add_argument("--list", help="site list with a band column (default: CrUX ranks)")
    ss.add_argument("--boot", type=int, default=2000, help="bootstrap resamples for the Cliff's delta CIs")
    ss.set_defaults(fn=lambda a: __import__("tracemap.measure.sector_stats", fromlist=["main"]).main(a))

    args = ap.parse_args()
    if getattr(args, "command", None) == "experts" and not args.step:
        ap.error("score experts needs a step: sample or agree")
    args.fn(args)


if __name__ == "__main__":
    main()
