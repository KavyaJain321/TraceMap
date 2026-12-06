"""Batch runner for the pilot and the full study.

    python -m tracemap pilot data/corpus/pilot_50.csv [--quick] [--no-leak] [--limit N]
                             [--workers 4] [--interleave] [--retry-errors] [--name RUN]

CSV columns: url, sector[, name]. With --workers N, N sites are scanned at once, each in its own
process with its own browser (the analysis is CPU-bound, so threads would slow each other down);
each worker waits --delay seconds after its site. Different workers never scan the same site.
Resumable: sites already in this run's results.csv are skipped (with --retry-errors, failed ones are
scanned again and the newest row wins). --interleave takes sites round-robin across sectors, so a
run that is stopped early is still balanced. Writes var/pilot/<run>/results.csv (one row per site),
progress.json (while running: done, total, ETA) and summary.json (per-sector stats, when finished).
"""

from __future__ import annotations

import asyncio
import csv
import json
import statistics
import time
from collections import defaultdict
from pathlib import Path

from concurrent.futures import FIRST_COMPLETED, Executor, Future, ProcessPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool
from typing import Callable

from ..config import settings
from ..detect.classify import default_classifier
from ..pipeline import run_scan
from ..storage import Store

FIELDS = ["url", "sector", "name", "scan_id", "status", "blocked", "pages", "requests", "third_parties", "trackers",
          "companies", "tracking_cookies", "leak_tested", "fields_filled", "leaks", "leak_recipients",
          "shared_id_edges", "risky_scripts", "consent_banner", "seconds", "error"]


def load_sites(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r.get("url") and not r["url"].startswith("#")]
    return rows


def summarize(rows: list[dict]) -> dict:
    by: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by[r["sector"]].append(r)
    out = {}
    for sector, rs in sorted(by.items()):
        ok = [r for r in rs if r["status"] == "done" and r["blocked"] != "True"]
        nums = lambda k: [float(r[k]) for r in ok if r[k] != ""]  # noqa: E731
        tested = [r for r in ok if r["leak_tested"] == "True" and int(r["fields_filled"] or 0) > 0]
        out[sector] = {
            "sites": len(rs), "completed": len(ok), "blocked": sum(r["blocked"] == "True" for r in rs),
            "errors": sum(r["status"] != "done" for r in rs),
            "median_trackers": statistics.median(nums("trackers")) if ok else None,
            "median_third_parties": statistics.median(nums("third_parties")) if ok else None,
            "forms_tested": len(tested),
            "sites_with_leak": sum(int(r["leaks"] or 0) > 0 for r in tested),
            "sites_with_shared_id": sum(int(r["shared_id_edges"] or 0) > 0 for r in ok),
            "banner_rate": round(sum(r["consent_banner"] == "True" for r in ok) / len(ok), 2) if ok else None,
            "median_seconds": statistics.median(nums("seconds")) if ok else None,
        }
    return out


def _row(site: dict, res, seconds: float) -> dict:
    s = res.summary
    return {"url": site["url"].strip(), "sector": site.get("sector", ""), "name": site.get("name", ""), "scan_id": res.scan_id,
            "status": res.status, "blocked": s.blocked, "pages": s.pages_visited, "requests": s.requests,
            "third_parties": s.third_parties, "trackers": s.trackers, "companies": s.companies,
            "tracking_cookies": s.tracking_cookies, "leak_tested": res.leaks.tested,
            "fields_filled": len(res.leaks.fields), "leaks": s.leaks, "leak_recipients": s.leak_recipients,
            "shared_id_edges": s.shared_id_edges, "risky_scripts": s.risky_scripts,
            "consent_banner": s.consent_banner, "seconds": round(seconds, 1), "error": res.error or ""}


def interleave(sites: list[dict]) -> list[dict]:
    """Round-robin across sectors, keeping each sector's own order: a run stopped early stays balanced."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for s in sites:
        groups[s.get("sector", "")].append(s)
    out, i = [], 0
    while len(out) < len(sites):
        for g in groups.values():
            if i < len(g):
                out.append(g[i])
        i += 1
    return out


def read_rows(path: Path) -> list[dict]:
    """results.csv rows, one per site: when a site was scanned again (--retry-errors), the newest row wins."""
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return list({r["url"]: r for r in csv.DictReader(f)}.values())


def _rewrite_deduped(path: Path) -> None:
    rows = read_rows(path)
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, restval="", extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    tmp.replace(path)


_CLASSIFIER = None


def scan_site(site: dict, mode: str, leak: bool, delay: float, data_dir: str) -> dict:
    """One site, in a worker process: its own browser, its own event loop. Returns the results.csv row."""
    global _CLASSIFIER
    if _CLASSIFIER is None:
        _CLASSIFIER = default_classifier()  # loaded once per worker process
    t0 = time.time()
    res = asyncio.run(run_scan(site["url"].strip(), Store(data_dir), mode=mode, leak_test=leak, classifier=_CLASSIFIER))
    row = _row(site, res, time.time() - t0)
    time.sleep(delay)  # politeness, per worker
    return row


def _fmt_eta(seconds: float) -> str:
    h, m = divmod(int(seconds // 60), 60)
    return f"{h} h {m:02d} min" if h else f"{m} min"


def run_parallel(sites: list[dict], run_dir: Path, mode: str, leak: bool, delay: float, workers: int,
                 retry_errors: bool = False, data_dir: Path | None = None,
                 executor_factory: Callable[[int], Executor] | None = None,
                 scan_fn: Callable[..., dict] = scan_site, log: Callable[[str], None] = print) -> list[dict]:
    """Scan `sites` with `workers` processes. Rows are written by this process only, as scans finish."""
    data_dir = data_dir or settings.data_dir
    out_csv = run_dir / "results.csv"
    done = {r["url"]: r for r in read_rows(out_csv)}
    retry = {u for u, r in done.items() if r.get("status") != "done"} if retry_errors else set()
    todo = [s for s in sites if s["url"].strip() not in done or s["url"].strip() in retry]
    total, start = len(sites), time.time()
    factory = executor_factory or (lambda n: ProcessPoolExecutor(max_workers=n))
    new_file = not out_csv.exists()
    finished_now: list[float] = []

    def progress(note: str = "") -> None:
        n_done = sum(1 for s in sites if s["url"].strip() in done and s["url"].strip() not in retry)
        per = statistics.fmean(finished_now) if finished_now else None
        left = total - n_done
        eta = per * left / workers if per else None
        (run_dir / "progress.json").write_text(json.dumps({
            "done": n_done, "total": total, "workers": workers, "started": start, "updated": time.time(),
            "seconds_per_site": round(per, 1) if per else None, "eta_seconds": round(eta) if eta is not None else None,
            "note": note}), encoding="utf-8")

    log(f"{len(todo)} to scan ({len(sites) - len(todo)} already done), {workers} workers")
    progress()
    with open(out_csv, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            w.writeheader()
        queue = list(todo)
        pool = factory(workers)
        running: dict[Future, dict] = {}
        try:
            while queue or running:
                while queue and len(running) < workers:  # submit only as workers free up: Ctrl+C loses at most `workers` sites
                    site = queue.pop(0)
                    running[pool.submit(scan_fn, site, mode, leak, delay, str(data_dir))] = site
                finished, _ = wait(running, return_when=FIRST_COMPLETED)
                broken = False
                for fut in finished:
                    site = running.pop(fut)
                    try:
                        row = fut.result()
                    except BrokenProcessPool:
                        broken = True
                        row = {"url": site["url"].strip(), "sector": site.get("sector", ""), "name": site.get("name", ""),
                               "status": "error", "error": "worker process crashed"}
                    except Exception as e:  # a failure outside run_scan's own error handling
                        row = {"url": site["url"].strip(), "sector": site.get("sector", ""), "name": site.get("name", ""),
                               "status": "error", "error": f"worker: {type(e).__name__}: {e}"}
                    row = {k: row.get(k, "") for k in FIELDS}
                    w.writerow(row)
                    f.flush()
                    done[row["url"]] = {k: str(v) for k, v in row.items()}
                    retry.discard(row["url"])
                    if row.get("seconds") not in ("", None):
                        finished_now.append(float(row["seconds"]) + delay)
                    progress()
                    p = json.loads((run_dir / "progress.json").read_text(encoding="utf-8"))
                    eta = f", ETA {_fmt_eta(p['eta_seconds'])}" if p["eta_seconds"] is not None else ""
                    log(f"[{p['done']}/{total}] {row['sector']:12} {row['url']} -> {row['status']}"
                        f"{' BLOCKED' if str(row.get('blocked')) == 'True' else ''} ({row.get('seconds') or '-'}s){eta}")
                if broken:  # a crashed worker breaks the whole pool: put back what was running and start a new pool
                    queue = list(running.values()) + queue
                    running.clear()
                    pool.shutdown(wait=False, cancel_futures=True)
                    pool = factory(workers)
                    log("a worker process crashed; restarted the pool")
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
    _rewrite_deduped(out_csv)
    progress("finished")
    return read_rows(out_csv)


async def run(sites: list[dict], run_dir: Path, mode: str, leak: bool, delay: float) -> list[dict]:
    store = Store(settings.data_dir)
    classifier = default_classifier()
    out_csv = run_dir / "results.csv"
    done: dict[str, dict] = {}
    if out_csv.exists():
        with open(out_csv, encoding="utf-8") as f:
            done = {r["url"]: r for r in csv.DictReader(f)}
    new_file = not out_csv.exists()
    with open(out_csv, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            w.writeheader()
        for i, site in enumerate(sites, 1):
            url = site["url"].strip()
            if url in done:
                continue
            print(f"[{i}/{len(sites)}] {site.get('sector', '?'):12} {url}", flush=True)
            t0 = time.time()
            res = await run_scan(url, store, mode=mode, leak_test=leak, classifier=classifier)
            row = _row(site, res, time.time() - t0)
            s = res.summary
            w.writerow(row)
            f.flush()
            done[url] = {k: str(v) for k, v in row.items()}
            print(f"      -> {res.status}{' BLOCKED' if s.blocked else ''}: {s.trackers} trackers, "
                  f"{s.leaks} leaks, {s.shared_id_edges} ID links ({row['seconds']}s)", flush=True)
            await asyncio.sleep(delay)
    return list(done.values())


def main(args) -> None:
    sites = load_sites(args.csv)
    if args.limit:
        sites = sites[: args.limit]
    run_dir = settings.data_dir / "pilot" / (getattr(args, "name", None) or Path(args.csv).stem)
    run_dir.mkdir(parents=True, exist_ok=True)
    if getattr(args, "interleave", False):
        sites = interleave(sites)
    workers = max(1, getattr(args, "workers", 1) or 1)
    print(f"Run: {len(sites)} sites -> {run_dir} ({workers} worker{'s' if workers > 1 else ''})")
    mode, leak = "quick" if args.quick else "full", not args.no_leak
    if workers > 1 or getattr(args, "retry_errors", False):
        rows = run_parallel(sites, run_dir, mode, leak, args.delay, workers, retry_errors=getattr(args, "retry_errors", False))
    else:
        rows = asyncio.run(run(sites, run_dir, mode, leak, args.delay))
    summary = summarize(rows)
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
