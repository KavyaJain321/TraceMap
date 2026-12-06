"""Full scan: crawl -> detect -> leak test -> graph -> findings. One call, one ScanResult."""

from __future__ import annotations

import asyncio
import time
import traceback

from .collusion.graph import build_graph
from .config import CrawlConfig, opted_out, settings
from .contracts import CrawlRecord, LeakReport, ScanResult
from .crawl.crawler import Progress, crawl, emit, normalize_url
from .detect.behaviour import risky_scripts
from .detect.classify import Classifier, default_classifier
from .findings import build_findings
from .leak.tracer import match_leaks, run_leak_test
from .score.scorecard import risk_result
from .security import check_libraries, run_security_checks
from .storage import Store
from .util.domains import etld1, is_local_test_site


async def analyze(record: CrawlRecord, report: LeakReport, result: ScanResult, classifier: Classifier,
                  progress: Progress | None = None, store: Store | None = None) -> ScanResult:
    """Stages 2-5 on a stored CrawlRecord: pure function of its inputs, no browser needed."""
    parties = classifier.classify(record)
    scripts = risky_scripts(record)
    await emit(progress, "detect", f"{sum(p.is_tracker for p in parties)} trackers among "
                                   f"{sum(not p.first_party for p in parties)} third parties", pct=85)
    lvisit = record.visit("L")
    if lvisit is not None:
        cloaked = {e.split(" ")[1] for p in parties if p.cloaked for e in p.evidence if e.startswith("cname:")}
        report.leaks = match_leaks(lvisit, report, record.site, classifier, cloaked)
        n = sum(not e.first_party for e in report.leaks)
        await emit(progress, "leak", f"{n} leak event(s) to other companies found", pct=90, leaks=n)
    graph = build_graph(record, parties)
    await emit(progress, "graph", f"Identifier-flow graph: {len(graph.nodes)} nodes, "
                                  f"{sum(e.kind == 'shared_id' for e in graph.edges)} shared-ID links", pct=94)
    libraries = await asyncio.to_thread(check_libraries, record, store.get_blob if store else None, settings.vuln_lookups)
    nv = sum(bool(u.vulns) for u in libraries)
    await emit(progress, "security", f"{len(libraries)} JavaScript librar{'y' if len(libraries) == 1 else 'ies'} identified, "
                                     f"{nv} with published vulnerabilities", pct=96)
    security = await asyncio.to_thread(run_security_checks, record, parties, store.get_blob if store else None)
    weak = sum(c.status in ("fail", "warn") for c in security.headers)
    await emit(progress, "security", f"Security headers: {weak} weak or missing", pct=97)
    findings, summary = build_findings(record, parties, scripts, report, graph, libraries, security)
    a = record.visit("A") or (record.visits[0] if record.visits else None)
    result.site = record.site
    result.screenshot_sha256 = a.pages[0].screenshot_sha256 if a and a.pages else None
    result.parties, result.risky_scripts, result.leaks, result.graph = parties, scripts, report, graph
    result.libraries = libraries
    result.security = security
    result.findings, result.summary = findings, summary
    result.risk = risk_result(result)  # draft scorecard; `score` stays None until experts validate it
    return result


def reanalyze(store: Store, scan_id: str, classifier: Classifier | None = None) -> ScanResult:
    """Re-run detection/leak matching/graph/findings on a saved scan (after improving a detector)."""
    import asyncio

    record = store.load_doc(scan_id, "crawl", CrawlRecord)
    old = store.load_doc(scan_id, "result", ScanResult)
    if record is None or old is None:
        raise FileNotFoundError(f"scan {scan_id} has no stored crawl/result")
    # recompute the site with the current domain rules (e.g. after adding the bank.in suffix)
    landing = next((v.pages[0].final_url for v in record.visits if v.pages and v.pages[0].final_url), None)
    record.site = etld1(landing or record.input_url) or record.site
    report = old.leaks.model_copy(deep=True)
    asyncio.run(analyze(record, report, old, classifier or default_classifier(), store=store))
    store.save_doc(scan_id, "result", old)
    store.upsert_scan(scan_id, url=old.url, site=old.site, mode=old.mode, status=old.status,
                      created_at=old.created_at, finished_at=old.finished_at, summary=old.summary.model_dump())
    return old


async def run_scan(url: str, store: Store, *, mode: str = "full", leak_test: bool = True,
                   consent_mode: str = "none", device: str = "mobile", phones: list[str] | None = None,
                   email_domain: str | None = None, scan_id: str | None = None,
                   progress: Progress | None = None, classifier: Classifier | None = None,
                   config: CrawlConfig | None = None) -> ScanResult:
    url = normalize_url(url)
    scan_id = scan_id or store.new_scan_id()
    config = config or (CrawlConfig.quick() if mode == "quick" else CrawlConfig())
    config.consent_mode, config.device = consent_mode, device
    phones = settings.canary_phones if phones is None else phones
    email_domain = email_domain or settings.canary_email_domain
    ethics_note = None
    if leak_test and not is_local_test_site(url) and not settings.ethics_approval:
        leak_test = False
        ethics_note = ("Form test not run: on real websites it runs only after ethics approval "
                       "(set TRACEMAP_ETHICS_APPROVAL to the approval reference). It always runs on the local test sites.")
    result = ScanResult(scan_id=scan_id, url=url, site=etld1(url), mode=mode, created_at=time.time())
    store.upsert_scan(scan_id, url=url, site=result.site, mode=mode, status="running", created_at=result.created_at)

    async def prog(ev: dict) -> None:
        store.append_event(scan_id, ev)
        if progress:
            r = progress(ev)
            if hasattr(r, "__await__"):
                await r

    leak_holder: dict = {}

    async def leak_hook(pw, browser, record, urls):
        if not leak_test or record.status == "blocked" or not record.visits or not record.visits[0].pages \
                or record.visits[0].pages[0].status == "blocked":
            return
        await emit(prog, "leak", "Starting leak test with a fresh profile (forms are never submitted)")
        landing = record.visits[0].pages[0].final_url or url
        visit, report = await run_leak_test(pw, browser, record.site, landing, config, store, prog,
                                            email_domain, phones)
        record.visits.append(visit)
        leak_holder["report"] = report

    try:
        if opted_out(result.site):
            raise PermissionError(f"{result.site} asked not to be scanned (listed in data/corpus/optout.txt)")
        await emit(prog, "start", f"Scanning {url} ({mode} mode, {device}, consent={consent_mode})", pct=2)
        if ethics_note:
            await emit(prog, "leak", ethics_note)
        # Hard budget so one unresponsive site can never stall a batch run.
        budget = 240 + 120 * (len(config.profiles) - 1) + (150 if leak_test else 0)
        try:
            record = await asyncio.wait_for(
                crawl(url, config, store, prog, crawl_id=scan_id, after_profiles=leak_hook), budget)
        except asyncio.TimeoutError:
            raise TimeoutError(f"site did not finish within the {budget}s time budget (unresponsive page)")
        result.site = record.site
        store.save_doc(scan_id, "crawl", record)
        await emit(prog, "detect", "Classifying third parties", pct=80)
        report: LeakReport = leak_holder.get("report") or LeakReport(tested=False, notes=[ethics_note] if ethics_note else [])
        if leak_test and settings.ethics_approval and not is_local_test_site(url):
            report.notes.append(f"Form test run under ethics approval {settings.ethics_approval}.")
        await analyze(record, report, result, classifier or default_classifier(), prog, store=store)
        pages = [p for v in record.visits for p in v.pages]
        if pages and all(p.status == "error" for p in pages):
            # nothing loaded (expired certificate, DNS failure, refused connection): not a site with 0 trackers
            raise ConnectionError(f"page did not load: {pages[0].error or 'unknown error'}")
        result.status = "done"
    except Exception as e:  # keep the scan record, surface the error
        result.status, result.error = "error", f"{type(e).__name__}: {e}"
        store.append_event(scan_id, {"stage": "error", "message": result.error, "trace": traceback.format_exc()[-2000:],
                                     "t": time.time()})
    result.finished_at = time.time()
    store.save_doc(scan_id, "result", result)
    store.upsert_scan(scan_id, url=url, site=result.site, mode=mode, status=result.status, created_at=result.created_at,
                      finished_at=result.finished_at, summary=result.summary.model_dump())
    await emit(prog, "done" if result.status == "done" else "error",
               "Scan complete" if result.status == "done" else f"Scan failed: {result.error}", pct=100)
    return result
