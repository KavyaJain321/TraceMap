"""Pilot / study report: per-sector numbers, company prevalence, list-coverage gap.

Built from results.csv plus each scan's stored ScanResult, so it can be regenerated
at any time (also after `tracemap analyze` improves a detector).
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from pathlib import Path

from ..contracts import ScanResult
from ..storage import Store

SECTOR_ORDER = ["government", "banking", "health", "ecommerce", "edtech"]

# Sector dashboard: one column per issue, each cell = share of completed sites with the issue.
# group: privacy | security. "needs" names the condition under which the column is meaningful.
ISSUES = [
    {"key": "trackers", "group": "privacy", "label": "Trackers before any choice",
     "help": "At least one tracking domain loaded before the visitor made a cookie choice"},
    {"key": "session_replay", "group": "privacy", "label": "Session-recording tool",
     "help": "Loads a known session-recording service (capability, not proof of recording)"},
    {"key": "fingerprinting", "group": "privacy", "label": "Fingerprinting script",
     "help": "A third-party script read canvas, audio, WebGL, font or WebRTC details used to fingerprint devices"},
    {"key": "id_sharing", "group": "privacy", "label": "ID shared between companies",
     "help": "The same visitor identifier reached two different companies"},
    {"key": "leak", "group": "privacy", "label": "Form details sent before submit", "needs": "leak_test",
     "help": "Test email or phone typed into a form reached a third party before the form was submitted"},
    {"key": "vulnerable_library", "group": "security", "label": "Vulnerable JS library",
     "help": "Loads a JavaScript library version with a published CVE or GitHub advisory"},
    {"key": "kev", "group": "security", "label": "Known-exploited CVE",
     "help": "One of those vulnerabilities is on CISA's Known Exploited Vulnerabilities list"},
    {"key": "no_csp", "group": "security", "label": "No Content-Security-Policy",
     "help": "The landing page sends no enforced Content-Security-Policy"},
    {"key": "no_hsts", "group": "security", "label": "No HSTS",
     "help": "No Strict-Transport-Security header, so the first visit can be downgraded to HTTP"},
    {"key": "sri", "group": "security", "label": "Unchecked scripts on login/payment page",
     "help": "Third-party scripts without an integrity check on a page with a password or payment field"},
    {"key": "dangling", "group": "security", "label": "Script from a dead domain",
     "help": "A script or resource is requested from a domain that no longer resolves (could be re-registered)"},
]
_FP_FLAGS = {"canvas_fp", "audio_fp", "webgl_fp", "font_fp", "webrtc_ip"}


def site_issues(res: ScanResult) -> dict[str, bool | None]:
    """Which dashboard issues one scan shows; None = the check did not run on this scan."""
    s, sec = res.summary, res.security
    own = {p.domain for p in res.parties if p.first_party or p.same_owner_as_site}
    hdr = {h.check: h.status for h in sec.headers}
    return {
        "trackers": s.trackers > 0,
        "session_replay": any(p.category == "session_replay" and p.domain not in own for p in res.parties),
        "fingerprinting": any(_FP_FLAGS & set(r.flags) and r.domain not in own for r in res.risky_scripts),
        "id_sharing": s.shared_id_edges > 0,
        "vulnerable_library": s.vulnerable_libraries > 0,
        "kev": s.known_exploited > 0,
        "no_csp": hdr.get("csp") == "fail" if "csp" in hdr else None,
        "no_hsts": hdr.get("hsts") == "fail" if "hsts" in hdr else None,
        "sri": any(i.sensitive and not i.has_integrity for i in sec.sri) if sec.sri_recorded else None,
        "leak": s.leaks > 0 if res.leaks.tested else None,
        "dangling": bool(sec.dangling),
    }


def _median(xs: list[float]) -> float | None:
    return round(statistics.median(xs), 1) if xs else None


def build_report(run_dir: Path, store: Store) -> dict:
    rows_path = run_dir / "results.csv"
    if not rows_path.exists():
        return {"name": run_dir.name, "sites": [], "sectors": [], "companies": [], "unlisted": [], "totals": {}}
    from .pilot import read_rows

    rows = read_rows(rows_path)  # one row per site, newest wins (retried sites)

    sites, results = [], {}
    for r in rows:
        res = store.load_doc(r["scan_id"], "result", ScanResult) if r.get("scan_id") else None
        if res is not None:
            results[r["scan_id"]] = res
            if res.status == "done":  # live numbers: reflect the latest `tracemap analyze`
                s = res.summary
                r = {**r, "third_parties": s.third_parties, "trackers": s.trackers, "companies": s.companies,
                     "shared_id_edges": s.shared_id_edges, "consent_banner": str(s.consent_banner),
                     "blocked": str(s.blocked), "leaks": s.leaks}
        issues = site_issues(res) if res is not None and res.status == "done" else {}
        sites.append({
            "issues": issues, "mode": res.mode if res is not None else None,
            "leak_tested": bool(res is not None and res.leaks.tested),
            "url": r["url"], "name": r.get("name") or "", "sector": r["sector"], "scan_id": r["scan_id"],
            "status": "blocked" if r["blocked"] == "True" else ("done" if r["status"] == "done" else "error"),
            "third_parties": int(r["third_parties"] or 0), "trackers": int(r["trackers"] or 0),
            "companies": int(r["companies"] or 0), "shared_id_edges": int(r["shared_id_edges"] or 0),
            "consent_banner": r["consent_banner"] == "True", "leaks": int(r["leaks"] or 0),
            "seconds": float(r["seconds"] or 0),
        })

    ok = [s for s in sites if s["status"] == "done"]
    by_sector: dict[str, list[dict]] = defaultdict(list)
    for s in sites:
        by_sector[s["sector"]].append(s)

    company_sites: dict[str, set[str]] = defaultdict(set)
    company_sectors: dict[str, Counter] = defaultdict(Counter)
    unlisted: dict[str, set[str]] = defaultdict(set)
    third_total = unlisted_total = 0
    for s in ok:
        res = results.get(s["scan_id"])
        if res is None:
            continue
        for p in res.parties:
            if p.first_party or p.same_owner_as_site:
                continue
            third_total += 1
            if p.is_tracker:
                name = p.owner or p.domain
                if s["url"] not in company_sites[name]:
                    company_sector_key = s["sector"]
                    company_sectors[name][company_sector_key] += 1
                company_sites[name].add(s["url"])
            if not p.sources:
                unlisted_total += 1
                unlisted[p.domain].add(s["url"])

    sectors = []
    for sec in sorted(by_sector, key=lambda x: SECTOR_ORDER.index(x) if x in SECTOR_ORDER else 99):
        ss = by_sector[sec]
        done = [s for s in ss if s["status"] == "done"]
        sectors.append({
            "sector": sec, "sites": len(ss), "completed": len(done),
            "blocked": sum(s["status"] == "blocked" for s in ss), "errors": sum(s["status"] == "error" for s in ss),
            "median_trackers": _median([s["trackers"] for s in done]),
            "median_third_parties": _median([s["third_parties"] for s in done]),
            "max_trackers": max((s["trackers"] for s in done), default=None),
            "sites_with_id_sharing": sum(s["shared_id_edges"] > 0 for s in done),
            "banner_rate": round(sum(s["consent_banner"] for s in done) / len(done), 2) if done else None,
            "issues": _issue_counts(done), "issues_checked": _issue_checked(done),
        })

    companies = sorted(({"company": c, "sites": len(u), "by_sector": dict(company_sectors[c])}
                        for c, u in company_sites.items()), key=lambda x: (-x["sites"], x["company"]))
    unlisted_rows = sorted(({"domain": d, "sites": len(u)} for d, u in unlisted.items()),
                           key=lambda x: (-x["sites"], x["domain"]))
    totals = {
        "sites": len(sites), "completed": len(ok), "blocked": sum(s["status"] == "blocked" for s in sites),
        "errors": sum(s["status"] == "error" for s in sites),
        "median_trackers": _median([s["trackers"] for s in ok]),
        "sites_with_trackers": sum(s["trackers"] > 0 for s in ok),
        "sites_with_id_sharing": sum(s["shared_id_edges"] > 0 for s in ok),
        "banner_rate": round(sum(s["consent_banner"] for s in ok) / len(ok), 2) if ok else None,
        "third_party_observations": third_total, "unlisted_observations": unlisted_total,
        "unlisted_share": round(unlisted_total / third_total, 3) if third_total else None,
        "median_seconds": _median([s["seconds"] for s in ok]),
    }
    modes = Counter(s["mode"] for s in ok if s["mode"])
    totals["issues"] = _issue_counts(ok)
    totals["issues_checked"] = _issue_checked(ok)
    return {"name": run_dir.name, "totals": totals, "sectors": sectors, "companies": companies[:25],
            "unlisted": unlisted_rows[:30], "sites": sites, "issues": ISSUES,
            "mode": modes.most_common(1)[0][0] if modes else None,
            "leak_tested_sites": sum(s["leak_tested"] for s in ok),
            "finished": (run_dir / "summary.json").exists(),
            "progress": _progress(run_dir),
            "graph": _graph_summary(run_dir)}


def _progress(run_dir: Path) -> dict | None:
    """progress.json from the batch runner (done, total, workers, ETA), if there is one."""
    import json

    try:
        return json.loads((run_dir / "progress.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _issue_counts(done: list[dict]) -> dict[str, int]:
    """Sites (of `done`) with each issue."""
    return {i["key"]: sum(bool(s["issues"].get(i["key"])) for s in done) for i in ISSUES}


def _issue_checked(done: list[dict]) -> dict[str, int]:
    """Sites (of `done`) on which each check ran: the denominator for the dashboard cell."""
    return {i["key"]: sum(s["issues"].get(i["key"], None) is not None for s in done) for i in ISSUES}


def _graph_summary(run_dir: Path) -> dict | None:
    """The parts of corpus_graph.json (python -m tracemap graph) the dashboard shows."""
    import json

    path = run_dir / "corpus_graph.json"
    if not path.exists():
        return None
    try:
        g = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return None
    keep = ["nodes", "edges", "same_owner_edges", "method", "seeds", "q_best", "communities_consensus", "seed_stability_ari",
            "null_model", "nmi_vs_ownership_known_owner", "ari_vs_ownership_known_owner", "known_owner_nodes",
            "cross_owner_edge_share", "min_conf", "cross_owner_only"]
    out = {k: g.get(k) for k in keep}
    out["hubs"] = (g.get("hubs") or [])[:10]
    out["communities"] = (g.get("communities") or [])[:8]
    jk = g.get("jackknife")
    out["jackknife"] = {"ranges": jk["ranges"], "top_sites": jk["top_sites"][:3], "sites_with_links": jk["sites_with_links"]} if jk else None
    return out
