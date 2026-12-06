"""`python -m tracemap security fetch|report`.

report: sector table of JavaScript libraries with published vulnerabilities for a pilot/study run
(run `python -m tracemap analyze` first so every saved scan has its library check).
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from ..config import settings
from ..contracts import ScanResult
from ..storage import Store
from . import vulndb


def summarize(results: list[tuple[str, ScanResult]]) -> dict:
    by = defaultdict(list)
    for sector, r in results:
        by[sector].append(r)
    libs = Counter()
    kev_cves = Counter()
    rows = []
    for sector, rs in list(by.items()) + [("all", [r for _, r in results])]:
        vuln = [r for r in rs if any(u.vulns for u in r.libraries)]
        kev = [r for r in rs if any(v.kev for u in r.libraries for v in u.vulns)]
        high = [r for r in rs if any((v.cvss_score or 0) >= 7 for u in r.libraries for v in u.vulns)]
        own = [r for r in rs if any(u.vulns and u.first_party for u in r.libraries)]
        rows.append({"sector": sector, "sites": len(rs), "with_vulnerable_library": len(vuln),
                     "with_cvss_7_plus": len(high), "with_known_exploited": len(kev),
                     "vulnerable_library_on_own_server": len(own)})
    for _, r in results:  # count sites, not library copies
        libs.update({u.library for u in r.libraries if u.vulns})
        kev_cves.update({v.id for u in r.libraries for v in u.vulns if v.kev})
    return {"sectors": rows, "top_libraries": libs.most_common(10), "known_exploited_cves": kev_cves.most_common(10),
            "kev_catalog": next(iter(vulndb.kev().values()), {}).get("catalog")}


def markdown(s: dict) -> str:
    out = ["| Sector | Sites | Vulnerable library | CVSS >= 7 | On CISA KEV | Vulnerable copy on own server |",
           "|---|---|---|---|---|---|"]
    for r in s["sectors"]:
        out.append(f"| {r['sector']} | {r['sites']} | {r['with_vulnerable_library']} | {r['with_cvss_7_plus']} | "
                   f"{r['with_known_exploited']} | {r['vulnerable_library_on_own_server']} |")
    out.append("")
    out.append("Most common vulnerable libraries (sites): " + ", ".join(f"{k} {n}" for k, n in s["top_libraries"]))
    out.append("Known-exploited CVEs seen (sites): " + (", ".join(f"{k} {n}" for k, n in s["known_exploited_cves"]) or "none"))
    return "\n".join(out)


def main(args) -> None:
    if args.command == "fetch":
        vulndb.fetch_feeds()
        return
    if args.command in ("export", "validate"):
        from .validate_retire import main as validate_main
        validate_main(args, Store(settings.data_dir))
        return
    from ..measure.report import build_report

    store = Store(settings.data_dir)
    run = Path(args.run)
    rep = build_report(run, store)
    results = []
    for s in rep["sites"]:
        if s.get("scan_id") and s.get("status") == "done":
            r = store.load_doc(s["scan_id"], "result", ScanResult)
            if r is not None:
                results.append((s["sector"], r))
    summary = summarize(results)
    (run / "security.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(markdown(summary))
    print(f"\nsaved {run / 'security.json'}")
