"""Security checks (Phase 7). First check: JavaScript libraries with published vulnerabilities.

Passive only: works on script files the site already sent to the browser (stored with the crawl).
Nothing is ever sent to the site to test a vulnerability.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Callable

from ..contracts import CrawlRecord, DetectedParty, LibraryUse, LibraryVuln, SecurityChecks
from ..util.domains import etld1
from . import vulndb
from .headers import check_headers, landing_document
from .dangling import check_dangling
from .sri import check_sri
from .libraries import compare, detect, load_repository, vulnerabilities


def check_libraries(record: CrawlRecord, get_blob: Callable[[str], bytes | None] | None,
                    online: bool = True) -> list[LibraryUse]:
    repo = load_repository()
    if not repo:
        return []
    seen: dict[tuple[str, str], tuple] = {}
    hits: dict[tuple[str, str], dict] = defaultdict(lambda: {"scripts": [], "domains": set(), "how": set()})
    for v in record.visits:
        for s in v.scripts:
            key = (s.sha256, s.url)
            if key in seen:
                continue
            body = get_blob(s.sha256) if get_blob else None
            seen[key] = ()
            dets = detect(s.url, body, repo)
            # '11' from a URL like /swiper@11/ next to '11.2.10' from the file itself: keep the full one
            dets = {d for d in dets if not any(o.lib == d.lib and o.version.startswith(d.version + ".") for o in dets)}
            for d in dets:
                h = hits[(d.lib, d.version)]
                if s.url not in h["scripts"]:
                    h["scripts"].append(s.url)
                if not s.inline:
                    h["domains"].add(etld1(s.url) or "")
                h["how"].add(d.how)
    uses: list[LibraryUse] = []
    npm = {sig.lib: sig.npm for sig in repo}
    for (lib, version), h in hits.items():
        allv = [_vuln(x) for x in vulnerabilities(lib, version, repo)]
        vulns = [v for v in allv if v.cves or v.ghsa]
        notes = [v for v in allv if not (v.cves or v.ghsa)]
        eol = any("end-of-life" in (v.summary or "").lower() or "end of life" in (v.summary or "").lower() for v in allv)
        doms = sorted(d for d in h["domains"] if d)
        uses.append(LibraryUse(library=lib, version=version, npm=npm.get(lib), scripts=h["scripts"][:5], domains=doms,
                               first_party=not doms or record.site in doms, detected_by=sorted(h["how"]),
                               vulns=vulns, notes=notes, end_of_life=eol, fixed_in=_fixed_in(vulns)))
    _enrich([v for u in uses for v in u.vulns], online)
    uses.sort(key=lambda u: (-len(u.vulns), u.library, u.version))
    return uses


def _vuln(x: dict) -> LibraryVuln:
    ids = x.get("identifiers", {})
    cves = list(ids.get("CVE", []))
    ghsa = ids.get("githubID")
    return LibraryVuln(id=(cves[0] if cves else ghsa or "note"), cves=cves, ghsa=ghsa,
                       summary=ids.get("summary"), cwe=x.get("cwe", []), below=x.get("below"),
                       at_or_above=x.get("atOrAbove"), retire_severity=x.get("severity"), info=x.get("info", [])[:3])


def fixed_label(below: str | None) -> str | None:
    """retire.js writes 'below 3.999.999' when a line will never be fixed (end of life)."""
    if below and ".999" in below:
        major = below.split(".")[0]
        return f"no {major}.x fix (end of life; upgrade to {int(major) + 1}+)" if major.isdigit() else "no fix in this line"
    return below


def _fixed_in(vulns: list[LibraryVuln]) -> str | None:
    best = None
    for v in vulns:
        if v.below and (best is None or compare(v.below, best) > 0):
            best = v.below
    return fixed_label(best)


def _enrich(vulns: list[LibraryVuln], online: bool) -> None:
    k = vulndb.kev()
    scores = vulndb.epss([c for v in vulns for c in v.cves], online)
    for v in vulns:
        c = vulndb.cvss_for(v.cves + ([v.ghsa] if v.ghsa else []), online)
        v.cvss_score, v.cvss_vector, v.cvss_rating, v.cvss_source = c.get("score"), c.get("vector"), c.get("rating"), c.get("source")
        for cve in v.cves:
            if cve in k:
                v.kev, v.kev_date_added, v.kev_ransomware = True, k[cve]["date_added"], k[cve]["ransomware"]
            e = scores.get(cve) or {}
            if e.get("epss") is not None and (v.epss is None or e["epss"] > v.epss):
                v.epss, v.epss_percentile = e["epss"], e.get("percentile")


def run_security_checks(record: CrawlRecord, parties: list[DetectedParty] | None = None,
                        get_blob: Callable[[str], bytes | None] | None = None, rdap: bool | None = None) -> SecurityChecks:
    """All passive page-level checks: headers/transport, script integrity, dangling domains."""
    if rdap is None:
        from ..config import Settings
        rdap = Settings().rdap_lookups
    v = record.visit("A") or (record.visits[0] if record.visits else None)
    doc = landing_document(v) if v else None
    sri, recorded = check_sri(record, parties, get_blob)
    return SecurityChecks(page_url=doc.url if doc else None, headers=check_headers(record), sri=sri, sri_recorded=recorded,
                          dangling=check_dangling(record, rdap=rdap))
