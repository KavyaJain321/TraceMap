"""Script-change detection between two scans of the same site (`python -m tracemap diff A B`).

PCI DSS v4 req. 6.4.3 asks payment pages to keep an inventory of their scripts, and 11.6.1 to be
alerted when the scripts or security headers of those pages change without approval: that is how
card-skimming attacks (Magecart, British Airways 2018) are caught. This compares what two scans
recorded, passively:

* scripts are matched by host + path with build hashes replaced by `*`, so a re-built bundle
  (app.3f2a91c0.js -> app.77b0e1d2.js) counts as "changed", not as one removed and one added;
* a script counts as changed only if none of its recorded bodies (sha256) is the same;
* only pages that both scans visited are compared, so a different choice of subpages is not
  mistaken for new scripts;
* inline scripts are counted, not compared (they carry per-visit tokens and nonces).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from ..contracts import CrawlRecord, HeaderChange, ScanResult, ScriptChange, ScriptDiff
from ..util.domains import etld1, hostname
from .headers import landing_document
from .sri import page_sensitivity

WATCHED_HEADERS = ("content-security-policy", "content-security-policy-report-only", "strict-transport-security",
                   "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy")
# a path token of 8+ characters with both letters and digits (build hash, chunk id, version stamp)
_HASHY = re.compile(r"(?<=[/._~-])(?=[A-Za-z0-9_]*\d)(?=[A-Za-z0-9_]*[A-Za-z])[A-Za-z0-9_]{8,}(?=[/._~-]|$)")
_NONCE = re.compile(r"'nonce-[^']*'", re.I)
_HEX = re.compile(r"(?<=[/._~-])[0-9a-fA-F]{8,}(?=[/._~-]|$)")


def script_key(url: str) -> str:
    """https://cdn.x.com/_next/static/chunks/main-3f2a91c0d1.js?v=9 -> cdn.x.com/_next/static/chunks/main-*.js"""
    p = urlsplit(url)
    path = _HEX.sub("*", p.path)
    path = _HASHY.sub("*", path)
    return (p.hostname or "") + path


def page_key(url: str) -> str:
    return urlsplit(url).path.rstrip("/") or "/"


@dataclass
class _Entry:
    urls: list[str] = field(default_factory=list)
    shas: set[str] = field(default_factory=set)
    size: int = 0
    pages: set[str] = field(default_factory=set)
    sensitive: bool = False


def _pages(record: CrawlRecord) -> dict[str, bool]:
    """page path -> is it a login/payment page (in any visit)."""
    out: dict[str, bool] = {}
    for v in record.visits:
        for pv in v.pages:
            k = page_key(pv.final_url or pv.url)
            out[k] = out.get(k, False) or bool(page_sensitivity(pv.final_url or pv.url, pv.sensitive))
    return out


def inventory(record: CrawlRecord, pages: set[str] | None = None) -> tuple[dict[str, _Entry], int]:
    """(external scripts by key on the given pages, number of inline scripts there)."""
    inv: dict[str, _Entry] = {}
    inline = 0
    for v in record.visits:
        by_index = {pv.index: pv for pv in v.pages}
        for s in v.scripts:
            pv = by_index.get(s.page_index)
            if pv is None:
                continue
            pk = page_key(pv.final_url or pv.url)
            if pages is not None and pk not in pages:
                continue
            if s.inline:
                inline += 1
                continue
            e = inv.setdefault(script_key(s.url), _Entry())
            if s.url not in e.urls:
                e.urls.append(s.url)
            e.shas.add(s.sha256)
            e.size = max(e.size, s.size)
            e.pages.add(pk)
            e.sensitive = e.sensitive or bool(page_sensitivity(pv.final_url or pv.url, pv.sensitive))
    return inv, inline


def _headers(record: CrawlRecord) -> dict[str, str]:
    v = record.visit("A") or (record.visits[0] if record.visits else None)
    doc = landing_document(v) if v else None
    if doc is None:
        return {}
    h = {k.lower(): val for k, val in doc.response_headers.items()}
    # CSP nonces are new on every response by design: compare the policy, not the nonce
    return {k: _NONCE.sub("'nonce-*'", h[k]) for k in WATCHED_HEADERS if k in h}


def diff_scans(rec_a: CrawlRecord, rec_b: CrawlRecord, res_a: ScanResult | None = None,
               res_b: ScanResult | None = None, scan_a: str = "A", scan_b: str = "B") -> ScriptDiff:
    site = rec_b.site
    if etld1(rec_a.input_url) != etld1(rec_b.input_url) and rec_a.site != rec_b.site:
        raise ValueError(f"different sites: {rec_a.site} vs {rec_b.site}")
    same_owner = {p.domain for r in (res_a, res_b) if r for p in r.parties if p.same_owner_as_site or p.first_party}

    def third(dom: str) -> bool:
        return dom != site and dom not in same_owner

    pa, pb = _pages(rec_a), _pages(rec_b)
    common = set(pa) & set(pb)
    sensitive_pages = {p for p in common if pa[p] or pb[p]}
    inv_a, inline_a = inventory(rec_a, common)
    inv_b, inline_b = inventory(rec_b, common)

    changes: list[ScriptChange] = []
    unchanged = 0
    for k in sorted(set(inv_a) | set(inv_b)):
        a, b = inv_a.get(k), inv_b.get(k)
        url = (b or a).urls[0]
        dom = etld1(url)
        pages = sorted((a.pages if a else set()) | (b.pages if b else set()))
        base = dict(key=k, domain=dom, third_party=third(dom), pages=pages,
                    sensitive=any(p in sensitive_pages for p in pages))
        if a and b:
            if a.shas & b.shas:
                unchanged += 1
                continue
            changes.append(ScriptChange(status="changed", url_a=a.urls[0], url_b=b.urls[0], sha_a=sorted(a.shas),
                                        sha_b=sorted(b.shas), size_a=a.size, size_b=b.size, **base))
        elif b:
            changes.append(ScriptChange(status="added", url_b=b.urls[0], sha_b=sorted(b.shas), size_b=b.size, **base))
        else:
            changes.append(ScriptChange(status="removed", url_a=a.urls[0], sha_a=sorted(a.shas), size_a=a.size, **base))
    order = {"added": 0, "changed": 1, "removed": 2}
    changes.sort(key=lambda c: (not c.sensitive, not c.third_party, order[c.status], c.key))

    doms_a = {etld1(u) for e in inv_a.values() for u in e.urls}
    doms_b = {etld1(u) for e in inv_b.values() for u in e.urls}
    new_domains = sorted(d for d in doms_b - doms_a if third(d))
    gone_domains = sorted(d for d in doms_a - doms_b if third(d))

    ha, hb = _headers(rec_a), _headers(rec_b)
    header_changes = [HeaderChange(name=k, before=ha.get(k), after=hb.get(k)) for k in WATCHED_HEADERS if ha.get(k) != hb.get(k)]

    alerts = []
    for c in changes:
        if c.sensitive and c.third_party and c.status != "removed":
            verb = "now runs" if c.status == "added" else "changed its script"
            alerts.append(f"Login/payment page {', '.join(p for p in c.pages if p in sensitive_pages)}: "
                          f"{c.domain} {verb} ({c.url_b}).")
    for d in new_domains:
        if not any(d in a for a in alerts):
            alerts.append(f"New third-party script domain: {d}.")
    for h in header_changes:
        if h.name.startswith("content-security-policy") or h.name == "strict-transport-security":
            what = "removed" if h.after is None else ("added" if h.before is None else "changed")
            alerts.append(f"Security header {h.name} {what}.")

    return ScriptDiff(site=site, scan_a=scan_a, scan_b=scan_b, time_a=rec_a.started_at, time_b=rec_b.started_at,
                      pages_compared=sorted(common), pages_only_a=sorted(set(pa) - common), pages_only_b=sorted(set(pb) - common),
                      changes=changes, unchanged=unchanged, inline_a=inline_a, inline_b=inline_b,
                      new_domains=new_domains, gone_domains=gone_domains, header_changes=header_changes, alerts=alerts)


# ---------------------------------------------------------------------------- loading + CLI

def load_scan(ref: str, store=None) -> tuple[str, CrawlRecord, ScanResult | None]:
    """A scan id in the store, or a path to a scan folder (holding crawl.json and result.json)."""
    p = Path(ref)
    looks_like_path = any(sep in ref for sep in ("/", "\\")) or ".." in ref
    if not (p / "crawl.json").exists() and not looks_like_path:
        if store is None:
            from ..config import Settings
            from ..storage import Store
            store = Store(Settings().data_dir)
        p = store.scan_dir(ref)
    if not (p / "crawl.json").exists():
        raise FileNotFoundError(f"no crawl.json for scan {ref!r} (looked in {p})")
    rec = CrawlRecord.model_validate_json((p / "crawl.json").read_text(encoding="utf-8"))
    res = None
    if (p / "result.json").exists():
        res = ScanResult.model_validate_json((p / "result.json").read_text(encoding="utf-8"))
    return p.name, rec, res


def diff_refs(a: str, b: str, store=None) -> ScriptDiff:
    ia, ra, xa = load_scan(a, store)
    ib, rb, xb = load_scan(b, store)
    if ra.started_at > rb.started_at:  # always old -> new
        (ia, ra, xa), (ib, rb, xb) = (ib, rb, xb), (ia, ra, xa)
    return diff_scans(ra, rb, xa, xb, ia, ib)


def format_diff(d: ScriptDiff) -> str:
    import time
    t = lambda x: time.strftime("%Y-%m-%d %H:%M", time.localtime(x))  # noqa: E731
    lines = [f"Site {d.site}: scan {d.scan_a} ({t(d.time_a)}) -> {d.scan_b} ({t(d.time_b)})",
             f"Pages compared: {', '.join(d.pages_compared) or 'none'}"]
    if d.pages_only_a or d.pages_only_b:
        lines.append(f"  (not compared: only in old scan {d.pages_only_a}, only in new scan {d.pages_only_b})")
    lines.append(f"Scripts: {sum(c.status == 'added' for c in d.changes)} added, {sum(c.status == 'changed' for c in d.changes)} changed, "
                 f"{sum(c.status == 'removed' for c in d.changes)} removed, {d.unchanged} unchanged; inline {d.inline_a} -> {d.inline_b}")
    if d.alerts:
        lines.append("\nALERTS")
        lines += [f"  ! {a}" for a in d.alerts]
    if d.changes:
        lines.append("\nCHANGES")
        for c in d.changes:
            tag = ("3rd-party " if c.third_party else "own ") + ("[login/payment page] " if c.sensitive else "")
            size = f"{c.size_a or 0} -> {c.size_b or 0} bytes" if c.status == "changed" else f"{c.size_a or c.size_b or 0} bytes"
            lines.append(f"  {c.status:8} {tag}{c.url_b or c.url_a}  ({size}; pages {', '.join(c.pages)})")
    if d.header_changes:
        lines.append("\nHEADERS")
        for h in d.header_changes:
            lines.append(f"  {h.name}: {h.before!r} -> {h.after!r}")
    if not (d.changes or d.header_changes):
        lines.append("\nNo script or security-header changes on the compared pages.")
    return "\n".join(lines)


def main(args) -> int:
    import sys
    d = diff_refs(args.scan_a, args.scan_b)
    if args.json:
        Path(args.json).write_text(d.model_dump_json(indent=2), encoding="utf-8")
    print(format_diff(d))
    if args.fail_on_alert and d.alerts:
        sys.exit(2)
    return 0
