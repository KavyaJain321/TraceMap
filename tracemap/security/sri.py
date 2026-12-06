"""Subresource Integrity (SRI) on third-party scripts (passive: read from the page's HTML tags).

A third-party script runs with full access to the page, including what is typed into login and
card fields. An `integrity="sha384-..."` attribute makes the browser refuse the file if its bytes
change. PCI DSS v4 req. 6.4.3 asks payment pages to authorise and check the integrity of every
script. Labels: CWE-353 (missing integrity check), CWE-829 (code from an untrusted source),
OWASP A08 Software and Data Integrity Failures.

Scripts that another script inserts at run time (tag managers, ad code) cannot carry SRI; they are
reported as "added by another script" so the finding does not ask for the impossible.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Callable
from urllib.parse import urlsplit

from ..contracts import CrawlRecord, DetectedParty, SriIssue
from ..util.domains import etld1, hostname

PUBLIC_CDNS = ("cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "code.jquery.com", "ajax.googleapis.com",
               "stackpath.bootstrapcdn.com", "maxcdn.bootstrapcdn.com", "cdn.datatables.net", "ajax.aspnetcdn.com",
               "cdn.rawgit.com", "use.fontawesome.com", "cdn.ckeditor.com", "cdn.tiny.cloud", "polyfill.io")
ALGOS = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}


def integrity_matches(integrity: str, body: bytes) -> bool:
    """True if any of the listed hashes matches the file (the browser's rule)."""
    for token in integrity.split():
        algo, _, digest = token.partition("-")
        fn = ALGOS.get(algo.lower())
        if fn and base64.b64encode(fn(body).digest()).decode() == digest.split("?")[0]:
            return True
    return False


# A page counts as login/payment when it has a password or card field. The URL rule alone ("login",
# "payment", "checkout" in the path) also matched information pages such as a payment-refund *policy*
# or a payments *statistics* page (found by the rating panel, 6 Dec 2026), so it is dropped there.
_INFO_PATH = re.compile(r"polic|refund|terms|faq|help|statistic|data|report|news|blog|press|career|about|guideline"
                        r"|circular|notification|tender|disclos", re.I)


def page_sensitivity(url: str, sens: list[str] | None) -> list[str]:
    """The page's login/payment signals, without the URL-only signal on information pages."""
    out = list(sens or [])
    if out == ["login_url"] and _INFO_PATH.search(urlsplit(url or "").path):
        return []
    return out


def is_public_cdn(url: str) -> bool:
    h = hostname(url)
    return any(h == c or h.endswith("." + c) for c in PUBLIC_CDNS)


def check_sri(record: CrawlRecord, parties: list[DetectedParty] | None = None,
              get_blob: Callable[[str], bytes | None] | None = None) -> tuple[list[SriIssue], bool]:
    """(third-party script tags on every recorded page, whether tags were recorded at all)."""
    v = record.visit("A") or (record.visits[0] if record.visits else None)
    if v is None:
        return [], False
    same_owner = {p.domain for p in (parties or []) if p.same_owner_as_site or p.first_party}
    bodies = {s.url: s.sha256 for s in v.scripts if not s.inline}
    parser_loaded = {(r.page_index, r.url) for r in v.requests if r.resource_type == "Script" and r.initiator.type == "parser"}
    out: list[SriIssue] = []
    recorded = False
    for pv in v.pages:
        if pv.script_tags is None:
            continue
        recorded = True
        for t in pv.script_tags:
            if t.kind != "script" or not t.src.startswith(("http://", "https://")):
                continue
            dom = etld1(t.src) or ""
            if not dom or dom == record.site or dom in same_owner:
                continue
            match = None
            if t.integrity and get_blob and t.src in bodies:
                body = get_blob(bodies[t.src])
                match = integrity_matches(t.integrity, body) if body is not None else None
            out.append(SriIssue(page_url=pv.final_url or pv.url, sensitive=page_sensitivity(pv.final_url or pv.url, pv.sensitive), src=t.src, domain=dom,
                                has_integrity=bool(t.integrity), integrity_matches=match,
                                static=(pv.index, t.src) in parser_loaded))
    return out, recorded
