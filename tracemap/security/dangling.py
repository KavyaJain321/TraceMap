"""Dangling third-party domains: the page asks for a file from a domain that no longer resolves.

If a script's domain has expired, anyone can register it and serve their own code to every visitor
of the page (a "dangling script" / domain takeover, e.g. the 2024 polyfill.io case, and many
expired analytics domains still embedded on old sites). Labels: CWE-829 (inclusion of
functionality from an untrusted control sphere), OWASP A08.

Passive: the crawl already records requests that failed with net::ERR_NAME_NOT_RESOLVED. A host
counts only if it never answered in any visit. Whether the domain itself is still registered is
decided, in order, by:
  1. the crawl: another host under the same domain answered, so the domain is registered;
  2. an RDAP lookup (rdap.org, which forwards to the domain's registry; sends only the domain
     name). On by default since 6 Dec 2026 (team decision); TRACEMAP_RDAP=0 turns it off.
     Reserved test names (.invalid, .localhost, .test, .example) are never looked up;
  3. otherwise unknown (registered=None).
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import defaultdict
from pathlib import Path

from ..config import REPO_ROOT
from ..contracts import CrawlRecord, DanglingDomain
from ..util.domains import etld1, hostname, is_local_test_site

NOT_RESOLVED = "ERR_NAME_NOT_RESOLVED"
# resource types whose content runs in, or is the page (a takeover means running code there)
CODE_TYPES = {"Script", "Document", "Stylesheet"}
RDAP_URL = "https://rdap.org/domain/"
CACHE_DIR = REPO_ROOT / "data" / "raw" / "rdapcache"
CACHE_DAYS = 7
_SAFE = re.compile(r"^[a-z0-9.-]+$")
RESERVED_TLDS = ("invalid", "localhost", "test", "example", "local")  # RFC 2606 / 6761 / 6762


def find_dangling(record: CrawlRecord) -> list[DanglingDomain]:
    """Third-party domains with at least one host that never resolved in any visit."""
    answered: set[str] = set()   # hosts that produced a response somewhere in the crawl
    failed = defaultdict(list)   # host -> failed requests
    for v in record.visits:
        for r in v.requests:
            if not r.url.startswith(("http://", "https://")):
                continue
            h = hostname(r.url)
            if r.failed and NOT_RESOLVED in r.failed:
                failed[h].append(r)
            elif r.status:
                answered.add(h)
    by_domain: dict[str, DanglingDomain] = {}
    for h, reqs in sorted(failed.items()):
        if h in answered:
            continue  # resolved in another visit: a hiccup, not a dead host
        d = etld1(h)
        if not d or d == record.site or _is_ip(h):
            continue
        dd = by_domain.setdefault(d, DanglingDomain(domain=d, error="net::" + NOT_RESOLVED))
        dd.hosts.append(h)
        for r in reqs:
            if r.url not in dd.urls and len(dd.urls) < 10:
                dd.urls.append(r.url)
            if r.resource_type not in dd.resource_types:
                dd.resource_types.append(r.resource_type)
            if len(dd.request_ids) < 10:
                dd.request_ids.append(r.request_id)
    answered_domains = {etld1(h) for h in answered}
    for d, dd in by_domain.items():
        if d in answered_domains:
            dd.registered = True
            dd.rdap_status = "other hosts of this domain answered during the crawl"
    return sorted(by_domain.values(), key=lambda x: (not runs_code(x), x.domain))


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


def runs_code(d: DanglingDomain) -> bool:
    return any(t in CODE_TYPES for t in d.resource_types)


# ---------------------------------------------------------------- optional RDAP registration check

def _cache_path(domain: str) -> Path:
    return CACHE_DIR / f"{domain}.json"


def rdap_registered(domain: str, fetch=None, cache: bool = True) -> tuple[bool | None, str]:
    """(registered?, short status) for a registrable domain. 404 from RDAP means not registered.

    `fetch(url) -> (status_code, json_or_None[, answered_by_registry])` is injectable for tests; the
    default uses httpx. rdap.org answers 404 itself for top-level domains it has no registry for, so a
    404 means "not registered" only if it came from the registry (after rdap.org's redirect).
    Errors give (None, reason): unknown is never reported as "available".
    """
    domain = domain.lower()
    if not _SAFE.match(domain) or "." not in domain:
        return None, "not a domain name"
    if domain.rsplit(".", 1)[1] in RESERVED_TLDS or is_local_test_site(domain):
        return None, "reserved test name (RFC 6761): not looked up"
    p = _cache_path(domain)
    if cache and p.exists() and time.time() - p.stat().st_mtime < CACHE_DAYS * 86400:
        c = json.loads(p.read_text(encoding="utf-8"))
        return c["registered"], c["status"]
    if fetch is None:
        fetch = _http_fetch
    try:
        res = fetch(RDAP_URL + domain)
    except Exception as e:  # network down, timeout
        return None, f"lookup failed: {type(e).__name__}"
    code, body = res[0], res[1]
    from_registry = res[2] if len(res) > 2 else True
    if code == 404 and not from_registry:
        return None, "no RDAP service for this top-level domain"
    if code == 404:
        out = (False, "no registration record (RDAP 404): the domain can be registered by anyone")
    elif code == 200 and isinstance(body, dict):
        st = ", ".join(body.get("status") or []) or "registered"
        exp = next((e.get("eventDate", "")[:10] for e in body.get("events") or [] if e.get("eventAction") == "expiration"), "")
        out = (True, st + (f"; expires {exp}" if exp else ""))
    else:
        return None, f"lookup gave HTTP {code}"
    if cache:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"registered": out[0], "status": out[1]}), encoding="utf-8")
    return out


def _http_fetch(url: str):
    import httpx
    r = httpx.get(url, follow_redirects=True, timeout=15, headers={"Accept": "application/rdap+json",
                                                                   "User-Agent": "TraceMap research crawler"})
    try:
        body = r.json() if r.status_code == 200 else None
    except ValueError:
        body = None
    return r.status_code, body, bool(r.history)  # history = rdap.org redirected to the registry


def check_dangling(record: CrawlRecord, rdap: bool = False, fetch=None) -> list[DanglingDomain]:
    out = find_dangling(record)
    if rdap:
        for d in out:
            if d.registered is None:
                d.registered, d.rdap_status = rdap_registered(d.domain, fetch=fetch)
    return out
