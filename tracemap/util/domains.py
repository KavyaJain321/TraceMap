"""Hostname -> registrable domain (eTLD+1) helpers.

Uses tldextract's bundled Public Suffix List snapshot (no network fetch) so results
are reproducible. "localhost" is added as a suffix so the local testbed can simulate
many distinct sites (shop.localhost, adnet-a.localhost, ...); "invalid" likewise for the testbed's
never-resolving domains (RFC 6761). "bank.in" and "fin.in" (RBI's
domains for banks and other regulated finance firms, 2025) are added because the pinned
snapshot predates them: without them sbi.bank.in and axis.bank.in would look like one site.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from urllib.parse import urlsplit

import tldextract

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, extra_suffixes=["localhost", "invalid", "bank.in", "fin.in"])


def hostname(url_or_host: str) -> str:
    s = url_or_host.strip()
    if "://" in s:
        s = urlsplit(s).hostname or ""
    return s.lower().rstrip(".")


@lru_cache(maxsize=65536)
def etld1(url_or_host: str) -> str:
    """Registrable domain, e.g. https://a.b.example.co.in/x -> example.co.in."""
    host = hostname(url_or_host)
    if not host:
        return ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    ext = _extract(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def is_third_party(url: str, site: str) -> bool:
    d = etld1(url)
    return bool(d) and d != site


def is_http(url: str) -> bool:
    return url.startswith("http://") or url.startswith("https://")


def is_local_test_site(url_or_host: str) -> bool:
    """The team's own test sites: localhost, *.localhost, *.test, loopback addresses."""
    host = hostname(url_or_host).strip("[]")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".test"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
