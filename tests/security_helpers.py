"""Builders for synthetic crawl records used by the security-check tests."""

from __future__ import annotations

from tracemap.contracts import CrawlRecord, PageVisit, Request, Script, ScriptTag, Visit
from tracemap.util.domains import etld1


def req(url: str, rid: str, rtype: str = "Script", *, status: int | None = 200, headers: dict | None = None,
        cookies: list[str] | None = None, failed: str | None = None, page: int = 0) -> Request:
    return Request(request_id=rid, url=url, resource_type=rtype, status=None if failed else status,
                   response_headers=headers or {}, set_cookies=cookies or [], failed=failed, page_index=page)


def record(url: str, doc_headers: dict | None = None, *, cookies: list[str] | None = None,
           extra: list[Request] | None = None, pages: list[PageVisit] | None = None,
           scripts: list[Script] | None = None, profile: str = "A") -> CrawlRecord:
    doc = req(url, "doc0", "Document", headers=doc_headers, cookies=cookies)
    pv = pages or [PageVisit(index=0, url=url, final_url=url, http_status=200)]
    v = Visit(profile=profile, started_at=0, pages=pv, requests=[doc] + (extra or []), scripts=scripts or [])
    return CrawlRecord(crawl_id="t", input_url=url, site=etld1(url), started_at=0, visits=[v])


def page(index: int, url: str, tags: list[tuple[str, str | None]] | None = None, sensitive: list[str] | None = None) -> PageVisit:
    return PageVisit(index=index, url=url, final_url=url, http_status=200,
                     script_tags=None if tags is None else [ScriptTag(src=s, integrity=i) for s, i in tags],
                     sensitive=sensitive)
