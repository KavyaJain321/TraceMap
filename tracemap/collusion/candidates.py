"""Candidate ID-sharing edges for hand labelling and for the edge-confidence model.

A candidate is one identifier-like value seen at two parties (registrable domains) of one site in
profile A, including the values the A/B/A2 test rejected (so labels can show what the test misses).
Each candidate carries:
  * evidence for the coders (value, where each party held it, how it travelled, example requests);
  * features for the model (hidden from the coders, so their labels stay independent of TraceMap's
    own judgement): A/B/A2 outcome, channels, pages, number of parties, key names, value format.

The identifier values come from TraceMap's own throwaway browser profiles: they identify the crawler,
never a real person.
"""

from __future__ import annotations

import hashlib
import math
import re
from itertools import combinations

from ..contracts import CrawlRecord, DetectedParty, _M
from .graph import CHANNEL_RANK, CONF
from .ids import _entropy, find_ids

USERISH_KEY = re.compile(r"uid|user|visitor|vid\b|client|cid|guid|uuid|_ga|_fbp|fbp|device|anon|partner|puid|buyer|"
                         r"profile|member|cookie_?id|tuid|xuid|dmp|match|sync", re.I)
SESSIONISH_KEY = re.compile(r"sess|sid$|^sid|nonce|token|csrf|xsrf|req|rand|^cb$|cache|_t$|^ts$|time|stamp|trace|span|"
                            r"event|evt|hash|sig|checksum|version|ver$|build", re.I)
CONTENTISH_KEY = re.compile(r"page|url|ref|campaign|utm|creative|ad_?id|adunit|slot|placement|item|product|sku|"
                            r"container|gtm|property|tid$|^id$|pixel|account|site|app_?id|key|api", re.I)
UUID = re.compile(r"^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$", re.I)
HEX = re.compile(r"^[0-9a-f]+$", re.I)
TRACKING = {"ad", "analytics", "social", "session_replay", "fingerprinting"}


class EdgeCandidate(_M):
    candidate_id: str
    site: str
    scan_id: str
    a: str
    b: str
    owner_a: str | None = None
    owner_b: str | None = None
    category_a: str = "unknown"
    category_b: str = "unknown"
    same_entity: bool = False
    value: str
    status: str  # confirmed | unconfirmed | single_profile | rejected_*  (hidden from coders)
    slots_a: list[str]
    slots_b: list[str]
    channels: list[str]
    pages: int
    holders: int  # parties holding this value on the site
    example_urls: list[str]
    heuristic_confidence: float  # TraceMap's current rule (0 for values the A/B/A2 test rejected)


def _slot_key(slot: str) -> str:
    return slot.split("|", 1)[1].split(":", 1)[-1] if "|" in slot else slot


def candidates(record: CrawlRecord, parties: list[DetectedParty], scan_id: str = "") -> list[EdgeCandidate]:
    info = {p.domain: p for p in parties}
    visit = record.visit("A") or (record.visits[0] if record.visits else None)
    urls = {r.request_id: r.url for r in visit.requests} if visit else {}
    out = []
    for idv in find_ids(record, keep_rejected=True):
        if len(idv.holders) < 2:
            continue
        pages = len({s.page_index for ss in idv.holders.values() for s in ss})
        conf = 0.0 if idv.status.startswith("rejected") else CONF[idv.status]
        if conf and pages > 1:
            conf = min(0.95, conf + 0.1)  # same rule as graph.build_graph
        for a, b in combinations(sorted(idv.holders), 2):
            sa, sb = idv.holders[a], idv.holders[b]
            pa, pb = info.get(a), info.get(b)
            same = bool(pa and pb and pa.owner and pa.owner == pb.owner)
            rids = [s.request_id for s in sa + sb if s.request_id]
            cid = hashlib.sha256(f"{record.site}|{a}|{b}|{idv.value}".encode()).hexdigest()[:12]
            out.append(EdgeCandidate(
                candidate_id=cid, site=record.site, scan_id=scan_id, a=a, b=b,
                owner_a=pa.owner if pa else None, owner_b=pb.owner if pb else None,
                category_a=pa.category if pa else "unknown", category_b=pb.category if pb else "unknown",
                same_entity=same, value=idv.value, status=idv.status,
                slots_a=sorted({s.slot for s in sa})[:6], slots_b=sorted({s.slot for s in sb})[:6],
                channels=sorted({s.channel for s in sa + sb}, key=lambda c: CHANNEL_RANK.get(c, 9)),
                pages=pages, holders=len(idv.holders),
                example_urls=[urls[r][:300] for r in dict.fromkeys(rids) if r in urls][:4],
                heuristic_confidence=conf))
    return out


def features(c: EdgeCandidate) -> dict[str, float]:
    """Model inputs (all 0/1 or small numbers; names are the coefficient names in the report)."""
    keys = [_slot_key(s) for s in c.slots_a + c.slots_b]
    v = c.value
    rejected = c.status.startswith("rejected")
    return {
        "ab_confirmed": float(c.status == "confirmed"),
        "ab_unconfirmed": float(c.status == "unconfirmed"),
        "ab_rejected": float(rejected),
        "ab_same_for_b": float(c.status == "rejected_same_for_b"),
        "ch_redirect": float("redirect" in c.channels),
        "ch_url": float("url_param" in c.channels or "path" in c.channels),
        "ch_post": float("post_body" in c.channels),
        "ch_stored": float(any(x in c.channels for x in ("cookie", "cookie_jar", "storage"))),
        "multi_page": float(c.pages > 1),
        "log_holders": math.log(c.holders),
        "same_entity": float(c.same_entity),
        "tracker_party": float(c.category_a in TRACKING or c.category_b in TRACKING),
        "key_userish": float(any(USERISH_KEY.search(k) for k in keys)),
        "key_sessionish": float(any(SESSIONISH_KEY.search(k) for k in keys)),
        "key_contentish": float(any(CONTENTISH_KEY.search(k) for k in keys)),
        "fmt_uuid": float(bool(UUID.match(v))),
        "fmt_hex": float(bool(HEX.match(v)) and not UUID.match(v)),
        "fmt_digits": float(v.isdigit()),
        "len_long": float(len(v) >= 24),
        "entropy": round(_entropy(v), 3),
    }
