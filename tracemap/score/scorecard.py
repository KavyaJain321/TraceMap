"""Transparent points scorecard: four subscores, each a monotone points table (step 9).

Every point comes from one observed fact and is listed with it, so a score can always be traced back
to evidence. Higher = more risk. Each subscore runs 0-100 (its items' maximum points add up to 100).

    tracking       privacy   trackers, session recording, fingerprinting, tracking cookies, CNAME cloaking
    id_flow        privacy   identifiers shared between different companies (A/B/A2-confirmed, full scans only)
    leakage        privacy   typed details sent out before submit (only when the form test ran)
    supply_chain   security  vulnerable libraries, known-exploited CVEs, unchecked scripts on login/payment
                             pages, missing CSP / HSTS, scripts from dead domains

A subscore is None when its check did not run (quick scan, form test not run); it is never counted as 0.
Privacy and security are reported separately; the total is only a summary of the four and is always
shown next to both. Until the experts' ratings validate the scorecard (`experts.py`), the total is kept
as `draft_total` and `RiskResult.score` stays None.

The points tables are fixed here, before any expert ratings exist, and are not tuned to them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from ..config import REPO_ROOT
from ..contracts import RiskResult, ScanResult, ScorePoint

VERSION = "1"
SUBSCORES = ("tracking", "id_flow", "leakage", "supply_chain")
PRIVACY = ("tracking", "id_flow", "leakage")
LABELS = {"tracking": "Tracking", "id_flow": "ID sharing between companies", "leakage": "Typed details sent out",
          "supply_chain": "Script supply chain"}
VALIDATION_FILE = REPO_ROOT / "data" / "labels" / "score" / "validation.json"
_FP = {"canvas_fp", "audio_fp", "webgl_fp", "font_fp", "webrtc_ip"}


@dataclass(frozen=True)
class Item:
    key: str
    subscore: str
    label: str
    bins: tuple[tuple[float, int], ...]  # (at least this value, points); points rise with the value
    count: bool = True  # a count: its thresholds above 1 are scaled in the sensitivity analysis


ITEMS: tuple[Item, ...] = (
    Item("tracking_domains", "tracking", "Tracking domains loaded before any cookie choice",
         ((1, 10), (3, 20), (6, 30), (11, 38), (21, 45))),
    Item("session_replay", "tracking", "Session-recording tool from another company", ((1, 20),), count=False),
    Item("fingerprinting", "tracking", "Fingerprinting script from another company", ((1, 15),), count=False),
    Item("tracking_cookies", "tracking", "Tracking cookies set", ((1, 4), (6, 7), (16, 10))),
    Item("cloaked", "tracking", "Tracker hidden behind the site's own subdomain (CNAME cloaking)", ((1, 10),),
         count=False),
    Item("id_links", "id_flow", "Pairs of companies that received the same identifier",
         ((1, 25), (2, 40), (4, 55), (11, 70))),
    Item("id_companies", "id_flow", "Companies that received a shared identifier", ((1, 10), (3, 20), (6, 30))),
    Item("leak_third_party", "leakage", "Typed email/phone sent to another company before submit", ((1, 60),),
         count=False),
    Item("leak_recipients", "leakage", "Other companies that received a typed detail", ((2, 15), (3, 25))),
    Item("leak_hashed", "leakage", "Typed detail sent hashed or encoded (used to match people across sites)",
         ((1, 15),), count=False),
    Item("max_cvss", "supply_chain", "Highest CVSS score of a vulnerable JavaScript library",
         ((0.1, 5), (4, 15), (7, 25), (9, 30)), count=False),
    Item("kev", "supply_chain", "Library with a CVE on CISA's known-exploited list", ((1, 20),), count=False),
    Item("sri_missing", "supply_chain", "Other companies' scripts without an integrity check on a login/payment page",
         ((1, 10), (3, 15))),
    Item("no_csp", "supply_chain", "No Content-Security-Policy", ((1, 10),), count=False),
    Item("no_hsts", "supply_chain", "No HSTS", ((1, 5),), count=False),
    Item("dangling", "supply_chain", "Script or resource from a dead domain (could be re-registered)", ((1, 20),),
         count=False),
)


@dataclass
class Settings:
    """One point of the sensitivity analysis; the defaults are the nominal scorecard."""
    weights: tuple[float, float, float, float] = (1.0, 1.0, 1.0, 1.0)  # tracking, id_flow, leakage, supply_chain
    threshold_scale: float = 1.0  # count thresholds above 1 multiplied by this
    id_min_conf: float = 0.5  # shared-ID links at or above this confidence count
    power: float = 1.0  # aggregation: weighted power mean; 1 = arithmetic (nominal), <1 less, >1 more weight on the worst


NOMINAL = Settings()


def features(res: ScanResult) -> dict:
    """The facts the scorecard uses, from one scan. ID links keep their confidences (a sensitivity factor)."""
    own = {p.domain for p in res.parties if p.first_party or p.same_owner_as_site}
    owner = {p.domain: (p.owner or p.domain) for p in res.parties}
    site_owner = next((owner[p.domain] for p in res.parties if p.first_party and p.domain in owner), None)
    links = {}
    for e in res.graph.edges:
        if e.kind != "shared_id" or e.same_entity or e.a in own or e.b in own:
            continue
        pair = frozenset((e.a, e.b))
        links[pair] = max(links.get(pair, 0.0), e.confidence)
    s, sec = res.summary, res.security
    hdr = {h.check: h.status for h in sec.headers}
    vulns = [v for u in res.libraries for v in u.vulns]
    leaks = [e for e in res.leaks.leaks if not e.first_party] if res.leaks.tested else []
    return {
        "mode": res.mode,
        "tracking_domains": sum(p.is_tracker and p.domain not in own for p in res.parties),
        "session_replay": int(any(p.category == "session_replay" and p.domain not in own for p in res.parties)),
        "fingerprinting": int(any(_FP & set(r.flags) and r.domain not in own for r in res.risky_scripts)),
        "tracking_cookies": s.tracking_cookies,
        "cloaked": int(any(p.cloaked for p in res.parties)),
        "id_links": [(sorted(pair), conf, sorted({owner.get(d, d) for d in pair} - {site_owner}))
                     for pair, conf in links.items()],
        "leak_tested": res.leaks.tested and bool(res.leaks.fields),
        "leak_third_party": int(bool(leaks)),
        "leak_recipients": len({e.recipient_owner or e.recipient_domain for e in leaks}),
        "leak_hashed": int(any(e.encoding != "plain" for e in leaks)),
        "max_cvss": max((v.cvss_score or 0.1 for v in vulns), default=0.0),
        "kev": int(any(v.kev for v in vulns)),
        "sri_checked": sec.sri_recorded,
        "sri_missing": len({i.domain for i in sec.sri if i.sensitive and not i.has_integrity and i.domain not in own}),
        "headers_checked": "csp" in hdr,
        "no_csp": int(hdr.get("csp") == "fail"),
        "no_hsts": int(hdr.get("hsts") == "fail"),
        "dangling": int(bool(sec.dangling)),
    }


def _points(item: Item, value: float, scale: float) -> int:
    pts = 0
    for t, p in item.bins:
        if value >= (t * scale if item.count and t > 1 else t):
            pts = p
    return pts


def _values(f: dict, st: Settings) -> dict[str, float]:
    kept = [lk for lk in f["id_links"] if lk[1] >= st.id_min_conf]
    return {**f, "id_links": len(kept), "id_companies": len({o for lk in kept for o in lk[2]})}


def available(f: dict) -> dict[str, bool]:
    return {"tracking": True, "id_flow": f["mode"] == "full", "leakage": bool(f["leak_tested"]),
            "supply_chain": True}


def subscores(f: dict, st: Settings = NOMINAL) -> tuple[dict[str, float | None], list[ScorePoint]]:
    vals, ok = _values(f, st), available(f)
    subs: dict[str, float | None] = {k: (0.0 if ok[k] else None) for k in SUBSCORES}
    pts = []
    for it in ITEMS:
        if not ok[it.subscore]:
            continue
        if it.key == "sri_missing" and not f["sri_checked"] or it.key in ("no_csp", "no_hsts") and not f["headers_checked"]:
            continue
        p = _points(it, vals[it.key], st.threshold_scale)
        if p:
            subs[it.subscore] += p
            pts.append(ScorePoint(subscore=it.subscore, item=it.key, label=it.label, value=vals[it.key], points=p))
    return subs, pts


def aggregate(subs: dict[str, float | None], st: Settings = NOMINAL, keys=SUBSCORES) -> float | None:
    w = {k: st.weights[SUBSCORES.index(k)] for k in keys if subs.get(k) is not None}
    if not w:
        return None
    tot, p = sum(w.values()), st.power
    if abs(p - 1) < 1e-12:
        return sum(w[k] * subs[k] for k in w) / tot
    return (sum(w[k] * subs[k] ** p for k in w) / tot) ** (1 / p)


def evaluate(f: dict, st: Settings = NOMINAL) -> dict[str, float | None]:
    subs, _ = subscores(f, st)
    return {**subs, "privacy": aggregate(subs, st, PRIVACY), "security": subs["supply_chain"],
            "total": aggregate(subs, st)}


def validation() -> dict:
    """The expert-validation verdict (written by `score experts agree`); empty until then."""
    try:
        return json.loads(VALIDATION_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def risk_result(res: ScanResult, draws: int = 500) -> RiskResult:
    """Scorecard for one scan, with a 90% interval from the same perturbations as the sensitivity analysis."""
    from .sensitivity import interval
    f = features(res)
    subs, pts = subscores(f)
    out = evaluate(f)
    lo_hi = interval(f, draws=draws)
    val = validation()
    passed = bool(val.get("passed"))
    r1 = lambda x: None if x is None else round(x, 1)
    missing = [k for k in SUBSCORES if subs[k] is None]
    return RiskResult(url=res.url, version=VERSION, subscores={k: v for k, v in subs.items() if v is not None},
                      privacy=r1(out["privacy"]), security=r1(out["security"]), draft_total=r1(out["total"]),
                      interval={k: [r1(a), r1(b)] for k, (a, b) in lo_hi.items()}, points=pts, missing=missing,
                      validated=passed, score=r1(out["total"]) if passed else None,
                      validation_note=val.get("note") if passed else None,
                      reasons=[f"{LABELS[p.subscore]}: +{p.points} ({p.label}: {p.value:g})" for p in pts])
