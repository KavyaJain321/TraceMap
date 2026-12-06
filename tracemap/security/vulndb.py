"""Vulnerability facts for library advisories: CVSS (from OSV.dev), CISA KEV (known exploited),
EPSS (FIRST.org exploit-probability). Only advisory IDs (CVE-..., GHSA-...) are sent to these
services; nothing about the scanned site. Answers are cached under data/raw/vulncache/ with the
date fetched, so a study can be re-run on the same snapshot.
"""

from __future__ import annotations

import json
import math
import re
import time
from functools import lru_cache
from pathlib import Path

KEV_FILE = Path("data/raw/kev/known_exploited_vulnerabilities.json")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
RETIRE_URL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json"
CACHE = Path("data/raw/vulncache")
OSV_URL = "https://api.osv.dev/v1/vulns/{id}"
EPSS_URL = "https://api.first.org/data/v1/epss"
UA = {"User-Agent": "TraceMap-research/1.0"}


# ---------------------------------------------------------------- CVSS v3.x base score
_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
      "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0.0}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """Base score of a CVSS:3.0/3.1 vector (FIRST specification, section 7.1)."""
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        iss = 1 - (1 - _W["CIA"][m["C"]]) * (1 - _W["CIA"][m["I"]]) * (1 - _W["CIA"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if changed else 1) * (impact + expl), 10))


def rating(score: float | None) -> str | None:
    if score is None:
        return None
    return "None" if score == 0 else "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical"


# ---------------------------------------------------------------- KEV
@lru_cache(maxsize=1)
def kev() -> dict[str, dict]:
    if not KEV_FILE.exists():
        return {}
    data = json.loads(KEV_FILE.read_text(encoding="utf-8"))
    return {v["cveID"]: {"date_added": v.get("dateAdded"), "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                         "catalog": data.get("catalogVersion")} for v in data.get("vulnerabilities", [])}


# ---------------------------------------------------------------- OSV + EPSS (cached)
def _cache_path(kind: str, key: str) -> Path:
    return CACHE / kind / (re.sub(r"[^A-Za-z0-9_.-]", "_", key) + ".json")


def osv_record(vid: str, online: bool = True) -> dict | None:
    p = _cache_path("osv", vid)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8")) or None
    if not online:
        return None
    import httpx

    try:
        r = httpx.get(OSV_URL.format(id=vid), timeout=20, headers=UA)
    except httpx.HTTPError:
        return None
    rec = r.json() if r.status_code == 200 else {}
    if r.status_code in (200, 404):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({**rec, "_fetched": time.strftime("%Y-%m-%d")} if rec else {}), encoding="utf-8")
    return rec or None


def cvss_for(ids: list[str], online: bool = True) -> dict:
    """Best CVSS for an advisory, trying its GHSA id first (GitHub reviews library advisories), then CVEs."""
    for vid in sorted(ids, key=lambda i: not i.startswith("GHSA")):
        rec = osv_record(vid, online)
        if not rec:
            continue
        sev = {s.get("type"): s.get("score") for s in rec.get("severity", [])}
        label = (rec.get("database_specific") or {}).get("severity")
        v3 = sev.get("CVSS_V3")
        if v3:
            score = cvss3_score(v3)
            return {"vector": v3, "score": score, "rating": rating(score), "source": f"OSV {vid}"}
        if sev.get("CVSS_V4"):
            return {"vector": sev["CVSS_V4"], "score": None, "rating": label.title() if label else None, "source": f"OSV {vid}"}
        if label:
            return {"vector": None, "score": None, "rating": label.title(), "source": f"OSV {vid}"}
    return {}


def epss(cves: list[str], online: bool = True) -> dict[str, dict]:
    out, missing = {}, []
    for c in dict.fromkeys(cves):
        p = _cache_path("epss", c)
        if p.exists():
            out[c] = json.loads(p.read_text(encoding="utf-8"))
        else:
            missing.append(c)
    if missing and online:
        import httpx

        for i in range(0, len(missing), 80):
            chunk = missing[i:i + 80]
            try:
                r = httpx.get(EPSS_URL, params={"cve": ",".join(chunk)}, timeout=30, headers=UA)
                rows = r.json().get("data", []) if r.status_code == 200 else None
            except (httpx.HTTPError, ValueError):
                rows = None
            if rows is None:
                continue
            got = {d["cve"]: {"epss": float(d["epss"]), "percentile": float(d["percentile"]), "date": d.get("date")} for d in rows}
            for c in chunk:
                rec = got.get(c, {"epss": None, "percentile": None, "date": time.strftime("%Y-%m-%d")})
                p = _cache_path("epss", c)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps(rec), encoding="utf-8")
                out[c] = rec
    return out


def fetch_feeds() -> None:
    """Download the retire.js signatures and the CISA KEV catalogue (the two offline inputs)."""
    import hashlib

    import httpx

    for url, path in ((RETIRE_URL, Path("data/raw/retire/jsrepository-v4.json")), (KEV_URL, KEV_FILE)):
        r = httpx.get(url, timeout=60, headers=UA, follow_redirects=True)
        r.raise_for_status()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(r.content)
        (path.parent / "manifest.json").write_text(json.dumps(
            {"url": url, "fetched": time.strftime("%Y-%m-%d"), "sha256": hashlib.sha256(r.content).hexdigest()}, indent=1),
            encoding="utf-8")
        print(f"saved {path} ({len(r.content) / 1e6:.2f} MB)")
