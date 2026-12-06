"""Study corpus: sample ~1,500 Indian sites (5 sectors) from the Chrome UX Report India list.

    python -m tracemap corpus fetch            # download the pinned CrUX month (records sha256)
    python -m tracemap corpus build            # candidates -> data/corpus/study_candidates.csv
    python -m tracemap corpus agree            # after two coders filled the sheet: kappa + final list

Method (docs/corpus.md):
1. CrUX India origins -> registrable domain (eTLD+1), keeping the best rank bucket.
2. Screen out adult, piracy and gambling sites and opted-out sites.
3. Candidate sector from (a) official suffixes (.gov.in, .nic.in, .ac.in, .bank.in, ...),
   (b) keywords in the domain name, (c) a hand-made brand seed list (big brands carry no
   keyword: amazon.in, myntra.com). The auto label is only a suggestion.
4. Per sector, draw candidates evenly across four popularity bands with a fixed seed,
   oversampling so ~300 per sector survive the coders' checks.
5. Two coders label every candidate independently; Cohen's kappa is reported and only
   sites both coders put in the same sector enter the study list.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import random
import re
import time
from collections import Counter, defaultdict
from pathlib import Path

from ..config import opted_out
from ..util.domains import etld1

CRUX_MONTH = "202610"
CRUX_URL = f"https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/country/in/{CRUX_MONTH}.csv.gz"
RAW = Path("data/raw/crux") / f"in_{CRUX_MONTH}.csv.gz"
CORPUS = Path("data/corpus")
SEED_FILE = CORPUS / "seed_brands.csv"
CANDIDATES = CORPUS / "study_candidates.csv"
STUDY = CORPUS / "study_1500.csv"
SECTORS = ["government", "banking", "health", "ecommerce", "education"]
RANDOM_SEED = 20261206

# popularity bands (CrUX ranks are buckets; order within a bucket is meaningless)
BANDS = {"top10k": (1000, 5000, 10000), "top50k": (50000,), "top100k": (100000,), "top1m": (500000, 1000000)}

# priority order matters: a .gov.in hospital is a government site
RULES: list[tuple[str, str, re.Pattern]] = [
    ("government", "suffix", re.compile(r"\.(gov|nic)\.in$|^(gov|nic)\.in$")),
    ("banking", "suffix", re.compile(r"\.(bank|fin)\.in$")),
    ("education", "suffix", re.compile(r"\.(ac|edu|res)\.in$|\.edu$")),
    ("banking", "keyword", re.compile(r"bank|finserv|nbfc|mutualfund|amc\b")),
    ("health", "keyword", re.compile(r"hospital|health|clinic|medic|pharma|diagnost|dental|ayurved|doctor|pathlab|nursinghome")),
    ("education", "keyword", re.compile(r"universit|college|school|academy|coaching|institute|vidyalaya|vidyapeeth")),
    ("ecommerce", "keyword", re.compile(r"shop|store|mart\b|mart\.|kart|bazaar|bazar|cart|deals|mall\b")),
]
# sites a research ethics committee would not want us to visit
EXCLUDE = re.compile(
    r"sex|porn|xxx|xvideo|xnxx|nude|hentai|escort|chudai|bhabhi|adult|"
    r"torrent|movierulz|tamilrockers|filmy(zilla|wap|hit|meet)|9xmovie|bolly4u|123movie|isaimini|moviesda|"
    r"satta|matka|casino|betting|1xbet|bet365|dafabet|parimatch|stake\.|lottery")


def fetch() -> None:
    import httpx

    RAW.parent.mkdir(parents=True, exist_ok=True)
    r = httpx.get(CRUX_URL, follow_redirects=True, timeout=120)
    r.raise_for_status()
    RAW.write_bytes(r.content)
    meta = {"url": CRUX_URL, "fetched": time.strftime("%Y-%m-%d"), "sha256": hashlib.sha256(r.content).hexdigest(),
            "license": "CC BY 4.0 (zakird/crux-top-lists, Chrome UX Report)"}
    (RAW.parent / "manifest.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    print(f"saved {RAW} ({len(r.content) / 1e6:.1f} MB)")


def load_crux(path: Path = RAW) -> dict[str, tuple[int, str]]:
    """eTLD+1 -> (best rank bucket, an origin with that rank)."""
    best: dict[str, tuple[int, str]] = {}
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            d, rk = etld1(row["origin"]), int(row["rank"])
            if d and (d not in best or rk < best[d][0] or (rk == best[d][0] and row["origin"].startswith("https://www."))):
                best[d] = (rk, row["origin"])
    return best


def band_of(rank: int) -> str:
    return next(b for b, ranks in BANDS.items() if rank in ranks or rank <= max(ranks))


# keyword candidates only on Indian or generic endings: cheap gTLDs (.shop, .icu, .xyz, ...) are full of
# scam shops and look-alike domains, and foreign ccTLDs (.ae, .uk) are not Indian sites
KEYWORD_TLDS = re.compile(r"\.(in|com|org|net|edu|co|info)$")
NOT_SECTOR = re.compile(r"questionbank|databank|bankai|foodbank|bloodbank")


def auto_sector(domain: str, seeds: dict[str, str]) -> tuple[str | None, str]:
    """(sector, rule) where rule is seed | suffix | keyword. Keywords are matched in the
    site's own name (not its ending), so 'xyz.store' does not count as a shop."""
    if domain in seeds:
        return seeds[domain], "seed"
    name = domain.split(".")[0]
    for sector, kind, rx in RULES:
        if kind == "suffix":
            if rx.search(domain):
                return sector, kind
        elif KEYWORD_TLDS.search(domain) and rx.search(name) and not NOT_SECTOR.search(name):
            return sector, kind
    return None, ""


def load_seeds() -> dict[str, str]:
    if not SEED_FILE.exists():
        return {}
    with SEED_FILE.open(encoding="utf-8") as f:
        return {etld1(r["domain"]) or r["domain"]: r["sector"] for r in csv.DictReader(r for r in f if not r.startswith("#"))}


def sample(best: dict[str, tuple[int, str]], seeds: dict[str, str], per_sector: int = 400,
           seed: int = RANDOM_SEED) -> tuple[list[dict], dict]:
    pools: dict[str, dict[str, list]] = {s: defaultdict(list) for s in SECTORS}
    stats = Counter()
    for d, (rk, origin) in sorted(best.items()):
        if EXCLUDE.search(d):
            stats["excluded_adult_piracy_gambling"] += 1
            continue
        if opted_out(d):
            stats["excluded_opt_out"] += 1
            continue
        sector, rule = auto_sector(d, seeds)
        if not sector:
            continue
        pools[sector][band_of(rk)].append({"domain": d, "origin": origin, "rank": rk, "band": band_of(rk),
                                           "auto_sector": sector, "rule": rule})
    rng = random.Random(seed)
    rows: list[dict] = []
    alloc: dict = {}
    for s in SECTORS:
        # seeds are always kept (they are the well-known sites the sector cannot be studied without)
        chosen = [r for b in BANDS for r in pools[s][b] if r["rule"] == "seed"]
        rest = {b: [r for r in pools[s][b] if r["rule"] != "seed"] for b in BANDS}
        need = max(per_sector - len(chosen), 0)
        # even split across bands; a band that runs short passes its quota to the next ones
        bands = list(BANDS)
        quota = {b: need // len(bands) + (1 if i < need % len(bands) else 0) for i, b in enumerate(bands)}
        carry = 0
        for b in bands:
            want = quota[b] + carry
            pool = sorted(rest[b], key=lambda r: r["domain"])
            take = rng.sample(pool, min(want, len(pool)))
            carry = want - len(take)
            chosen += take
        if carry:  # top-up from any band with spare candidates, most popular first
            left = [r for b in bands for r in sorted(rest[b], key=lambda r: r["domain"]) if r not in chosen]
            chosen += left[:carry]
        alloc[s] = {"candidates": sum(len(v) for v in pools[s].values()), "drawn": len(chosen),
                    "by_band": dict(Counter(r["band"] for r in chosen))}
        rows += sorted(chosen, key=lambda r: (r["rank"], r["domain"]))
    return rows, {"filtered": dict(stats), "sectors": alloc}


def build(per_sector: int = 400) -> None:
    best = load_crux()
    seeds = load_seeds()
    rows, info = sample(best, seeds, per_sector)
    CORPUS.mkdir(parents=True, exist_ok=True)
    cols = ["domain", "origin", "rank", "band", "auto_sector", "rule", "coder1", "coder2", "notes"]
    with CANDIDATES.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({**r, "coder1": "", "coder2": "", "notes": ""})
    info.update({"crux_month": CRUX_MONTH, "domains_in_crux": len(best), "random_seed": RANDOM_SEED,
                 "seed_brands": len(seeds), "built": time.strftime("%Y-%m-%d")})
    (CORPUS / "study_candidates.meta.json").write_text(json.dumps(info, indent=1), encoding="utf-8")
    print(json.dumps(info, indent=1))
    print(f"wrote {CANDIDATES} ({len(rows)} rows). Coders: fill coder1/coder2 with a sector or 'none'.")


def cohen_kappa(a: list[str], b: list[str]) -> float:
    n = len(a)
    if not n:
        return float("nan")
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def agree(per_sector: int = 300) -> None:
    with CANDIDATES.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    done = [r for r in rows if r["coder1"].strip() and r["coder2"].strip()]
    if not done:
        print("No rows have both coder1 and coder2 filled yet.")
        return
    norm = lambda v: v.strip().lower()
    k = cohen_kappa([norm(r["coder1"]) for r in done], [norm(r["coder2"]) for r in done])
    agreed = [r for r in done if norm(r["coder1"]) == norm(r["coder2"]) and norm(r["coder1"]) in SECTORS]
    disagreed = [r for r in done if norm(r["coder1"]) != norm(r["coder2"])]
    by = defaultdict(list)
    for r in agreed:
        by[norm(r["coder1"])].append(r)
    # keep the seed brands, then a seeded random draw (not the most popular: that would undo the bands)
    rng = random.Random(RANDOM_SEED)
    final = []
    for s in SECTORS:
        seeds_s = [r for r in by[s] if r["rule"] == "seed"]
        others = sorted((r for r in by[s] if r["rule"] != "seed"), key=lambda r: r["domain"])
        rng.shuffle(others)
        chosen = (seeds_s + others)[:per_sector]
        # random order within the sector (seeded), not by rank: a run stopped early (or read while it is
        # still going) is then a random part of the sample, not mostly the most popular sites
        rng.shuffle(chosen)
        final += chosen
    with STUDY.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "sector", "name", "rank", "band"])
        for r in final:
            w.writerow([r["origin"] + "/", norm(r["coder1"]), r["domain"], r["rank"], r["band"]])
    print(f"labelled by both: {len(done)} of {len(rows)}; Cohen's kappa = {k:.3f}")
    print(f"agreed in a sector: {len(agreed)}; disagreements to discuss: {len(disagreed)}")
    print("per sector in study list:", {s: min(len(by[s]), per_sector) for s in SECTORS})
    print(f"wrote {STUDY}")


STABILITY = CORPUS / "stability_200.csv"


def stability_subset(rows: list[dict], n: int = 200, seed: int = RANDOM_SEED) -> list[dict]:
    """Sites for the repeat-scan stability check: an equal share per sector, spread evenly over the
    popularity bands within each sector (a band short of sites gives its share to the others)."""
    rng = random.Random(seed)
    by: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for r in sorted(rows, key=lambda r: r["url"]):
        by[r["sector"]][r.get("band", "")].append(r)
    sectors = sorted(by)
    out = []
    for i, sec in enumerate(sectors):
        want = n // len(sectors) + (1 if i < n % len(sectors) else 0)
        bands = {b: rng.sample(v, len(v)) for b, v in sorted(by[sec].items())}
        picked: list[dict] = []
        while len(picked) < want and any(bands.values()):
            for b in sorted(bands):  # one per band per round
                if bands[b] and len(picked) < want:
                    picked.append(bands[b].pop())
        out += picked
    return out


def subset(n: int = 200) -> None:
    if not STUDY.exists():
        print(f"{STUDY} does not exist yet: run `python -m tracemap corpus agree` first.")
        return
    with STUDY.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    chosen = stability_subset(rows, n)
    with STABILITY.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(chosen)
    counts = Counter((r["sector"], r.get("band", "")) for r in chosen)
    print(f"wrote {STABILITY} ({len(chosen)} sites, seed {RANDOM_SEED}): " +
          ", ".join(f"{s} {sum(v for (ss, _), v in counts.items() if ss == s)}" for s in sorted({s for s, _ in counts})))


def main(args) -> None:
    {"fetch": fetch, "build": lambda: build(args.per_sector), "agree": lambda: agree(),
     "subset": lambda: subset(args.n)}[args.command]()
