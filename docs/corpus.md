# Corpus plan (Indian websites)

- **Pilot (week 6):** `data/corpus/pilot_50.csv`, a convenience sample of 10 well-known public
  sites per sector. Purpose: measure real per-site cost, block rates and consent-banner handling.
  Not used for research claims.
- **Study corpus (second half):** ~1,500 sites, ~300 per sector (government, banking, health,
  e-commerce, education/ed-tech), sampled from the Chrome UX Report India list
  (`zakird/crux-top-lists`, `data/country/in/<YYYYMM>.csv.gz`, CC BY 4.0, pin the month).
  - Ranks are buckets (1K, 5K, 10K, 50K, 100K, ...) shuffled within each bucket: sample within
    buckets and use the bucket as an ordered covariate.
  - Sector labels: suffix hints (`.gov.in`, `.nic.in`, `.ac.in`, `.edu.in`) plus official
    directories (IGOD for government, RBI bank lists, UGC lists), then **two coders** label every
    site; report Cohen's kappa.
  - Screen out adult and piracy sites (present in the top buckets).
- Re-run in a second wave after the DPDP Act's core duties apply (~May 2027) if the timeline allows.

## How the candidate list was built (6 Dec 2026)

```
python -m tracemap corpus fetch     # CrUX India 202610 -> data/raw/crux/ (sha256 in manifest.json)
python -m tracemap corpus build     # -> data/corpus/study_candidates.csv (+ .meta.json)
python -m tracemap corpus agree     # after coding -> kappa + data/corpus/study_1500.csv
```

- 1,000,000 CrUX origins -> **732,322 registrable domains** (best rank kept).
- Screened out: 15,481 adult / piracy / gambling domains (keyword rule in `tracemap/measure/corpus.py`),
  and anything in `data/corpus/optout.txt`.
- Candidate sector, in priority order: brand seed list (`data/corpus/seed_brands.csv`, 149 well-known
  sites, always kept) > official suffix (`.gov.in`/`.nic.in` government, `.bank.in`/`.fin.in` banking,
  `.ac.in`/`.edu.in`/`.res.in`/`.edu` education) > keyword in the site's own name (e.g. *hospital*,
  *bank*, *school*, *kart*). Keywords only count on Indian or generic endings (`.in`, `.com`, `.org`, ...):
  cheap endings such as `.shop`/`.icu` were full of scam shops and look-alike domains.
- 400 candidates per sector (2,000 total), split evenly across four popularity bands
  (top 10K, 50K, 100K, 1M); a band that runs short passes its quota to the next. Random seed 20261206.
  Oversampling allows for sites the coders reject, so that ~300 per sector remain.
- **Known bias:** sites whose names carry no sector word and are not in the seed list (e.g. a
  shop called "bewakoof") can only enter via the seed list. Report this as a limitation; the
  seed list and the keyword rules are published with the data.

## Coding instructions (two coders, independently)

Open `data/corpus/study_candidates.csv` in Excel/Sheets. For every row, open the origin in a normal
browser, look at the home page only, and write in **coder1** (or **coder2**) one of:

| Code | Use when the site's main purpose is |
|---|---|
| `government` | a central/state/district government body, regulator or public-sector service portal (not a private "sarkari result" news site) |
| `banking` | a bank, small-finance/cooperative bank, NBFC, payment bank or card issuer (not loan-comparison or exam-prep "bank" sites) |
| `health` | a hospital, clinic, diagnostics lab, pharmacy or health-care booking service |
| `ecommerce` | selling goods online with a cart/checkout (not a blog, not a single-product landing page) |
| `education` | a school, college, university, coaching institute or ed-tech platform |
| `none` | anything else, a dead/parked site, a scam or look-alike site, or a non-Indian site |

Rules: do not look at the other coder's column; do not log in or fill forms; if unsure, write the
best code and a word in **notes**. Then run `python -m tracemap corpus agree`: it reports Cohen's
kappa (target >= 0.8) and writes the agreed sites to `data/corpus/study_1500.csv`. Discuss the
listed disagreements, fix one column only if a coder made a slip (not to force agreement), and
record the final kappa before discussion in the report.

## Result of the coding (6 Dec 2026, AI coder agents)

The two coders were **AI agents, not people**. They worked from a one-GET snapshot of each home page
(title, description, `<h1>`), not from the page in a browser. See `docs/ai_assisted_labelling.md`.

- **Cohen's κ = 0.724** over all 2,000 rows, short of the 0.8 target.
- Both coders gave the same sector for **1,119 rows**, and 448 rows disagree. The main splits were
  ecommerce/none, ecommerce/health (online pharmacies), government/banking (public-sector banks) and
  government/none. These have not yet been discussed or adjudicated.
- **The study list has 1,050 sites**: government 90, banking 174, health 198, ecommerce 288 and
  education 300.
- **The order of `study_1500.csv` is random within each sector** (seeded). A run that is stopped
  early is then a random part of the sample, not mostly the most popular sites. The file name is
  kept for the commands.
