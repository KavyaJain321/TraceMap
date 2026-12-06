# Running the study: parallel runner, stability check

## Full study run

Once `python -m tracemap corpus agree` has written `data/corpus/study_1500.csv`:

```
python -m tracemap pilot data/corpus/study_1500.csv --name study_1500 --workers 4 --interleave --no-leak
```

| Flag | What it does |
|---|---|
| `--workers 4` | Scans 4 sites at once. Each site gets its own process and its own Chromium; the analysis is CPU-heavy, so separate processes do not slow each other down. Each worker waits `--delay` seconds (default 5) after its site. No site is scanned by two workers at once. |
| `--interleave` | Takes sites round-robin across sectors, so a run that stops early is still balanced. |
| `--no-leak` | Passive. Drop this flag only after ethics approval. Without `TRACEMAP_ETHICS_APPROVAL` set, form tests on real sites are switched off anyway. |
| `--retry-errors` | After a run, scans the failed sites again (not the bot-blocked ones). The newest row for a site replaces the old one. |

**Stopping and restarting**
- Stop at any time with Ctrl+C. At most 4 sites are lost, and running the same command again
  carries on where it stopped.
- If a worker process crashes, its site is recorded as an error, the pool restarts, and the run
  continues.

**Watching progress**
- The **Sector dashboard** shows "Still running: N of M sites done, about X left" and refreshes
  itself.
- `var/pilot/<run>/progress.json` holds the same numbers.
- The log file prints one line per site, with an ETA.

**Resources**
- Four workers use four Chromium instances. Close other heavy programs while the run goes.
- The laptop must stay awake.
- A full scan stores about 6 MB, so 1,500 sites need about 10 GB under `var/`.

## Check on the pilot: 4 workers against one at a time (6 Dec 2026)

The 50-site pilot was scanned again with the same settings as `pilot_50_full` (full mode, passive),
this time with `--workers 4 --interleave`, then compared:
`python -m tracemap stability pilot_50_full pilot_50_par`. The two runs started about 4 hours apart.

| Run | Completed | Blocked | Errors | Median s/site | Wall time | Effective speed-up |
|---|---|---|---|---|---|---|
| `pilot_50_full` (one at a time) | 48 | 1 (AJIO) | 1 (PNB) | 132 | 112 min | 1.0x |
| `pilot_50_par` (4 workers) | 48 | 1 (AJIO) | 1 (PNB) | 180 | 54 min | 3.4x |

**Speed**
- The run took 54 minutes instead of 112, so it was **2.1 times faster** by the clock.
- Each site took longer (median 180 s instead of 132 s), because 4 browsers share the laptop.
- One site, Careers360, ran past the 8-minute limit under load. A `--retry-errors` pass took 4.5 more
  minutes, and those minutes are counted in the 54.
- **Estimate for the study:** about 27 hours for 1,500 sites, and about 3.5 hours for each run of the
  200-site stability subset. Expect about 2% of sites to need the retry pass.

**Results**
- **Same companies:**
  - Tracking domains per site: median Jaccard overlap 1.0, mean 0.97, identical on 75% of sites.
  - Third-party domains: median 1.0, mean 0.96.
- **Same numbers:**
  - Tracker count: ICC(2,1) 0.994 (95% CI 0.974–0.999), Kendall's W 0.995.
  - Third-party count: ICC(2,1) 0.993.
  - Sector medians within 1 tracking domain: banking 11 and 10, health 15 and 15.5; the other sectors are identical.
- **Same verdicts:**
  - Every dashboard issue agreed on at least 96% of sites (Fleiss' kappa 0.91–1.0).
  - The weakest is "Unchecked scripts on login/payment page" (18 and 16 sites). It depends on which
    inner pages are picked, and that changes with the site's links.
- **ID links move the most:** median Jaccard 0.73, identical on 29% of sites.
  - The verdict "this site shares IDs" stays the same on 98% of sites.
  - The individual links differ, because ad auctions pick different partners on each visit.
  - Report graph results with this in mind. The 3 stability runs will measure it properly.
- **One outlier, IRCTC:** 11 tracking domains in the first run, 4 in the second. Both scans loaded the
  same 5 pages, but the second made 532 requests instead of 858 and took 341 s instead of 146 s.
  - The site was slow, so ad scripts that load late did not appear within the time each page is
    watched.
  - The stability runs will show whether this is load or day-to-day change.

**Bug found by the check:**
- pnbindia.in's TLS certificate had expired, so no page loaded.
- Both runs had still recorded it as a completed scan with 0 trackers.
- Scans where every page fails are now errors ("page did not load: net::ERR_CERT_DATE_INVALID").
  There is a test for this, and the pilot numbers are corrected (`docs/pilot_results.md`).

**Conclusion:** the parallel runner measures the same thing as the one-at-a-time runner, at about
twice the speed. Use `--workers 4` for the study.

The full report is in
`var/pilot/pilot_50_par/stability_pilot_50_full_vs_pilot_50_par.md`.

## Stability subset (200 sites × 3 runs)

```
python -m tracemap corpus subset                      # data/corpus/stability_200.csv: 40 per sector, spread over the popularity bands, seed 20261206
python -m tracemap pilot data/corpus/stability_200.csv --name stab_r1 --workers 4 --no-leak
python -m tracemap pilot data/corpus/stability_200.csv --name stab_r2 --workers 4 --no-leak
python -m tracemap pilot data/corpus/stability_200.csv --name stab_r3 --workers 4 --no-leak
python -m tracemap stability stab_r1 stab_r2 stab_r3
```

Leave at least a day between the repeat runs, so that they measure normal day-to-day change.

`stability` compares only the sites that completed in every run and were not bot-blocked:

| Question | Measure |
|---|---|
| Same companies? | Jaccard overlap per site of third-party domains, tracking domains and cross-company ID links: median, IQR, mean and the share of identical sets |
| Same numbers? | ICC(2,1) (two-way random, absolute agreement; Shrout & Fleiss 1979) for tracker and third-party counts, with a 95% bootstrap CI over sites; Kendall's W for the site ranking |
| Same verdicts? | Fleiss' kappa and the share of sites where all runs agree, for every dashboard issue |
| What moves? | The least stable sites, and the tracking domains seen in only one run |
| How fast? | Per run: wall-clock time while scans were running (idle pauses over 2 minutes, e.g. before a retry pass, left out) and the effective speed-up (summed scan time ÷ wall time) |

The statistics are pure Python and are tested against published values:
- ICC: Shrout & Fleiss (1979), Table 2 (ICC(2,1) = 0.29);
- Fleiss' kappa: the standard worked example (κ = 0.210);
- Kendall's W: checked against its relation to the mean Spearman correlation.

Code: `tracemap/measure/pilot.py`, `tracemap/measure/stability.py`, and `stability_subset` in
`tracemap/measure/corpus.py`. Tests: `tests/test_parallel_runner.py`, `tests/test_stability.py`.
