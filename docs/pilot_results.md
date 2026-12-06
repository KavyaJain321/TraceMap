# Pilot results (2026-10-07)

Run: `python -m tracemap pilot data/corpus/pilot_50.csv --quick --no-leak` (passive: no form typing,
which waits for ethics approval). Phone emulation, landing page + 2 inner pages, no cookie choice.
Convenience sample of 10 well-known sites per sector — for testing the pipeline, **not** for claims.
Live view: **Sector dashboard** page in the app (`#/pilot/pilot_50`); raw rows in `var/pilot/pilot_50/results.csv`.

| | Sites | Completed | Median tracking domains | Max | Cookie banner |
|---|---|---|---|---|---|
| Government | 10 | 10 | 2 | 13 (MyGov) | 2 |
| Banking | 10 | 10 | 10 | 19 (HDFC Bank) | 3 |
| Health | 10 | 10 | 14.5 | 18 | 1 |
| E-commerce | 10 | 9 (AJIO blocked us) | 15 | 42 (Croma) | 2 |
| Education | 10 | 10 | 16.5 | 18 | 0 |
| **All** | 50 | 49 | 13 | — | 8 of 49 |

Other signals:
- 48 of 49 completed sites loaded at least one tracker before any cookie choice.
- 8 of 49 load a known session-recording tool (FullStory, Hotjar, Crazy Egg, ContentSquare),
  including Axis Bank, Fortis Healthcare and Narayana Health (capability, not proof of recording).
- 20 of 49 use Indian-founded martech per the draft India list: CleverTap 10, WebEngage 5, MoEngage 2,
  VWO 2, Colombia 2, Last9 1 (CleverTap and MoEngage now have US headquarters; domains checked by a
  first coder on 6 Dec 2026, second coder pending).
- Before review, 69 of 790 third-party appearances (8.7%) were on **no** list. A first-coder review
  (6 Dec 2026, `docs/unlisted_review.md`) sorted the 58 domains into: site-owned domain families
  (e.g. axisbank.com for axis.bank.in, myntassets.com for Myntra), government shared services
  (Bhashini, DigiLocker, API Setu), functional Indian vendors (chatbots, consent manager, CDNs) and
  6 tracking vendors missing from every list (RudderStack ×3, Algolia Radar, Last9, CognitiveUX,
  fluct/Docomo, ip-api). After adding them to the India list, 3 of 764 appearances stay unknown
  (third-party count fell because site-owned domains now count as the site itself).
  **Caveat:** this list was built from the pilot itself, so the 0.4% is not a coverage result; the
  main study must measure coverage on sites not used to build the list.
- Possible cross-company ID sharing on 33 sites, **unconfirmed** (quick scans use one visitor). (Was 36 before two
  analysis fixes on 8 Oct and 6 Dec 2026: sandboxed-frame storage and `.bank.in` bank domains; re-analysed from the saved crawls.)

- **Vulnerable JavaScript libraries** (re-analysed 6 Dec 2026, `docs/security_checks.md`): 31 of 49 sites load a
  library version with published CVEs; 16 with CVSS >= 7; 5 run jQuery < 3.5.0, whose CVE-2020-11023 is on
  CISA's known-exploited list (e.g. rbi.org.in from its own server). Passive: versions read from the scripts.
  Checked against the official retire.js tool on the same 5,935 files: same verdict on all 49 sites (kappa 1.0).

Operational lessons:
- Median 22.8 s per site in quick mode; one site (epfindia.gov.in) froze the page → added hard
  timeouts on every in-page call and a per-scan budget.
- SBI moved to `sbi.bank.in` (RBI `.bank.in` migration): the study corpus must track new bank domains.
- Only 1 of 50 sites showed a bot check to a passive, non-evasive browser.

## Full re-scan with A/B/A2 profiles (6 Dec 2026)

**Run:** `python -m tracemap pilot data/corpus/pilot_50.csv --name pilot_50_full --no-leak`. The
scan was still passive. Each site got the landing page plus 4 inner pages, each loaded with
profiles A, B and A2 for the shared-ID test. The raw rows are in
`var/pilot/pilot_50_full/results.csv`.

**Time:** the whole run took 112 minutes, from the start of the first scan to the end of the last. The median site took 131 s, and the slowest median was
157 s (e-commerce).

| | Completed | Median tracking domains | Max | Cookie banner | Sites with cross-company ID links |
|---|---|---|---|---|---|
| Government | 10 | 2 | 13 (MyGov) | 2 | 0 |
| Banking | 9 (PNB did not load) | 11 | 24 (Axis Bank) | 4 | 4 |
| Health | 10 | 15 | 22 (Practo) | 1 | 9 |
| E-commerce | 9 (AJIO blocked us) | 20 | 61 (Nykaa) | 2 | 6 |
| Education | 10 | 16.5 | 20 (BYJU'S) | 0 | 8 |
| **All** | 48 | 13.5 | | 9 of 48 | 27 of 48 |

- **PNB corrected (6 Dec 2026):** pnbindia.in's TLS certificate had expired, so no page loaded. The
  pipeline used to record such a scan as done with 0 trackers; it now records an error
  ("page did not load: net::ERR_CERT_DATE_INVALID"). The site was rescanned and the table corrected:
  banking went from 10 completed sites with a median of 10 to 9 with a median of 11.
- **More tracking domains than the quick run:** e-commerce went from a median of 15 to 20, and
  Nykaa from 42 to 61. The cause is the extra inner pages.
- **The A/B/A2 test cuts ID links sharply:** the quick run counted 480 shared-ID edges on 38 sites;
  this run keeps 192 edges on 27 sites.
- **Follow-up work:** the corpus-level graph from this run is in `docs/id_graph.md`, and the
  300-edge labelling sheet in `docs/edge_labelling.md`.
