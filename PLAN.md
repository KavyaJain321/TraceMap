# TraceMap: Build Plan (revised 2026-10-07)

> Read `CONTEXT.md` first. This revision applies the panel review (`PANEL_REVIEW.md`) and the
> open-source reuse research (`reports/TraceMap open source reuse plan.md`). The project is
> split into two halves to match the college reviews: **first half (~45%) = a working tool on
> any website + a 50-site pilot**, **second half = the validated research study**.

## Guiding principles

- **The study is the contribution; the tool is the method.** Lead with the Indian measurement,
  not with "new detectors".
- **Reuse, don't rebuild:** public lists and data at runtime, DuckDuckGo autoconsent vendored,
  TRC's API list adapted (Apache-2.0), Leaky Forms / Englehardt methods reimplemented from papers.
- **Evidence, not certainty:** every edge and leak has a confidence and links to the captured request.
- **Interpretable, classic ML only, and only where real labels exist.**
- **Decoupled stages** via `tracemap/contracts.py`; stages 2-5 run on stored crawls
  (`python -m tracemap analyze`) so three people can work without a browser.

## Repository layout (as built)

See `README.md#layout`. Data contracts live in `tracemap/contracts.py`
(CrawlRecord â†’ DetectedParty / RiskyScript â†’ SiteGraph / CollusionEdge â†’ LeakReport / LeakEvent â†’ ScanResult).
Changes vs the original contracts: per-profile `Visit`s (A, B, A2, L), `post_data`, initiator
stacks, `APICall` log, cookie setter attribution, `PageVisit.status` (blocked/timeout), leak
`matched`/`where`/`field_typed_at` for the proof view, `RiskResult.score = None` until validated.

---

## FIRST HALF: mid-semester review (target ~week 7)

| # | Phase | Status | Owner |
|---|---|---|---|
| 0 | Setup: repo, contracts, storage, threat model, ethics draft | **Done** (`docs/threat_model.md`, `docs/ethics_protocol.md`). **Action: submit ethics form now.** | All |
| 1 | Crawler: Playwright + raw CDP, mobile emulation, A/B/A2 profiles, landing + 4 subpages, initiators, POST bodies, cookies with setter, storage, JS API hooks, consent modes (autoconsent), bot-wall detection | **Done** | Kavya |
| 1b | Testbed on `*.localhost` with ground truth | **Done** | Kavya |
| 2 | Detection: TDS, TrackerDB, Disconnect, third-party-web owners/categories (majority vote), EasyPrivacy/EasyList/IndianList/AdGuard rule matching, TDS CNAME map, India supplement v0, behaviour flags (canvas/audio/webgl/font/webrtc fingerprinting, form reads, key listeners) | **Done** (India supplement needs 2-coder verification) | Nityavardhan |
| 3 | Leak tracer v1: field finder (incl. iframes), canary typing with no-submit guard, 3-layer encoding/hash pool (~48k variants), source-field attribution | **Done** | Kartik |
| 4 | UI: scan + live progress, case file (stamp, ledger, findings + proof drawer), leak replay, ID-sharing map, companies table; FastAPI with SSE + SSRF guard | **Done** | Kartik + Kavya |
| 4b | Basic per-site graph: inclusion, redirects, shared-ID edges with A/B/A2 confirmation | **Done** | Krati |
| 5 | Pilot: `data/corpus/pilot_50.csv`, `python -m tracemap pilot` | **Done (passive run, 49/50 sites; see `docs/pilot_results.md`)**. Form-test pilot after ethics approval | Krati + all |

**Mid-review demo:** see `README.md#mid-semester-demo-script`.

### Remaining first-half to-dos
Status 6 Dec 2026. Items marked **(team)** need a person; the code side is done.
- [x] Ethics pack written: `docs/ethics_protocol.md` + ready-to-submit `docs/ethics_application.md`; ethics gate, opt-out list and no-submit rule enforced in code.
- [ ] **(team)** Sign and submit the ethics application through the guide; get the faculty legal-cell note on IT Act s.43/66; put the approval reference in `TRACEMAP_ETHICS_APPROVAL`.
- [x] Canary email via plus-addressing supported (`TRACEMAP_CANARY_EMAIL=team.mailbox@gmail.com` gives `team.mailbox+tm.<token>@gmail.com`).
- [ ] **(team)** Create the team mailbox and set `TRACEMAP_CANARY_EMAIL`; get a team-owned SIM and set `TRACEMAP_CANARY_PHONES`.
- [x] First coder pass on `data/lists/supplement/india.json`: all 65 entries have `check_1` with source URLs (6 Dec 2026); the 58 pilot domains no list knew are reviewed in `docs/unlisted_review.md`.
- [ ] **(team)** Second coder: re-check each entry, then set `verified: true`.
- [x] TRC "measuring stick" run on the testbed: 10/10 APIs matched; hooks added (`docs/trc_crosscheck.md`).
- [x] Run the 50-site pilot; record per-site time, block rate per sector, banner rate, fields found (done 7 Oct 2026, passive; see `docs/pilot_results.md`).
- [ ] **(team)** Install Docker Desktop and test `docker compose up`.

---

## SECOND HALF: end-semester review

| # | Phase | Owner |
|---|---|---|
| 6 | **ID-flow graph, research grade:** 300 hand-labelled candidate edges (2 coders, Îº) â†’ calibrated logistic-regression edge confidence; corpus-level graph; Leiden (graspologic-native, MIT) with 100 seeds + consensus; configuration-model nulls (z-score); NMI vs ownership partition (tests Bashir & Wilson 2018) | Krati |
| 7 | **Security checks:** retire.js repository + OSV.dev API (vulnerable JS libs); SRI on login/payment pages; CSP via MDN HTTP Observatory (npx); dangling script domains (whoisit/RDAP, passive only); `tracemap diff` script-inventory change detection (PCI DSS 6.4.3/11.6.1) | Nityavardhan |
| 8 | **Full study:** ~1,500 sites from CrUX India stratified by sector (see `docs/corpus.md`); 200-site Ã— 3 repeat stability subset; Blacklight-collector cross-check on 100 sites | Kavya + all |
| 9 | **Score + statistics:** transparent points scorecard (4 subscores) with Monte-Carlo/SALib sensitivity interval; expert ranking of 30 sites (3 raters, Krippendorff Î±); EBM leak-risk model trained on canary-verified labels; Kruskal-Wallis + Dunn (Holm), ÎµÂ², Cliff's Î´, negative-binomial GLM with popularity bucket | Krati + Kartik |
| 10 | **Full UI:** security panel, sector dashboard, evidence bundle (HAR + screenshots + JSON + SHA-256 manifest via bagit) | Kartik + Kavya |
| 11 | **Finish:** paper, dataset release (CC BY-NC-SA where list-derived), India supplement PRs upstream, responsible disclosure (sites + CERT-In, 45-day embargo) | All |

### Second-half progress
- [x] **Step 1, study corpus candidates** (6 Dec 2026): `python -m tracemap corpus build` -> 2,000 candidates (400 per sector, 4 popularity bands, seed 20261206) from CrUX India 202610; method and coding instructions in `docs/corpus.md`.
- [~] **Corpus coding, by AI coder agents** (6 Dec 2026, `docs/ai_assisted_labelling.md`): kappa 0.724 over 2,000 rows, 1,050 sites in `study_1500.csv` (government 90), random order within each sector. Overnight study run `study_1500` started 22:22 (4 workers).
- [ ] **(team)** Human recode of 100 random rows (kappa human-human and human-agent); discuss the 448 disagreements; finish the study crawl.
- [x] **Step 2a, vulnerable JavaScript libraries** (6 Dec 2026): retire.js detection -> CVE, CVSS (OSV), CISA KEV, EPSS; Security tab; test-shop ground truth; pilot: 31/49 sites, 6 with a KEV CVE (`docs/security_checks.md`).
- [x] **Step 2b, remaining security checks** (6 Dec 2026): security headers (CWE + OWASP, no CVSS), SRI on login/payment pages, dangling script domains (RDAP optional, off by default), `tracemap diff` script-change detection; Security tab shows all of them; each has unit tests, testbed ground truth and a negative control (143 tests, `tests/README.md`; `docs/security_checks.md`).
- [x] RDAP registration lookup for dead domains switched on (team decision, 6 Dec 2026); only the domain name is sent; registry 404 vs unsupported TLD told apart.
- [x] **Validation against the official retire.js tool** (6 Dec 2026, pilot, 5,935 files): identical results when run the same way; same site verdict on all 49 sites (kappa 1.0); 6 TraceMap bugs found and fixed (`docs/security_checks.md`).
- [ ] Repeat the retire.js comparison on the 100-site study sample once it is crawled.
- [x] **Step 6a, ID-edge labelling sheet + edge model code** (6 Dec 2026): `python -m tracemap edges sheet|agree|train`; candidates include values the A/B/A2 test rejected; stratified sample of 300 (seed 20261206, sampling weights); sheets hide TraceMap's verdict; Cohen's kappa + adjudication; pure-Python L2 logistic regression, site-grouped CV, Brier/log loss/AUC/reliability diagram vs the fixed rule; graph uses the model once trained (`docs/edge_labelling.md`).
- [x] Real 300-row sheet generated from the full pilot re-scan (6 Dec 2026): 9,835 candidates from 46 sites, 300 rows; strata in `docs/edge_labelling.md`.
- [~] **Edge labels, by AI coder agents + AI adjudicator** (6 Dec 2026): kappa 0.705 (0.838 yes/no); model AUC 0.986 vs 0.933 for the fixed rule; pilot re-analysed with the model.
- [ ] **(team)** Human recode of 50 random rows + the 38 unsure WebEngage rows; retrain.
- [x] **Step 6b, corpus-level graph** (6 Dec 2026): `python -m tracemap graph`; hubs, communities (100 seeds, consensus, seed-stability ARI), configuration-model nulls (z-score), NMI/ARI vs ownership; GraphML export (`docs/id_graph.md`). Leiden via `graspologic-native` 1.3.1 (installed with team approval, 6 Dec 2026); networkx Louvain + connectivity split as fallback.
- [x] Full pilot re-scan done (6 Dec 2026, 50/50 completed, AJIO blocked; `docs/pilot_results.md`). Corpus graph on it: 63 domains, 167 links, Leiden Q 0.58, z 24.6 against rewired nulls, NMI 0.77 / ARI 0.27 vs ownership, 88% cross-company links; leave-one-site-out check (`--jackknife`) added because Nykaa touches 54% of links, conclusions hold (z 11.5-31.3) (`docs/id_graph.md`).
- [ ] Re-run `graph --jackknife` after the edge model is trained.
- [x] **Step 10a, evidence bundle** (6 Dec 2026): per-scan BagIt zip (RFC 8493, written with the standard library instead of adding bagit-python): HAR 1.2 per profile, screenshots, raw JSON, scripts behind security findings, findings index, SHA-256 manifest + tag manifest; `python -m tracemap evidence` / `--verify`, API endpoint, case-file button (`docs/evidence_bundle.md`).
- [x] **Step 10b, sector dashboard** (6 Dec 2026): run picker; sector x issue grid (5 privacy + 6 security issues, checks that did not run shown as not checked); corpus ID graph panel with the leave-one-site-out check; works on any run folder, so it is ready for the study.
- [x] **Step 8a, parallel study runner and stability check** (6 Dec 2026): `pilot --workers N --interleave --retry-errors` (one process and one Chromium per site, crash recovery, resume, progress and ETA on the dashboard); `corpus subset` (200-site stability list); `stability` (Jaccard, ICC(2,1) with bootstrap CI, Kendall's W, Fleiss' kappa per issue). Checked on the 50-site pilot: 4 workers took 54 min instead of 112 (2.1x) with the same findings; it also caught a bug (a site that never loads was counted as 0 trackers) (`docs/study_runs.md`).
- [x] **Step 9a, scorecard and sector statistics** (6 Dec 2026; SALib, statsmodels, scipy, interpret-core installed with team approval): four-subscore points scorecard fixed before any ratings, checks that did not run left out; per-scan 90% range and Sobol sensitivity of the ranking (mean rank shift 1.95 of 48 on the pilot after the edge model); expert-rating sheets (30 sites, raters blind) with Krippendorff's alpha and Kendall's tau as the gate for showing the score; leak-risk EBM ready (site-grouped CV, AUC CI, tracker-count baseline); Kruskal-Wallis, Dunn (Holm), Cliff's delta (BCa), negative-binomial GLM (`docs/score.md`).
- [~] **Step 9b, ratings by 3 AI rater agents** (DPO, security auditor, journalist; 6 Dec 2026): alpha 0.905 / 0.918, tau-b 0.74 / 0.71; gate passed, the app shows the score marked provisional. The raters found a login/payment page bug (URL rule on policy/statistics pages), fixed.
- [ ] Step 9b (team): at least 3 team members rate the 30 sites (`data/labels/score/`, at least 3 raters) → `score experts agree`; train the leak-risk EBM once form tests have run under ethics approval.
- [x] Step 10c: the case file shows the score with its range once validation passes; until then a note explains why it is hidden.

## Evaluation (see PANEL_REVIEW.md B6)

| Component | Ground truth | Metric |
|---|---|---|
| Instrumentation & leak tracer | testbed + negative-control canaries + mail received at canary domain + Blacklight agreement | precision / recall, false-positive rate |
| Third-party classification | 2-coder labels on unknown domains | coverage gain vs list-only, Îº |
| ID edges | 300 labelled edges | precision/recall, Brier, reliability diagram |
| Communities | rewired nulls, ownership partition | Q z-score, NMI, seed ARI |
| Score | expert ranking, repeat crawls | Krippendorff Î±, Kendall Ï„, ICC, rank shift under weight perturbation |
| Sector comparison | â€” | effect sizes with BCa CIs, NB-GLM coefficients |

## Definition of done (whole project)
- `python -m tracemap serve` (and `docker compose up`) gives scan â†’ case file with leaks, ID map, findings, proof.
- The study pipeline outputs a dataset + statistics + baseline comparison for ~1,500 Indian sites.
- Tests pass on the testbed ground truth; limitations stated in the UI and the paper.
