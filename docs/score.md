# Step 9: risk scorecard, sensitivity analysis, expert validation, sector statistics

Code: `tracemap/score/` (scorecard, sensitivity, experts, leak_model, cli) and
`tracemap/measure/sector_stats.py`. Tests: `tests/test_score.py`, `tests/test_sector_stats.py`.
Libraries (installed with team approval, 6 Dec 2026): SALib 1.6 (Sobol), statsmodels 0.15
(negative-binomial GLM, Holm), scipy 1.17 (Kruskal-Wallis, BCa bootstrap, Kendall's tau), and
interpret-core 0.7.8 (the EBM, without the dashboard extras). Their dependencies came with them:
scikit-learn, pandas, matplotlib and joblib.

## The scorecard

A risk score is easy to criticise (PANEL_REVIEW A1.3, A3.2), so this one is built to be checked:

- **Points tables.** Each point comes from one observed fact, and the case file lists the facts.
  Each of the four subscores runs from 0 to 100, and higher means more risk.
- **Privacy and security stay separate.** The total summarises the four subscores and is always
  shown next to both.
- **Checks that did not run are left out, not scored 0.**
  - ID sharing is scored only on thorough scans, because quick scans cannot confirm it.
  - Leakage is scored only when the form test ran.
  - Missing CSP or HSTS, and missing integrity checks, are scored only when those checks were recorded.
- **The tables were fixed on 6 Dec 2026, before any expert ratings existed.** They will not be tuned
  to the ratings.
- **Hidden until validated.** The app shows the total only after the experts' ratings validate it
  (see below). Until then it is stored as `draft_total`.

| Subscore | Item | Points (value at least → points) |
|---|---|---|
| Tracking | Tracking domains loaded before any cookie choice (the site's own domains left out) | 1 → 10, 3 → 20, 6 → 30, 11 → 38, 21 → 45 |
| Tracking | Session-recording tool from another company | 20 |
| Tracking | Fingerprinting script from another company | 15 |
| Tracking | Tracking cookies | 1 → 4, 6 → 7, 16 → 10 |
| Tracking | Tracker hidden behind the site's own subdomain (CNAME cloaking) | 10 |
| ID sharing | Pairs of companies that received the same identifier (confidence ≥ 0.5, same-company pairs and the site itself left out) | 1 → 25, 2 → 40, 4 → 55, 11 → 70 |
| ID sharing | Companies that received a shared identifier | 1 → 10, 3 → 20, 6 → 30 |
| Leakage | Typed email/phone sent to another company before submit | 60 |
| Leakage | Other companies that received it | 2 → 15, 3 → 25 |
| Leakage | Sent hashed or encoded (used to match people across sites) | 15 |
| Supply chain | Highest CVSS of a vulnerable JavaScript library (unknown CVSS counts as low) | any → 5, 4 → 15, 7 → 25, 9 → 30 |
| Supply chain | A CVE on CISA's known-exploited list | 20 |
| Supply chain | Other companies' scripts without an integrity check on a login/payment page | 1 → 10, 3 → 15 |
| Supply chain | No Content-Security-Policy | 10 |
| Supply chain | No HSTS | 5 |
| Supply chain | Script or resource from a dead domain | 20 |

**How the scores combine:**
- **Privacy** is the mean of the tracking, ID-sharing and leakage subscores that ran.
- **Security** is the supply-chain subscore.
- **The total** is the mean of all subscores that ran, with equal weights.

```
python -m tracemap score run --run pilot_50_full    # scores.csv, sensitivity.json, sensitivity.md in the run folder
```

## Uncertainty: the "62 [55–68]" range

The scorecard rests on choices that could reasonably have been made differently. The sensitivity
analysis treats each choice as a factor and varies them all together (OECD/JRC handbook method):

| Factor | Range |
|---|---|
| Weight of each subscore | 0.5–1.5 × nominal |
| Count thresholds (above 1) | × 0.75–1.25 |
| Confidence an ID link needs | 0.3–0.7 (nominal 0.5) |
| Aggregation | power mean, exponent 0.5–2 (nominal 1 = arithmetic mean) |

A geometric mean was tried as the alternative aggregation and dropped. A single subscore of 0, which
is common for ID sharing, pulled the whole score towards 0 and made the ranges meaningless. The power
mean covers the same idea without that problem: with an exponent below 1, a high subscore offsets a
low one less.

**What gets computed:**
- **Per site:** the 5th–95th percentile of each score over 500 random draws of the factors. This is
  the range stored with every new scan.
- **Per run:** Sobol indices of the mean absolute rank shift against the nominal ranking (SALib,
  Saltelli sampling, 2,304 combinations). They show which choices move the ranking most.

**Results on the full pilot (48 sites).** These were re-run on 6 Dec after the edge model and the
login/payment fix; an earlier run gave a mean rank shift of 2.3.
- **The ranking is fairly robust.** Across all factor combinations a site moves on average:
  - 1.95 places in the total ranking (3.0 at the 95th percentile);
  - 1.2 places in the privacy ranking.
- **The median site's 90% range is 13.3 points wide.** For example, india.gov.in scores 4.7 [1.4–8.4]
  and mygov.in 34.3 [20.2–44.0].
- **Total-score ranking:** the weights of ID sharing (total-order index 0.46) and supply chain (0.44)
  matter most, then the aggregation (0.40) and the tracking weight (0.21).
  - The ID-link confidence threshold no longer matters (0.006). The trained edge model gives
    confidences close to 0 or 1, so a threshold anywhere from 0.3 to 0.7 keeps the same links. Under
    the old fixed rule this index was 0.28.
- **Privacy ranking:** the ID-sharing weight (0.39), the count thresholds (0.34) and the tracking
  weight (0.31) matter most.
- **Least certain sites:**
  - Croma ranks anywhere from 1st to 18th (total 58.3 [36.9–75.1]). It scores very high on tracking
    and 0 on supply chain, so the weights decide where it lands.
  - BYJU'S ranks anywhere from 8th to 27th.
**The leakage weight has no effect yet,** because no form tests have run.

The 3 stability runs will show how much the score changes from one run to the next. On the two
pilot runs so far, the draft total had ICC(2,1) = 0.973 (privacy 0.963, security 0.992;
`docs/study_runs.md`).

## Expert validation (team task)

The score is shown in the app only if experts, rating from the evidence alone, agree with each
other and with the score.

The sheets are ready, generated from the full pilot: 30 sites, 6 per sector, spread over low,
middle and high draft scores. They are in `data/labels/score/`, which is kept out of git, so share
them inside the team only:

- `rater_Kavya.csv`, `rater_Krati.csv`, `rater_Nityavardhan.csv` and `rater_Kartik.csv`. Each
  sheet has the same 30 sites in a different order. At least 3 of the 4 must be filled.
- `sites.csv` links the sites to the scan ids. **Raters must not open it.**

**What each rater does:**
1. Start the app: `python -m tracemap serve`. Each sheet's `case_file` column links to
   `http://127.0.0.1:8000/#/scan/<id>`.
2. For every site, open its case file and look through the Findings, Companies, ID-sharing map and
   Security tabs. The app shows no score.
3. Fill two numbers, from 1 (very low) to 7 (very high):
   - `privacy_risk`: how much the site exposes its visitors' data to other companies (trackers,
     session recording, fingerprinting, IDs passed between companies);
   - `security_risk`: how exposed the site's own pages are to script attacks (vulnerable
     libraries, known-exploited CVEs, unchecked scripts on login/payment pages, missing CSP or HSTS,
     dead script domains).
4. **Work alone.** Don't discuss sites with the other raters until everyone has finished, and don't
   look at `scores.csv`, `sensitivity.md` or the API's JSON.

**Then:** `python -m tracemap score experts agree` computes:
- Krippendorff's α among the raters, per question (interval, and ordinal as a check). The pass bar
  is 0.667. The implementation matches Krippendorff's own worked example (α = 0.743 nominal,
  0.815 ordinal, 0.849 interval).
- Kendall's τ-b between the draft privacy/security score and the mean rating, with a one-sided p.

It writes `data/labels/score/validation.json`.

**The pass rule:** at least 3 raters, α ≥ 0.667 for both questions, and τ > 0 with p < 0.05 for
both. If the rule passes, the app shows the score with its range on every scan analysed after that.
If it fails, the result is reported as it is and the tables are not tuned to the ratings.

### Result so far: AI raters, provisional (6 Dec 2026)

The 30 sites were rated by **3 AI rater agents** with different perspectives: a data-protection
officer, a security auditor and a journalist. **No people rated them.** Each agent worked alone from
a text case file with no score (`docs/ai_assisted_labelling.md`).

| Question | Krippendorff's α (interval) | (ordinal) | Kendall's τ-b vs score | p (one-sided) |
|---|---|---|---|---|
| Privacy risk | 0.905 | 0.892 | 0.740 | 1.1 × 10⁻⁸ |
| Security risk | 0.918 | 0.922 | 0.712 | 8.2 × 10⁻⁸ |

**The rule passed, so the app shows the score.** Next to the score it shows the note "Provisional:
rated by 3 independent AI rater agents … human expert ratings pending". Agreement between agents
built on the same model is weaker evidence than agreement between people, so the score stays
provisional until at least 3 team members have rated the sites.

**The raters found a bug,** and it was fixed before the result above:
- the URL rule had made a refund-policy page and a payments-statistics page count as payment pages;
- `page_sensitivity` now drops a URL-only match on information pages.

The points tables were not changed.

## Leak-risk model (EBM)

- **Purpose:** predicts whether a typed canary reaches another company before submit, from passive
  signals only. Sites without a testable form would still get an evidence-based leak-risk estimate.
- **Features:** tracking domains, third parties, companies, tracking cookies, session recording,
  fingerprinting, cloaking, ID links, cookie banner and sector.
  - Form-reading and key-reading flags are left out. They are recorded only during the form test, so
    untested sites never have them.
- **Model:** an Explainable Boosting Machine without interactions.
- **How it is checked:**
  - site-grouped 5-fold cross-validation;
  - AUC with a 95% bootstrap CI;
  - Brier score and reliability bins;
  - a baseline of tracker count alone. The model must beat it.
- **Status:** not trained. It needs at least 40 form-tested sites with at least 8 that leak and 8
  that don't, which waits for ethics approval. `python -m tracemap score leakmodel --runs <runs>`
  reports the label count until then.
- **Tested on synthetic data:** where leakage follows session recording rather than tracker count,
  the model beats the baseline and ranks session recording as its most important feature.

## Sector statistics

```
python -m tracemap stats --run var/pilot/pilot_50_full [--list data/corpus/study_1500.csv]
```

**Outcomes:** tracking domains, third parties, cross-company ID links, and the draft privacy and
security subscores.

**Tests run on each outcome:**
- Kruskal–Wallis with ε² (= H / (n − 1));
- Dunn's pairwise test, Holm-adjusted;
- Cliff's δ per pair with a 95% BCa bootstrap CI;
- for counts, a negative-binomial GLM (count ~ sector + popularity band) giving rate ratios against
  government and the top-10k band.

The study list has a popularity-band column. Otherwise the band comes from the CrUX India ranks.

The Dunn implementation is checked against Kruskal–Wallis: with two groups, z² = H, ties included.

**Pilot results:** 48 sites, a convenience sample of mostly top-10k sites, so this checks the
method, not the findings.

| Outcome | Sector medians (gov, bank, health, e-com, edu) | Kruskal–Wallis | ε² |
|---|---|---|---|
| Tracking domains | 2, 11, 15, 20, 16.5 | H = 16.7, p = 0.002 | 0.36 |
| Third parties | 9, 13, 20.5, 24, 18.5 | H = 10.0, p = 0.040 | 0.21 |
| Cross-company ID links | 0, 0, 1, 1, 1 | H = 14.7, p = 0.005 | 0.31 |
| Privacy subscore (draft) | 7, 29, 51.5, 45, 49 | H = 17.8, p = 0.001 | 0.38 |
| Security subscore (draft) | 32.5, 20, 27.5, 25, 35 | H = 1.8, p = 0.77 | 0.04 |

**Tracking domains in detail:**
- Government sites load fewer tracking domains than health, e-commerce and education sites. The
  Holm-adjusted p is ≤ 0.023, and Cliff's δ runs from −0.77 to −0.96 with no CI crossing 0.
- In the regression, e-commerce has 4.6 times the government rate (95% CI 2.7–7.9) after
  adjusting for popularity band.
- **ID links:** every government site has 0, so the regression is not estimable. The table reports
  this rather than an infinite rate ratio.
- **Security** does not differ by sector in the pilot.

The full output is in `var/pilot/pilot_50_full/sector_stats.md`.
