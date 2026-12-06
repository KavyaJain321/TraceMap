# Final presentation prep (written 6 Dec 2026, evening before the panel)

Written from the point of view of a sceptical reviewer, not a supporter. Every number below comes from
a file in this repo. The file is named next to each number, so you can open it if the panel asks.
Where a number does not exist yet, this file says so. **Do not fill a gap with a guess.**

Three things are different from what `PLAN.md` describes. Say all three early. Do not wait for the
panel to find them:

1. **AI-produced labels.** Tonight, independent AI agents with different perspectives did three tasks
   the plan gave to people:
   - sector labels for the 2,000 study candidates;
   - the 300 ID-link labels;
   - the 30-site expert ratings.

   Each output is recorded as AI-produced. Human spot-checks are still pending.
2. **The 1,500-site study is not finished.** It needs about 27 h of crawling (`docs/study_runs.md`).
   Only an overnight partial run exists.
3. **No real-site form-leak test has run.** Ethics approval is pending. Leak results exist for the
   testbed only, plus the one declared UPES demo (`docs/ethics_protocol.md`).

### Fill these in the morning (do not present a number you have not looked at)

| Placeholder | How to get it |
|---|---|
| `[RUN]` overnight run name | `dir var\pilot` |
| `[N_done]` / `[N_total]`, blocked, errors | `type var\pilot\[RUN]\progress.json`, or the Sector dashboard |
| Sector × popularity-band mix of the finished sites | the one-liner below |
| What the AI agents saw (domain name only? home page text? fetched how?) | ask whoever ran them; write it on a card |
| Whether `edges agree` / `edges train` / `score experts agree` were run on AI labels, and their outputs | `data/labels/edges/edge_model_report.md`, `data/labels/score/validation.json` |
| Human spot-check size and agreement, if any was done | your own count |

Band mix of the overnight run. Run it from the repo root and replace `RUN`:

```
.venv\Scripts\python -c "import csv,collections,urllib.parse as u; b={u.urlsplit(r['origin']).hostname:r['band'] for r in csv.DictReader(open('data/corpus/study_candidates.csv',encoding='utf-8'))}; c=collections.Counter((r['sector'],b.get(u.urlsplit(r['url']).hostname,'?'),r['status']) for r in csv.DictReader(open('var/pilot/RUN/results.csv',encoding='utf-8'))); [print(k,v) for k,v in sorted(c.items())]"
```

**Band mix: fixed on 6 Dec, before the overnight run started.** `corpus agree` used to write
`study_1500.csv` sorted by popularity within each sector, so a run stopped early would have held
mostly top-10k sites. It now writes each sector in a seeded random order. The overnight run therefore
takes a random part of each sector, round-robin across sectors. Still check the band counts with the
one-liner above before describing it.

**Answers to the placeholders that are already known** (from `docs/ai_assisted_labelling.md`):
- **What the AI agents saw:**
  - **Sector coders:** one GET per home page, giving the title, description, `<h1>` and final host.
    They did not see the page in a browser, and 78 of 2,000 fetches failed.
  - **ID-link coders:** the sheet columns only, with the request URLs not opened.
  - **Raters:** a text case file per site with no score.
- **Corpus:** κ = 0.724, 1,119 agreed rows, and 1,050 sites in the study list. Government has only
  90 sites, mostly because the coders split government/banking over public-sector banks.
- **ID links:** κ = 0.705 over yes/no/unsure and 0.838 over yes/no. The model's AUC is 0.986 against
  0.933 for the fixed rule.
- **Ratings:** α 0.905 / 0.918 and τ-b 0.74 / 0.71. The gate passed, and the app shows the score
  marked provisional.
- **Overnight run:** `study_1500`, 1,050 sites, started 22:22 on 6 Dec with 4 workers.
- **Human spot-check:** none yet.

---

## 1. Three-minute talk track

Aim for about 420 words. Times are approximate. Read the numbers exactly as written.

**0:00 The problem.** When you open an Indian website on a phone, the page quietly contacts other
companies. Some of their scripts can read what you type into a form. Some pass an identifier for you
from one company to another. All of them are code the site did not write but runs on its login and
payment pages. The DPDP Act's core duties apply from about May 2027. A careful measurement taken
now is a baseline that nobody can take later.

**0:30 What is new, and what is not.** The techniques are not ours:
- typing fake values into a form without submitting comes from Blacklight and Leaky Forms;
- detecting identifier syncing comes from Englehardt and Narayanan (2016).

We re-implement them and cite them. What we add is a study design for Indian websites:
- five sectors and four popularity bands drawn from Chrome's India list;
- +91 phone canaries;
- an India vendor list;
- a test of Bashir and Wilson's result on tracker communities, using null models and company
  ownership;
- supply-chain checks on the same crawl;
- an evidence bundle that ties every finding to a captured, hashed request.

**1:00 How we checked the tool.** On a local test shop with planted answers, TraceMap finds all 6
companies, all 5 planted leaks in their different encodings, and the cookie sync. It reports zero
wrong recipients, and zero hits for a canary we never typed (`tests/README.md`, 234 tests). We ran
our library check and the official retire.js tool on the same 5,935 script files. Run the same way,
they gave identical results. Both gave the same site verdict on all 49 sites (`docs/security_checks.md`).

**1:30 What the pilot shows.** These are 50 well-known sites, scanned passively. This is a
convenience sample, so it is indicative only (`docs/pilot_results.md`, `docs/score.md`).
- 48 of 49 sites load a tracker before any cookie choice.
- The median site loads 13.5 tracking domains: government 2, e-commerce 20. After adjusting for
  popularity band, e-commerce has 4.6 times the government rate (95% CI 2.7–7.9).
- 27 of 48 sites pass an identifier between different companies, and that is after the
  two-visitor test. The test cut the shared-ID links from 480 to 192.
- 31 of 49 sites load a JavaScript library version with a published CVE. 5 of them have one on
  CISA's known-exploited list. 47 of 49 have a missing or weak Content-Security-Policy.
- Across sites, the ID-sharing graph has 63 domains and 167 links. Its communities are far stronger
  than in random graphs (z = 24.6), and they are not just corporate ownership: 88% of links join
  different companies. But one site, Nykaa, is part of 54% of the links. Without Nykaa the result
  still holds, with z = 11.5 (`docs/id_graph.md`).

**2:20 Where we are, plainly.**
- Overnight we scanned `[N_done]` sites of the study list, balanced across sectors. They are mostly
  each sector's most popular sites, so they are not yet the stratified sample. The full 1,500 sites
  need about 27 hours.
- Form-leak tests on real sites have not run. Ethics approval is pending, and the software refuses
  to run them until the approval number is entered.
- Tonight, AI agents produced the sector labels, the 300 ID-link labels and the 30-site ratings.
  Each output is marked as AI-produced, and human spot-checks are pending. Anything that depends on
  those labels is provisional, including the risk score.

**2:45 Limits.**
- We see only what leaves the browser, so every number is a minimum.
- We test public pages only.
- An ID link is evidence of sharing, not proof of intent.
- Findings are readiness gaps, not legal violations.

[Then the demo.]

---

## 2. The 15 hardest questions, with honest answers

**Q1. "Your two coders were AI agents. Why should we trust any label?"**
You shouldn't treat them as human labels, and we don't. Tonight, independent AI agents with
different perspectives produced:
- sector labels for all 2,000 candidates (`data/corpus/study_candidates.csv`);
- the 300 ID-link labels (`data/labels/edges/`);
- the 30-site ratings.

All three are recorded as AI-produced. They let us run the whole pipeline on real data: agreement,
adjudication, model training and the study list. They are not human ground truth. Before any
labelled number goes in the paper, people re-label a random subset and we report human-vs-AI
agreement. If that agreement is poor, we drop the AI labels. *(Also say exactly what the agents
looked at: `[fill]`. The corpus protocol asks coders to view each home page in a browser,
`docs/corpus.md`.)*

**Q2. "Two AI agents agreeing: is your kappa meaningful?"**
Not as inter-rater reliability. Models with similar training can share the same blind spots, so
their agreement can be high and still wrong. We report it only as AI-to-AI agreement. The figure
that will count is agreement between the AI labels and an independent human sample. The kappa
targets in the plan (≥ 0.7 for edges, ≥ 0.8 for sectors; `PANEL_REVIEW.md` B6, `docs/corpus.md`)
were set with human coders in mind.

**Q3. "Is the risk score valid?"**
Not yet, and the app does not present it as validated.
- **Fixed before any rating.** The scorecard was fixed on 6 Dec 2026, before any rating existed. It
  has four subscores, each point traces to an observed fact, and checks that did not run are left
  out rather than scored 0 (`docs/score.md`).
- **Robustness.** Under weight, threshold and aggregation changes, the mean rank shift is 2.3 of 48
  places. The median site's 90% range is 13.5 points wide, and Croma can rank anywhere from 1st to
  19th. Between two runs the draft total had ICC 0.973.
- **Validation.** The plan validates against 3 or more human expert raters. Tonight's ratings came
  from AI agents. Even if the gate (α ≥ 0.667, τ > 0 with p < 0.05) passes, that is not expert
  validation.
- **Circularity.** Raters read the same evidence the score counts. Agreement would show that the
  weights match a reader's judgement of that evidence. It would not show that the score predicts
  real harm.
- **Leakage.** The leakage subscore has no data yet.

**Q4. "You promised 1,500 sites. What do you actually have?"**
We have three things:
- the 50-site pilot: a passive full re-scan in which 48 of 50 sites completed (AJIO bot-blocked us;
  PNB's certificate had expired);
- the overnight run: `[N_done]` of `[N_total]` sites;
- a measured cost: 4 workers did 50 sites in 54 minutes, so the full list takes about 27 hours
  (`docs/study_runs.md`).

The overnight sites are balanced by sector. Because the list is sorted by popularity within each
sector, they are mostly top-10k sites (band counts: `[fill]`). We show descriptive numbers from that
run, labelled interim. We draw no sector conclusion that would need the lower popularity bands.

**Q5. "Why should anything from 50 hand-picked sites generalise?"**
It shouldn't, and we don't claim it does.
- **The pilot.** We picked well-known sites to test the pipeline and measure cost. With 10 per
  sector, the intervals are wide. The Kruskal-Wallis results in `docs/score.md` (e.g. tracking
  domains H = 16.7, p = 0.002) are there to exercise the statistics code, not to make findings.
- **The study.** The study list comes from CrUX India 202610: 732,322 registrable domains, 15,481
  adult, piracy or gambling domains screened out, and 2,000 candidates (400 per sector across 4
  popularity bands, seed 20261206). The negative-binomial GLM adjusts for the popularity band.
- **Known biases.** Candidates are found by suffix and keyword rules, so sites without a sector word
  enter only through the 149-site seed list. Bot-wall attrition is reported by sector
  (`docs/corpus.md`).

**Q6. "Is this legal and ethical? IT Act s.43 and s.66?"**
- **What runs today is passive.** The tool loads public pages the way any visitor's browser does.
  It does not log in, solve CAPTCHAs or evade bot walls. Each site is scanned by one worker at a
  time, for 2–3 minutes, with a delay after each site.
- **The security checks are passive too.** They read version numbers from files the site already
  sent and never send a probing request (`docs/security_checks.md`).
- **Typing into forms is gated in code.** It is the only step that touches a site, and it is
  switched off for real sites until `TRACEMAP_ETHICS_APPROVAL` is set. It has not been set: the
  application is ready but not approved (`docs/ethics_protocol.md`, `docs/ethics_application.md`).
- **The law.** Our reading is that loading a public page is not access "without permission" under
  s.43, and s.66 needs dishonest or fraudulent intent. The faculty legal-cell note is still pending,
  so we do not call it certain.
- **Two gaps to admit.** The crawler does not read robots.txt, and it presents as an ordinary mobile
  Chrome with no contact line. That choice keeps the measurement realistic, but `PANEL_REVIEW.md`
  B8 promised a contact line. The mitigations are the enforced opt-out list
  (`data/corpus/optout.txt`) and the low load per site.

**Q7. "Have you already typed into real sites without approval?"**
Once. On 8 Oct 2026, before the code gate existed, a demo scan typed a made-up email into our own
university's public contact and admission forms. Nothing was submitted and no phone number was
typed. The email reached only UPES's own server, at an "already registered?" check. This is
declared in `docs/ethics_protocol.md` and in the application. Since 6 Dec the code blocks this on
real sites.

**Q8. "Your leak precision and recall come from a testbed you built. Isn't that circular?"**
Yes, for recall. The testbed is a positive control.
- **Testbed.** All 5 planted leaks are found, with the correct encoding, and there are 0 wrong
  recipients. A canary that was never typed gives 0 hits, which shows the matcher does not invent
  leaks (`tests/README.md`, `testbed/ground_truth.json`).
- **Real web.** We have no real-site leak precision or recall to show. Form tests wait for ethics
  approval, the canary mailbox that would confirm leaks independently is not set up, and the
  planned Blacklight cross-check on 100 sites has not run (`PLAN.md`).
- **External checks we have.** Against retire.js our library check has precision 0.974 and recall
  0.987, the site verdicts match on all 49 sites (kappa 1.0), and the comparison found 6 TraceMap
  bugs, now fixed. Against DuckDuckGo's Tracker Radar Collector, our hooks saw 10 of the 10 APIs it
  saw on the test shop (`docs/trc_crosscheck.md`).

**Q9. "How do you know an 'ID link' is really a user identifier?"**
- **The rule.** We use Englehardt and Narayanan's rule: the value must be the same for visitor A
  and for A returning (A2), and different for a fresh visitor B. Adding the test cut the shared-ID
  edges from 480 to 192 (`docs/pilot_results.md`).
- **The confidence values.** They are fixed (0.8 / 0.45 / 0.3), and nobody had checked them by
  hand. The 300-row sample from 9,835 candidates is meant to measure that (`docs/edge_labelling.md`),
  and tonight it was labelled by AI, so any precision or recall figure is provisional.
- **Recall will be imprecise.** The "rejected and sent" stratum has 9,043 candidates but only 99
  sampled rows (weight about 91 each). The estimate of how many real IDs the rule throws away will
  therefore have a wide interval.
- **Run-to-run stability.** Individual links overlap only 0.73 (median Jaccard), but the site-level
  verdict is stable on 98% of sites (`docs/study_runs.md`).

**Q10. "Isn't this just Blacklight, Leaky Forms or OpenWPM?"**
The techniques, yes, and we say so (`PANEL_REVIEW.md` B1).
- **OpenWPM** is a crawling framework that runs on Firefox. We use Chrome over CDP for phone
  emulation and Windows support.
- **Blacklight** is a tool for journalists that runs fixed tests on one site at a time.
- **Leaky Forms** studied 100K EU/US sites for email and password leaks.

What we add is an Indian, sector- and popularity-stratified measurement:
- +91 phone formats;
- an India vendor list (6 tracking vendors that were on no list);
- a test of Bashir and Wilson's result against null models and ownership;
- supply-chain checks;
- evidence bundles.

Prior Indian work exists (Agarwal/Vekaria 2021, 103 news sites; Götze 2022, 5,124 government sites),
so we do not claim to be first. Until the study and the form tests finish, our contribution is a
checked method and a pilot, not a set of findings.

**Q11. "Where is the machine learning, and why?"**
No trained model affects any pilot number we show today. *(If `edges train` ran tonight, say so, and
say that it was trained on AI labels.)*
- **Edge confidence:** an L2 logistic regression with site-grouped cross-validation, scored by
  Brier, AUC and a reliability diagram against the fixed rule. The code is written and tested.
- **Leak risk:** an EBM. It is untrained, with 0 labels (`var/models/leak_risk.json`). It needs at
  least 40 form-tested sites with at least 8 in each class, and those wait for ethics approval.
- **Form-field classifier:** proposed in `PANEL_REVIEW.md` B3 but not built. Fields are found by
  rules.

We deliberately do not train a "risk" model, because there is no real target variable for it
(`PANEL_REVIEW.md` A3.1). Leiden and Sobol are an algorithm and a sensitivity analysis, not ML.

**Q12. "Can someone else reproduce your numbers?"**
The analysis can be reproduced. The web cannot.
- **Pinned inputs:**
  - list versions, with hashes (`data/lists/manifest.json`);
  - CrUX month 202610, with its hash;
  - seed 20261206;
  - retire.js and CISA KEV fetch dates.
- **Re-running.** Raw crawls are stored, so `analyze`, `graph`, `stats` and `score run` re-run
  without a browser.
- **Evidence bundles.** They are BagIt zips with SHA-256 manifests, and they rebuild to the same
  bytes (`docs/evidence_bundle.md`).
- **The web changes.** Two runs 4 hours apart gave tracker-count ICC 0.994, but IRCTC went from 11
  tracking domains to 4 (`docs/study_runs.md`).
- **Not done.** The Docker setup is untested.

**Q13. "Bashir and Wilson found Louvain communities weren't meaningful. Why are yours?"**
On the pilot graph:
- Leiden gives Q = 0.58 against 100 degree-preserving rewired graphs, so z = 24.6.
- With known owners, NMI is 0.77 and ARI 0.27. With same-company links removed, ARI is 0.01.
- 88% of links join different companies (`docs/id_graph.md`).

So the communities are more than chance, and they are not just companies. Four caveats:
- Nykaa is part of 54% of the links. Dropping any single site keeps z between 11.5 and 31.3.
- With 100 null graphs the smallest p-value we can show is 0.01. The plan said 1,000.
- Only 34 sites contribute links.
- The edges use the unvalidated fixed rule.

We say "identifiers cross company borders", not "companies collude".

**Q14. "Are you saying RBI's website is hackable?"**
No. We say rbi.org.in "uses a version with published vulnerabilities": jQuery 1.11.2 from its own
server, whose CVE-2020-11023 is on CISA's known-exploited list. Whether that flaw can be reached
depends on how the site uses the library. We never test that, because testing it would be
unauthorised access. Pilot: 31 of 49 sites load a version with published vulnerabilities, 16 have
CVSS ≥ 7, and 5 have a known-exploited CVE (`docs/security_checks.md`). Serious cases go to
responsible disclosure: the site, plus CERT-In for government sites, with a 45-day embargo. `[confirm:
none sent yet]`

**Q15. "Name one finding existing tools cannot produce, and one person who will use this."**
Candidate finding (pilot only): no government site passed an identifier between companies, but 9 of
10 health sites did. TraceMap shows this on the same crawl as each site's supply-chain exposure,
and with request-level proof (`docs/pilot_results.md`). Other candidates:
- 6 tracking vendors appeared on no public list. This is not a coverage result, because the list
  was built from the pilot itself.
- 18 of 49 sites serve a vulnerable library copy from their own server.

Likely users:
- payment-page owners checking PCI DSS 6.4.3 and 11.6.1 (`tracemap diff --fail-on-alert`);
- DPOs preparing for DPDP;
- journalists who need evidence bundles;
- tracker-list maintainers.

Be honest: nobody outside the team has used it yet, and no upstream list pull request has been sent.

---

## 3. Weak spots and how to frame them honestly

| Weak spot | The honest frame | Don't say |
|---|---|---|
| Sector labels, 300 ID-link labels and 30 ratings are AI-produced; human spot-check pending | "AI-produced and recorded as such. They let us run the pipeline end to end. Human agreement is the next measurement. Anything depending on them is provisional." | "Labelled by two coders", "κ shows reliability" |
| AI ratings could switch the app's score on (`validated` with a `validation_note`) | "The gate ran on AI ratings, so the score is provisional, not expert-validated." | "Validated score" |
| Study incomplete; overnight run is top-popularity-heavy | "`[N_done]` sites, interim, sector-balanced, mostly top-10k. The full run takes about 27 h." | "Our 1,500-site study shows…" |
| RQ2 (real-site leaks) has no data | "The method is tested on planted leaks. Real-site tests wait for ethics approval, and the code enforces that." | Any leak rate for Indian sites |
| Pilot is a 50-site convenience sample | "It tested the method and measured cost. Its p-values exercise the code." | "Government sites are safer", stated as a finding |
| Graph dominated by Nykaa; 100 nulls; fixed edge rule | "The result holds when any one site is dropped (z 11.5–31.3). We'll re-run it with the trained edge model and more nulls." | "Proves collusion" |
| ML mostly untrained | "One model is ready for real labels, the EBM waits for form tests, and no risk model, by design." | "Three ML models" |
| Ethics approval and legal-cell note pending; UPES test on 8 Oct | "Pending, disclosed, and enforced in code." | "It's legal" |
| No robots.txt check, no crawler contact line (promised in `PANEL_REVIEW.md` B8) | "A known gap. Mitigated by the opt-out list and low load. To fix before the full run." | Nothing; raise it yourself if asked about crawler etiquette |
| India supplement second coder pending; 0.4% unknown is circular | "Built from the pilot, so it is not a coverage result. Coverage will be measured on study sites." | "Global lists miss Indian vendors", as a measured fact |
| No Blacklight cross-check, no mail-sink canary, no 200-script fingerprinting labels | "Planned validations, not done." | Implying external validation of leaks |
| Client-side only | "Every number is a lower bound. Server-side sharing is invisible to us." | "The complete picture" |
| Docker untested | "Files provided, not tested." | "Runs anywhere" |
| Number drift across docs | Know which run each number comes from: the quick pilot has 49 sites (7 Oct) and the full re-scan 48 (6 Dec). `README.md` says 159 tests, but 234 are collected today (`tests/README.md`). The headers table in `docs/security_checks.md` gives banking 9 / e-commerce 10, while the library table gives 10 / 9. | Mixing denominators on one slide |
| Old talk track in `docs/team-guide/index.html` §7 | Don't use its lines "Nobody has measured this for Indian sites" or "…that global lists under-cover". Both overclaim (prior Indian studies exist; the coverage figure is circular). | Those two lines |

---

## 4. Five-minute live demo checklist

### Tonight / before leaving for the panel

- [ ] **Stop the overnight run** at least 15 minutes before the panel (Ctrl+C; it resumes later
      with the same command). Four Chromium workers will make a live scan slow. Note `[N_done]`
      first.
- [ ] **Make a fresh Thorough scan of the test shop.** The newest stored Thorough one,
      `20261007-215557-557b19`, is from 7 Oct, before the security checks. SRI shows as "not
      recorded" on it. Note the new scan id.
- [ ] **Rebuild the frontend.** `frontend/src/Result.tsx` and `api.ts` have uncommitted changes. Run
      `cd frontend && npm run build` once those changes are final, or the UI will not match the code.
- [ ] **Run the fast tests once** (`.venv\Scripts\python -m pytest -m "not browser"`, about 10 s).
      The 5-minute browser suite is too long for the panel: quote tonight's result instead.
- [ ] **Write the stored scan ids on a card:** test shop (new id), MyGov full
      `20261206-201733-9b8ae8` (evidence bundle: 29 files, 3.6 MB), and UPES full
      `20261008-140246-66cc61`.
- [ ] **Open the Bank of Baroda case file and check it.** Its rating evidence
      (`var/rating_evidence/S01.md`) lists `unpkg.com` (a public CDN) as functional and also as a
      TRACKER. Be ready to explain it, or avoid opening that case.

### Start (two terminals, repo root, no network needed)

```
set TRACEMAP_VULN_LOOKUPS=0
set TRACEMAP_RDAP=0
.venv\Scripts\python -m testbed
```
```
set TRACEMAP_VULN_LOOKUPS=0
set TRACEMAP_RDAP=0
.venv\Scripts\python -m tracemap serve --allow-local
```

The two `set` lines stop online CVE and RDAP lookups from stalling the demo. Use Chrome:
`*.localhost` resolves to this machine. If a port is busy, use `--port 8001` / `--port 8766`.

### The five minutes

| Time | Open | Click / say |
|---|---|---|
| 0:00 | `http://127.0.0.1:8000` (Home) | Enter `http://shop.localhost:8765/`, choose **Thorough**, start. Point at the live log and stage rail: "this runs for 2–3 minutes; meanwhile, a stored copy". |
| 0:30 | **Case files** (`#/cases`) → stored test-shop Thorough case | Stamp and counts → a High leak finding → **Show proof** (the SHA-256 of the email highlighted in the request). |
| 1:15 | **Leak replay** tab | Press **Replay**, click a dot: typed at time t, sent at t + x, to which company. |
| 1:45 | **ID-sharing map** | Click the AdNet A → Broker B line → proof: the redirect carries the same ID. "A and A2 see the same value; B sees a different one." |
| 2:15 | **Security** tab | jQuery 1.12.4 → CVE-2020-11023 (CISA KEV), Bootstrap 5.3.3 → none (the negative control); SRI on the login page. Open `testbed/ground_truth.json` next to it. |
| 2:45 | **Sector dashboard** `#/pilot/pilot_50_full` | Sector × issue grid; "not checked" is not the same as "no". Click **Health × ID shared between companies** → open a site → **Download evidence (.zip)**. Corpus-graph panel: the leave-one-site-out range. |
| 3:45 | `#/pilot/[RUN]` | The honest status: N of M, sector-balanced, mostly top band. |
| 4:15 | Back to the live scan | It should show the same planted leaks, and the score area showing its hidden/provisional note. Close: "every number is a minimum, with proof attached." |

Optional, only if Wi-Fi is good and time remains: a **Quick** passive scan of one real public site
(median about 23 s). The case file will say "Forms were not tested on this site". Do not scan a bank
or government site live in front of the panel.

### Fallbacks

| What fails | Do this |
|---|---|
| Network | Nothing above needs it: the testbed is on localhost, the lists are cached, and the two `set` lines turn lookups off. Skip the optional real-site scan. |
| Live scan hangs or is slow | Use only the stored test-shop case. Say "the stored one is the same scan from tonight". |
| Server won't start | Open `docs/team-guide/index.html` (screenshots in `docs/team-guide/img/`), and run `python -m tracemap evidence --verify <zip>` on a bundle saved earlier. |
| A number is challenged | Open the doc named in section 2, or open the site in Chrome and press F12 → Network → filter `doubleclick` (team guide §5). |
| Projector or laptop fails | A printed copy of section 3 of this file, plus the team guide on a phone or USB stick. |

**Never during the demo:**
- open `data/labels/score/sites.csv` or a rater sheet;
- open an example request address from the edge sheet (it would re-send the ID);
- say "collusion", "hackable", "violation", "first study" or "validated score".
