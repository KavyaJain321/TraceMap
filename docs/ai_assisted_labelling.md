# AI-assisted labelling (6 Dec 2026): what AI agents did, and what it does and does not show

The plan gave three labelling tasks to team members. With the final presentation the next morning,
the team ran them with **independent AI agents (Claude), each given a different perspective**, so
the pipeline could run end to end. Every label they produced is marked as AI-produced. None of it
should be presented as human coding or human expert judgement. **Human checks are still pending.**

| Task | Plan | Done on 6 Dec by | Agreement | What it feeds |
|---|---|---|---|---|
| Sector labels for 2,000 study candidates | 2 human coders | 2 AI coder agents, 4 × 500 rows each | Cohen's κ = 0.724 (2,000 rows) | `data/corpus/study_1500.csv` (1,050 sites) |
| ID-link labels, 300 candidates | 2 human coders + adjudication | 2 AI coder agents + 1 AI adjudicator | κ = 0.705 (yes/no/unsure), 0.838 (yes/no, 270 rows) | the edge-confidence model |
| Expert ratings of 30 sites | 3–4 team members | 3 AI rater agents: data-protection officer, security auditor, journalist | α (interval) 0.905 privacy, 0.918 security | the score validation gate |

## What each agent saw

- **Sector coders.** Each coder saw one CSV row per domain. A row holds the domain, the address it
  redirected to, the HTTP status, and the home page's title, `og:site_name`, meta description and
  first `<h1>`.
  - These came from **one GET per home page**, made by `tools/ai_labelling/snap.py`.
  - That script sends a browser user agent and does not check TLS certificates, so sites with broken
    certificates still give a title.
  - 78 of the 2,000 fetches failed, and those rows were labelled from the domain name alone and
    marked "unsure" or "no page".
  - The coders did not see the page itself. Human coders would have looked at the page in a browser
    (`docs/corpus.md`), which is a real difference.
  - Each coder had the codebook in `docs/corpus.md`, and neither saw the other's labels or the
    keyword rule's guess (`auto_sector`).
- **ID-link coders.** Each coder saw its sheet columns only (`data/labels/edges/sheet_coder*.csv`)
  and followed the rules in `docs/edge_labelling.md`. The coders were told not to open the example
  request URLs, and their notes start with "AI coder agent:".
- **Adjudicator.** The adjudicator saw the 49 disputed rows, with both coders' labels and reasons.
  It applied one rule per kind of dispute:
  - a value stored and stable across pages counts as yes;
  - a one-page token that is never stored counts as no;
  - a fragment of compressed WebEngage localStorage counts as unsure (38 rows).
- **Raters.** Each rater saw one text case file per site, made by `tools/ai_labelling/evidence.py`.
  - The case file holds what the app's case file shows: counts, findings, companies, risky scripts,
    confirmed ID sharing and security checks.
  - It contains **no score**, and the raters did not see `sites.csv` or `scores.csv`.
  - Each rater worked alone and rated privacy risk and security risk on a 1–7 scale.

## Why the numbers need care

- **Shared blind spots.** Two AI agents agreeing is weaker evidence than two people agreeing. Agents
  built on the same model can make the same mistake, so κ and α here measure consistency between
  agents, not reliability between people. α above 0.9 is higher than human raters usually reach,
  which is itself a reason for caution.
- **The validation gate passed on AI ratings.** The app now shows the score, labelled
  "Provisional: rated by 3 independent AI rater agents … human expert ratings pending"
  (`data/labels/score/validation.json`). That label must stay until people have rated the sites.
- **The raters found a real bug.** Two raters noted that a refund *policy* page (Fortis) and a
  payments *statistics* page (RBI) were called "login/payment pages". The URL rule had matched the
  word "payment". From now on a URL match alone no longer counts on information pages, while a real
  password or card field always does (`tracemap/security/sri.py`, `page_sensitivity`). Validation
  was re-run after the fix with the same ratings: τ-b 0.74 for privacy and 0.712 for security, both
  with p < 10⁻⁷.
- **Sector disagreements show where the codebook is unclear.** Of the 2,000 rows, 448 got different
  sectors from the two coders. The main splits were:
  - ecommerce vs none (83 rows) and ecommerce vs health (70, mostly online pharmacies);
  - government vs banking (65, mostly public-sector banks);
  - government vs none (65).

  Only rows where both coders gave the same sector entered the study list. As a result,
  **government has only 90 sites** and banking 174, instead of 300 each.

## What the team should do before calling any of this human-checked

1. **Sector labels.** Two team members each recode a random 100 rows without looking at the AI
   labels. Report κ between the humans and between each human and each agent.
2. **ID-link labels.** Recode 50 random rows, plus the 38 "unsure" WebEngage rows. Then retrain
   (`edges agree`, then `edges train`).
3. **Ratings.** At least 3 team members fill `rater_<name>.csv` as `docs/score.md` describes. Then
   re-run `score experts agree` without `--note`. If people and agents disagree, report it.

## Files

- Inputs the agents saw: `var/team/in/` and `var/rating_evidence/`. These are not in git: they hold
  page text and full case files.
- Agent outputs:
  - `var/team/out/` (not in git);
  - merged into `data/corpus/study_candidates.csv` (the `notes` column starts with "AI coder agents");
  - `data/labels/edges/` and `data/labels/score/rater_AI-*.csv`. These are kept out of git because
    the repository is public; share them inside the team only.
- The validation verdict, with its note: `data/labels/score/validation.json`.
