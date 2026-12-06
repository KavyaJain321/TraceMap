# Hand-labelling ID-sharing edges (step 6a)

TraceMap draws a **shared-ID edge** between two companies on a site when the same identifier-like
value reaches both of them. The A/B/A2 test (Englehardt-style: the value must differ for a second
fresh user B and stay the same when user A comes back as A2) filters out many false edges. It still
uses fixed confidence values (0.8 / 0.45 / 0.3), and nobody has checked how often it is right.

This step measures that. Two coders label about 300 candidate edges by hand. TraceMap then:

1. reports how well the two coders agree (Cohen's kappa);
2. measures how often the current rule is right, weighted back to all edges on the pilot sites;
3. trains a small logistic-regression model on the labels. It is checked with cross-validation
   grouped by site, using the Brier score, log loss, AUC and a reliability diagram, against the
   fixed rule. The graph uses the model's confidence once a model has been trained.

## Commands

```
python -m tracemap edges sheet --run var/pilot/pilot_50_full   # makes the two sheets
python -m tracemap edges agree                                  # after both coders finish
python -m tracemap edges train                                  # after disagreements are settled
```

The files are in `data/labels/edges/`:

| File | Who uses it |
|---|---|
| `sheet_coder1.csv`, `sheet_coder2.csv` | one per coder; the same rows in a different order |
| `edge_candidates.jsonl` | TraceMap only: hidden features, A/B/A2 outcome, stratum, sampling weight |
| `adjudication.csv` | both coders together: the rows where they disagreed |
| `labels_final.csv` | written by `agree`: the agreed labels plus the settled ones |
| `edge_model_report.md/.json`, `reliability.svg` | written by `train` |

### How the rows were chosen

All candidates come from the full pilot re-scan, which uses profiles A, B and A2.

- **Strata:** A/B/A2 outcome (passed and confirmed, passed without a B comparison, single profile,
  rejected) × how the value travelled (sent in a URL, redirect or POST, or only stored in cookies or
  storage). Each stratum gets an equal share; small strata give their unused share to the others.
- **Spread:** at most two company pairs per value per site, and sites are taken in turn, so a few
  busy sites cannot fill the sheet.
- **Rejected values are included on purpose.** They show what the test misses.
- **Weights:** each row stores a weight (candidates in its stratum ÷ rows sampled from it), so
  results can be scaled back to all candidates.
- **Seed:** 20261206, so the sample can be reproduced.

**The real sheet (6 Dec 2026, from `pilot_50_full`).** There are 9,835 candidate edges from 46
sites; 300 rows were sampled from 46 sites. No candidate is "single profile", because every site was
scanned with A, B and A2.

| Stratum | Candidates | Rows |
|---|---|---|
| confirmed / sent | 557 | 100 |
| confirmed / stored only | 9 | 8 |
| passed, no B comparison / sent | 178 | 45 |
| passed, no B comparison / stored only | 3 | 3 |
| rejected / sent | 9,043 | 99 |
| rejected / stored only | 45 | 45 |

The rows are spread across sites, but some sites supply more than others:
- simplilearn.com supplies 32 rows; Nykaa 17; Unacademy and Myntra 14 each.
- No site supplies more than 11% of the rows.

Generating the sheet takes under a minute.

## Rules for coders

**Label on your own.** Do not discuss rows with the other coder until you have both finished. The
sheet does not show TraceMap's verdict, so do not try to work it out.

**Do not open the example request addresses in a browser.** Opening one would send the identifier
to the tracker again, and this study is passive. Read the address as text: the domain, path and
parameter names are enough.

**The values are not personal data.** Each one was made for TraceMap's throwaway crawler profile,
which has no account, no login and no real person behind it. Keep the sheets inside the team anyway.

### Columns

| Column | Meaning |
|---|---|
| `party_a`, `party_b` | the two registrable domains that held the value, with their owner company if known |
| `value` | the value itself |
| `where_at_a`, `where_at_b` | where each party held it: URL parameter `uid`, cookie sent `_ga`, cookie stored, localStorage key, POST field, URL path segment |
| `how_sent` | how it travelled: URL parameter, redirect, POST body, Cookie header, stored only |
| `pages_seen` | on how many of the site's pages it was seen |
| `example_requests` | up to 4 captured request addresses, separated by `\|` |
| `label` | **yes**, **no** or **unsure** (you fill this in) |
| `reason` | one reason code from the table below (you fill this in) |
| `notes` | anything else (optional) |

### The question

> Could this value let **both** parties recognise **this same browser** (user) again, on this site
> or elsewhere?

Answer **yes** if the value is a per-browser or per-user identifier and both parties received it.
It does not matter whether the sharing was intended, or whether the two parties belong to the same
company; ownership is handled separately.

Answer **no** if the value would be the same for every visitor, changes on every request, or does
not identify anyone.

Answer **unsure** only if the evidence on the row really is not enough. Do not use it for "probably
yes": choose yes or no when you lean one way.

### Reason codes

| Code | Label | When to use it | Examples |
|---|---|---|---|
| `user_id` | yes | client, visitor, device or user ID in a cookie, storage or a parameter | `_ga` / `cid=1234567890.1712345678`, `_fbp`, `uid=…`, `visitor_id`, `anonymous_id`, a UUID in `device_id` |
| `synced_id` | yes | ID passed from one ad company to another (cookie sync / ID matching) | `partner_uid=…`, `/match?…&uid=`, a redirect chain carrying the same value |
| `hashed_id` | yes | a hash or encoded form of a user/device ID | long hex in `hashed_uid`, a base64 string that holds a visitor ID |
| `site_key` | no | API key, account, property, container or app ID: the same for every visitor | `tid=UA-…`, `G-XXXX`, `GTM-…`, `api_key`, `app_id`, a pixel ID |
| `session` | no | one-off token: session nonce, request ID, CSRF token, cache-buster, random number | `sid` that changes every page, `rnd`, `cb=`, `_t=`, `requestId` |
| `time` | no | timestamp, date, counter or duration | `1733470000123`, `lastJoinedTimeMs` |
| `content` | no | page, product, campaign, ad creative, slot or category ID | `item_id`, `utm_campaign`, `creative=`, `adunit` |
| `build` | no | file, build, version or hash of content (not of a user) | `v=3f9a1c2`, `chunk-7d8e9f.js`, a CSS hash |
| `text` | no | key name, word or text fragment picked up by mistake | `lastJoinedTimeMs` as a word, a JSON field name |
| `unclear` | unsure | the row does not show enough to decide | |

**Tips**

- **Same key on both sides** (`_ga` at both parties): if the key is a known user cookie, label it
  yes. If the value merely reached a company's own CDN or sub-brand, it is still yes; the
  same-owner flag handles that case.
- **IDs inside long values:** a GA client ID looks like `1234567890.1712345678`. Its first half is
  random per browser, so yes. Its second half is a timestamp; if the value is only that half, it is
  `time`, no.
- **Appears in many places:** a value seen on several pages, or in both a cookie and a URL, leans
  toward yes. A value only in a URL path, or only once, needs a closer look.
- **Unknown parameter names:** decide from the value's shape and its context in the URL.

### Time

About 1 minute per row, so about 5 hours per coder for 300 rows. Split it into sittings of at most 1
hour, to avoid fatigue.

## After labelling

1. Put both filled sheets back in `data/labels/edges/`, with the same file names. Then run
   `python -m tracemap edges agree`. It prints:
   - kappa for yes / no / unsure;
   - kappa for yes / no only, leaving out rows where either coder said unsure;
   - the confusion table.

   It also writes `adjudication.csv`.
2. Meet and fill `final_label` for every row in `adjudication.csv`. Run `agree` again; settled rows
   are kept, and `labels_final.csv` is rewritten.
3. Run `python -m tracemap edges train`. It writes the model to `data/models/edge_model.json` and
   the report files. From then on, scans and `python -m tracemap analyze` use the model's
   confidence: each edge's `confidence_source` field says `"model"`. Set `TRACEMAP_EDGE_MODEL=0`
   to go back to the fixed rule; the test suite does this.

**What to report in the paper:**
- kappa, with the number of rows;
- weighted precision of the current rule's edges;
- the Brier score, log loss and AUC of the model and of the fixed rule, from site-grouped
  cross-validation;
- the reliability diagram;
- the coefficient table.

If kappa is below 0.6, the definitions are not clear enough. Revise the reason codes, then relabel a
fresh sample before training.

## Result (6 Dec 2026, AI coder agents)

Both coders and the adjudicator were **AI agents, not people** (`docs/ai_assisted_labelling.md`).

- **Agreement:** 300 rows labelled by both coders, and they agreed on 251. κ = 0.705 over
  yes/no/unsure and **κ = 0.838 over yes/no** (270 rows).
- **Adjudication:** the 49 disputes were settled as 9 yes, 2 no and 38 unsure. All 38 unsure rows are
  WebEngage localStorage fragments that were never sent in a request.
- **Model:** trained on 259 labelled edges from 46 sites, with site-grouped 5-fold cross-validation.

  | | Brier | Log loss | AUC |
  |---|---|---|---|
  | Logistic regression | 0.037 | 0.145 | 0.986 |
  | Fixed rule (0.8 / 0.45 / 0.3) | 0.091 | 0.365 | 0.933 |

- **Graph edges:** weighted by confidence, 88.8% of the current graph's edges are real per-user IDs.
- **Strongest features:** a stored value, consistency across pages and a user-like key name raise
  the confidence; a value rejected by the A/B check, or the same for both visitors, lowers it.

The pilot scans were re-analysed with the model. Before this is called human-checked, 50 random rows
and the 38 unsure rows need a human recode.
