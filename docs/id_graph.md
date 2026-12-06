# Corpus-level ID-sharing graph (step 6b)

```
python -m tracemap graph --run var/pilot/pilot_50_full [--min-conf 0.5] [--seeds 100] [--nulls 100] [--cross-owner-only] [--jackknife]
```

The command writes three files to the run folder:
- `corpus_graph.json`: all numbers;
- `corpus_graph.md`: a short report;
- `corpus_graph.graphml`: the graph itself, which opens in Gephi or Cytoscape.

Code: `tracemap/collusion/corpus_graph.py`. Tests: `tests/test_corpus_graph.py`.

## Graph

- **Nodes:** third-party registrable domains. The scanned site and domains owned by the site's own
  company (for example flixcart.com on flipkart.com) are left out.
- **Links:** two domains are linked when, on at least one site, the same per-user identifier reached
  both. In other words, a per-site `shared_id` edge with confidence ≥ `--min-conf`.
  - The default threshold of 0.5 keeps edges that passed the A/B/A2 test.
  - Once the edge model is trained (step 6a, `docs/edge_labelling.md`), confidence comes from that
    model instead.
- **Weight:** the number of sites where the link was seen.
- **Same-company links:** links between two domains of one company are kept and counted. Use
  `--cross-owner-only` to drop them.

## Questions and methods

| Question | Method | Reported as |
|---|---|---|
| Who are the hubs? | degree, weighted degree (sites), betweenness | top 15 table |
| Does the graph form clusters? | Leiden (`graspologic-native`, a project dependency; its quality score equals networkx modularity, checked on the karate-club graph) with 100 seeds; otherwise networkx Louvain with every disconnected community split into its connected parts (the guarantee Leiden adds) | best and mean modularity Q, number of communities |
| Are the clusters stable? | mean pairwise ARI between the 100 runs; consensus partition = pairs placed together in at least half of the runs | seed-stability ARI, consensus communities |
| Is the clustering more than chance? | configuration-model null: 100 degree-preserving rewirings (10 double-edge swaps per link), same method on each (best of 10 seeds). Done on the unweighted graph: moving site counts onto random links would let a few heavy links decide Q | z-score, one-sided p |
| Are the clusters just companies? | NMI and ARI between the consensus communities and the ownership partition (domains of one owner = one group; unknown owner = its own group), on all domains and on domains with a known owner | NMI, ARI, share of links between different companies |
| Does one site drive the result? | `--jackknife`: drop each site that adds a link, rebuild the graph and rerun the analysis (20 seeds, 30 nulls per run) | links touching each site; min–max of Q, z, NMI, ARI and cross-company share |

**How to read NMI against ownership:**
- Near 1: identifiers mostly stay inside one company's domains.
- Clearly below 1, with a high share of cross-company links: identifiers cross company borders.
  This is the pattern Bashir & Wilson (2018) describe for ad exchanges.

NMI is high when there are many small groups even if they do not match well, so also read the ARI.

## Results on the full pilot re-scan (6 Dec 2026)

> **Update, late on 6 Dec: edge-confidence model.** The pilot was re-analysed with the edge model
> trained on the ID-link labels. Those labels came from AI coder agents (`docs/ai_assisted_labelling.md`).
> The graph barely changed:
> - 60 domains and 163 links (before: 63 and 167), with 17 links inside one company;
> - Leiden Q = 0.58 with 12–13 communities, and seed ARI 0.98;
> - null model z = 24.1;
> - NMI against ownership 0.76 and ARI 0.22 (known owners), with 90% cross-company links.
>
> In the leave-one-site-out check:
> - Q stays between 0.51 and 0.60, z between 10.1 and 35.0, and NMI between 0.73 and 0.77;
> - Nykaa still touches 55% of links.
>
> The numbers below are from the fixed rule.

Run: `pilot_50_full`. 48 of 50 sites completed (AJIO bot-blocked us; PNB's page did not load because its certificate had expired, so it had no ID links either way). Each site was scanned with
profiles A, B and A2 on the landing page plus 4 inner pages, with no cookie choice made. This is a
convenience sample of 10 sites per sector, so read the numbers as a check of the method, not as
study findings. The edges use the fixed rule (confidence ≥ 0.5, which means the value passed the
A/B/A2 test); the edge model is not trained yet. `python -m tracemap graph --jackknife` takes about
25 seconds.

- **Size:** 63 domains and 167 links in 8 connected parts. 20 links (12%) are inside one company.
  The links come from 34 of the 50 sites:
  - 27 sites add links between different companies, and none of them is a government site;
  - 7 sites add only same-company links. Two of these are government sites: MyGov (Human
    Security's two domains) and IRCTC.
- **Hubs:** doubleclick.net (degree 23, 82 site-links), google.com (16, 71), adnxs.com (14), then
  a block of ad exchanges with degree 12 (Rubicon, Index Exchange, Teads, Taboola, GENIEE, MicroAd and
  others), then facebook.com (11, 32).
- **Communities:** Leiden, Q = 0.58 (mean of 100 seeds 0.58). There are 13 communities, both in
  the best run and in the consensus. Seed-stability ARI is 0.98.
  - an ad-exchange / header-bidding group: Xandr, Rubicon, Taboola, Teads, GENIEE and others;
  - a Google group, which also contains VWO, AppDynamics and two sites' own CDNs;
  - an Adobe / data-broker group: demdex, Bombora, TransUnion (agkn), eyeota, Lotame (crwdcntrl),
    Comscore;
  - a Facebook / Segment / Amplitude group;
  - CleverTap with Akamai mPulse;
  - Microsoft (Bing, Clarity) with New Relic.
- **Null model:** unweighted Q = 0.535 against 0.315 ± 0.009 for 100 rewired graphs, so z = 24.6
  and p = 0.01. 0.01 is the smallest p-value 100 rewirings can show.
- **Ownership:**
  - On the 55 domains with a known owner, NMI is 0.77 and ARI 0.27. On all domains, NMI is 0.74 and
    ARI 0.19.
  - 88% of links join two different companies.
  - The communities are clearly not just companies: most join several owners. This matches the
    pattern Bashir & Wilson (2018) describe.
- **Without same-company links** (`--cross-owner-only`): 53 domains and 147 links. Q is 0.55 and
  z is 21.6. NMI against ownership is 0.60, and ARI is 0.01, which is chance level.
- **One site dominates (`--jackknife`):** 90 of the 167 links (54%) involve nykaa.com, where one
  identifier reached a dozen ad exchanges. The next sites are unacademy.com (15 links), pharmeasy.in
  (14), careers360.com (13) and croma.com (13). Dropping any one site keeps the conclusions:

  | Measure | Range |
  |---|---|
  | Q | 0.50–0.59 |
  | z | 11.5–31.3 |
  | NMI (known owner) | 0.74–0.77 |
  | ARI (known owner) | 0.22–0.29 |
  | Cross-company share | 0.80–0.89 |

  Without Nykaa, the graph has 95 links and z = 11.5. The study corpus should report this check as
  well.
- **The A/B/A2 test matters:**
  - The quick first pilot (one profile, every repeated value counted) had 480 shared-ID edges on 38
    sites.
  - The full re-scan keeps 192 edges on 27 sites.
  - The 300 hand labels will show how many of the rejected values were real identifiers.

Re-run the graph once the edge model is trained.

## Smoke run on the first pilot (quick scans; superseded)

The first pilot used quick scans with one profile, so every edge was unconfirmed. That run used
`--min-conf 0.3` and showed that the method works end to end:
- 94 domains and 308 links;
- Leiden Q 0.29, 17 communities, z 8.3;
- NMI 0.68 and ARI 0.11 against ownership.
