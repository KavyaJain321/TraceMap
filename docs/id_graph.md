# Corpus-level ID-sharing graph (step 6b)

```
python -m tracemap graph --run var/pilot/pilot_50_full [--min-conf 0.5] [--seeds 100] [--nulls 100] [--cross-owner-only]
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

**How to read NMI against ownership:**
- Near 1: identifiers mostly stay inside one company's domains.
- Clearly below 1, with a high share of cross-company links: identifiers cross company borders.
  This is the pattern Bashir & Wilson (2018) describe for ad exchanges.

NMI is high when there are many small groups even if they do not match well, so also read the ARI.

## Smoke run on the first pilot (quick scans, not for the paper)

The first pilot used quick scans with a single profile, so every edge is unconfirmed (confidence
0.3–0.4). This run used `--min-conf 0.3` and only shows that the method works end to end. It took
about 10 seconds.

- **Size:** 94 domains and 308 links; 47 links (15%) are inside one company.
- **Hubs:** google.com, doubleclick.net, google.co.in, facebook.com, google-analytics.com.
- **Communities:** Leiden (graspologic-native 1.3.1), Q = 0.29; 17 communities; seed-stability ARI 0.90. The Louvain fallback gives almost the same: Q 0.29, ARI 0.93.
- **Null model:** unweighted Q = 0.317 against 0.264 ± 0.006 for the rewired graphs (z = 8.3,
  p = 0.01; 0.01 is the smallest p-value 100 rewirings can show).
- **Ownership:** NMI 0.68–0.69 but ARI 0.11–0.13. The largest community mixes Google with Pinterest,
  Amazon and MoEngage; another mixes Twitter, Microsoft, WebEngage and Cloudflare.

The numbers for the paper come from the full re-scan (`pilot_50_full`, A/B/A2 profiles) and later
the study corpus.
