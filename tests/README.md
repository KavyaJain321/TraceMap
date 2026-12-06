# TraceMap test suite

234 tests (218 fast, 16 end-to-end). Two kinds:

| Kind | Marker | Needs | Time | Run with |
|---|---|---|---|---|
| Fast (unit + API) | none | Python only, no network | ~10 s | `.venv/Scripts/python.exe -m pytest -m "not browser"` |
| End-to-end (testbed) | `browser` | Chrome or Playwright's Chromium | ~5 min | `.venv/Scripts/python.exe -m pytest -m browser` |

`.venv/Scripts/python.exe -m pytest` runs both. Run the fast suite after every change and the full suite before every commit.

## No network, no real data

* `conftest.py` turns off every online lookup: `TRACEMAP_VULN_LOOKUPS=0` (OSV.dev/FIRST.org; only the
  local cache in `data/raw/vulncache` is used) and `TRACEMAP_RDAP=0` (rdap.org; on by default outside
  the tests). The RDAP tests use fake fetch functions instead. `TRACEMAP_EDGE_MODEL=0` keeps the graph on
  the fixed confidence rule even after an edge model has been trained locally.
* The end-to-end tests scan only the local testbed (`testbed/server.py`, port 8766), which runs
  inside the test process. Its sites are `*.localhost` names. Its dead domain is `cdn.tm-gone.invalid`,
  which Chrome answers locally as "not found" (`--host-resolver-rules`, RFC 6761), so no DNS query
  leaves the machine.
* Canary values are synthetic (`9876543210`, `example.com` addresses). No real person's data is used.
* Library tests that need the retire.js signature file (`data/raw/jsrepository-v4.json`) are skipped
  if it has not been fetched (`python -m tracemap security fetch`).

## Ground truth

Everything planted in the testbed is listed in `testbed/ground_truth.json`. The end-to-end tests
score each detector against it, with a negative control for each one:

| Detector | Planted on shop.localhost | Negative control |
|---|---|---|
| Third parties, trackers | 6 companies + 1 dead domain | clean.localhost: no third parties |
| Leaks of typed details | 5 leaks (sha256, base64, URL-encoded, in an iframe) | a canary that is never typed must not be found |
| ID sharing | adnet-a → broker-b cookie sync | |
| Fingerprinting, form reading | analytics-c, leaky-d, replay-f | |
| Vulnerable libraries | jQuery 1.12.4 (CVEs, one on CISA KEV) | Bootstrap 5.3.3 (no CVE) |
| Security headers | report-only CSP, no framing protection, `unsafe-url` referrer, session cookie without HttpOnly, version in `Server` | clean.localhost passes every check |
| Script integrity (SRI) | login page: 4 scripts without a hash, 1 correct hash, 1 wrong hash | non-login pages are not flagged |
| Dead (dangling) domains | `cdn.tm-gone.invalid/chat-widget.js` on the home page | clean.localhost: none |
| Script changes (`tracemap diff`) | release 2: new third-party script on /login, rebuilt app.js, CSP header removed | two scans of the same release: no changes |
| Bot walls | blocked.localhost | |
| Sites that never load | a closed local port (connection refused) | |

To add a check: plant the case in `testbed/server.py`, write it into `ground_truth.json`, assert it
in `test_testbed_e2e.py`, and add a negative control.

## Files

| File | Tests | What it covers |
|---|---|---|
| `test_units.py` | 47 | domains, subpage choice, block detection, filter lists, leak matching (plain, hashed, nested, encoded), canaries, storage, opt-out list, India supplement list, corpus sampling and Cohen's kappa, version ranges, CVSS 3.1 formula, library detection (incl. the six cases where the retire.js comparison found TraceMap bugs) |
| `test_security_headers.py` | 34 | HTTPS, HSTS, CSP parsing and weaknesses, clickjacking, nosniff, Referrer-Policy, cookie flags (session vs ordinary, deletions), mixed content, version disclosure, which response is the landing page (redirects, bot-wall 202, JavaScript redirects) |
| `test_security_sri.py` | 8 | integrity hash matching (browser rules), public CDNs, per-tag classification, tampered file, findings on login pages, older scans |
| `test_security_dangling.py` | 24 | which failures count, hiccups in another visit, own/IP hosts skipped, registration from other hosts, RDAP (registry 404, 404 from rdap.org itself, 200, errors, cache, reserved test names never sent, setting on by default and off in tests), finding severities |
| `test_security_diff.py` | 15 | script keys (build hashes), unchanged/changed/added/removed, alerts on login pages, same-owner domains, only common pages compared, rotating bodies, header changes and CSP nonces, CLI with `--json` and `--fail-on-alert` |
| `test_validate_retire.py` | 5 | retire.js comparison: export (one copy per body, original names), retire.js output parsing (Windows paths), agreement counts, disagreement listing, kappa |
| `test_edges.py` | 17 | ID-edge candidates from synthetic A/B/A2 records (confirmed and the three rejected outcomes), model features, stratified sampling (reproducible, weights, per-value cap), coder sheets hide TraceMap's verdict, Cohen's kappa and adjudication, logistic regression (signs, calibration, L2), Brier/log loss/AUC/reliability, site-grouped folds, training end to end and the graph using the model |
| `test_corpus_graph.py` | 12 | corpus graph from scan results (own site and own-company domains left out, confidence threshold, site counts), ownership partition, NMI/ARI, planted two-group graph found and stable, disconnected communities split, Leiden and the Louvain fallback both find the planted groups, consensus, rewiring keeps degrees, null-model z high for planted structure and near 0 for a random graph, leave-one-site-out finds a site that drives the graph |
| `test_api.py` | 12 | SSRF guard, listing, proof lookup, path traversal, event replay, site filter, diff endpoint |
| `test_report.py` | 2 | pilot report; dashboard issue flags per scan (own-company scripts and domains left out, checks that did not run are None, not False), per-sector counts and denominators, corpus-graph summary, run list API |
| `test_evidence.py` | 7 | evidence bundle is a valid BagIt bag (manifest covers every payload file, Payload-Oxum, tag manifest), stored files copied byte for byte, same bytes on rebuild, HAR 1.2 required fields (redirects, POST bodies, cookies, failed requests, page refs, time order), findings index points at HAR entries and scripts, missing blobs reported, tampering caught (changed, added, removed files, edited bag-info, path traversal, not a zip), API download with hash header |
| `test_parallel_runner.py` | 8 | parallel study runner: sector round-robin, every site scanned once with at most N at a time, progress.json, failed sites become error rows and `--retry-errors` replaces them (newest row wins), resume skips finished sites, a crashed worker pool is restarted and its sites queued again, stability subset balanced and reproducible; 1 end-to-end test runs real worker processes on the testbed (port 8767) |
| `test_stability.py` | 7 | ICC(2,1) against Shrout & Fleiss (1979), Fleiss' kappa against the reference example, Kendall's W against its Spearman relation (with ties), Jaccard, bootstrap CI, run time without idle pauses; two-run comparison (incl. draft score ICC) (blocked sites left out, own-company domains and low-confidence ID links ignored, speed-up, least stable sites, tracker churn) |
| `test_score.py` | 14 | scorecard: points tables monotone and each subscore out of 100, own domains and same-company links left out, checks that did not run are not 0, aggregation and weights, threshold and ID-confidence factors, total hidden until validated; Sobol indices (a factor with nothing to act on gets 0); Krippendorff's alpha against Krippendorff's published example; expert sample balanced, reproducible and blind; validation gate passes and fails; leak-risk EBM (too few labels, beats the tracker-count baseline when the signal is elsewhere) |
| `test_sector_stats.py` | 7 | Dunn's z squared equals Kruskal-Wallis H for two groups (with ties), Holm adjustment, Cliff's delta and its BCa CI, negative-binomial GLM recovers planted rate ratios and dispersion, not estimable when a sector is all zero, report, popularity bands from the list file |
| `test_testbed_e2e.py` | 15 | full scans of the testbed against the ground truth above; a site that never loads is an error, not a scan with 0 trackers; every planted problem appears in the scorecard |

`security_helpers.py` builds synthetic crawl records (`record`, `req`, `page`) for the security tests.

## Checking real sites by hand

The tests never touch real websites. To check a detector on real data, re-run analysis on saved
scans (`python -m tracemap analyze`) or compare two saved scans (`python -m tracemap diff A B`);
neither opens a browser.
