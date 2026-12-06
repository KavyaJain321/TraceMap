# Security checks

Five passive checks (Phase 7, 6 Dec 2026). All of them read only what the site already sends to every
visitor; none sends a request to test or exploit anything.

| # | Check | Code | Labels | Validated by |
|---|---|---|---|---|
| 1 | JavaScript libraries with known vulnerabilities | `tracemap/security/libraries.py`, `vulndb.py` | CVE, CVSS 3.1, CISA KEV, EPSS; OWASP A06 | testbed + pilot |
| 2 | Security headers and transport | `headers.py` | CWE + OWASP A02/A05 (no CVSS: weaknesses, not CVEs) | 34 unit tests, testbed, negative control |
| 3 | Script integrity (SRI) on login/payment pages | `sri.py` | CWE-353, CWE-829, OWASP A08, PCI DSS 6.4.3 | 8 unit tests, testbed |
| 4 | Dead (dangling) third-party domains | `dangling.py` | CWE-829, OWASP A08 | 19 unit tests, testbed |
| 5 | Script changes between scans (`tracemap diff`) | `diff.py` | PCI DSS 6.4.3 / 11.6.1 | 15 unit tests, testbed release switch |

How each is tested: `tests/README.md`.

---

# 1. JavaScript libraries with known vulnerabilities (CVE, CVSS, KEV, EPSS)

OWASP Top 10 2021 **A06 Vulnerable and Outdated Components**.

## What it does

| Step | How | Source (licence) |
|---|---|---|
| 1. Which library and version | Script URL, file name, file text and SHA-1 matched against signatures | retire.js `jsrepository-v4.json` (Apache-2.0) |
| 2. Which published advisories affect that version | Version ranges in the same file; only entries with a CVE or GitHub advisory id count | retire.js |
| 3. How severe (CVSS) | CVSS v3.x vector from the GitHub advisory (else the CVE record), base score computed with the FIRST v3.1 formula (`tracemap/security/vulndb.py`) | OSV.dev API (GHSA data CC BY 4.0; NVD public domain) |
| 4. Exploited in the wild? | CVE on CISA's Known Exploited Vulnerabilities catalogue | CISA KEV (public domain) |
| 5. How likely to be exploited soon | EPSS: probability of exploitation activity in the next 30 days | FIRST.org EPSS API |

Commands:

```
python -m tracemap security fetch      # retire.js signatures + CISA KEV -> data/raw/ (sha256 in manifest.json)
python -m tracemap analyze             # runs the check on every saved scan (new scans run it automatically)
python -m tracemap security report     # sector table for the pilot -> var/pilot/pilot_50/security.json
```

OSV and EPSS answers are cached in `data/raw/vulncache/` with the date fetched; `TRACEMAP_VULN_LOOKUPS=0`
uses the cache only. Only advisory ids (CVE-..., GHSA-...) are sent to these services, never site data.

## Ethics and wording

- **Passive only.** Versions are read from script files the site already sent to every visitor. We never
  send a request to test or exploit a vulnerability (that would be unauthorised access under IT Act s.43/66
  and outside the ethics protocol).
- **"Uses a version with published vulnerabilities", never "is hackable" or "was hacked".** Whether a
  library flaw is reachable depends on how the site calls it; some advisories (e.g. many for axios) only
  apply when the library runs on a server, not in the browser. The UI and findings say this.
- CVSS rates the vulnerability in general, not this site (no environmental score).
- KEV and EPSS are about the CVE worldwide, not about attacks on this site.
- Serious cases (KEV CVEs on login/payment pages of banks and government sites) go into responsible
  disclosure (`docs/ethics_protocol.md`).

## Validation

- **Test shop ground truth** (`testbed/`): the shop serves a file with jQuery 1.12.4's version banner
  (known CVEs) and one with Bootstrap 5.3.3's banner (none). The end-to-end test requires both to be found,
  CVE-2020-11022 and CVE-2020-11023 to be listed for jQuery, Bootstrap to have no advisories, and nothing
  else to be reported (`tests/test_testbed_e2e.py::test_vulnerable_library_ground_truth`). Passes.
- **Speed-up check:** a fixed-text pre-check skips patterns whose required text is absent; results on all
  49 pilot sites were identical with and without it (0 differences), runtime 10+ min -> ~1 min.
- **CVSS formula:** unit tests against FIRST's published examples (6.1, 9.8, 3.1).
- **Agreement with the official retire.js tool** (6 Dec 2026, `python -m tracemap security export|validate`,
  results in `var/pilot/pilot_50/retire_agreement.json`): retire.js 6.1.2 and TraceMap were given the same
  5,935 script files saved from the 49 pilot scans (no site visited again) and the same signature file.
  - *Fidelity* (TraceMap run the way the retire.js command-line tool works): **identical results on all
    5,935 files**, 230 library versions found by both, none by only one.
  - *As used in scans*: 227 found by both, 6 only by TraceMap, 3 only by retire.js (precision 0.974,
    recall 0.987 with retire.js as reference); the site verdict "loads a version with a published
    advisory" agrees on all 49 sites (31 yes, 18 no; Cohen's kappa 1.0). Every one of the 5 differing files
    was checked by hand and is a deliberate design difference in which TraceMap is right:
    rbi.org.in serves jQuery 3.5.1 under the name `jquery-1.7.2.min.js` and a netmeds partner serves 3.7.1
    as `jquery-3.4.1.min.js` (retire.js reports the name, TraceMap the file text); pib.gov.in's
    `jquery-3.7.1.min_all_js.js` also bundles Bootstrap 3.4.1 (retire.js stops at the name); MathJax 3.2.2 on
    careers360.com is known from the CDN address, which a file on disk does not have.
  - The comparison found six real TraceMap bugs, all fixed with a test each: scripts were read only up to
    3 MB (bundles of 3.2-3.9 MB were missed); Windows line endings were not normalised; only the first
    match in a file was used; file-name rules were not matched against the whole name and build hashes
    were taken as versions; one lodash rule with a variable-width lookbehind (not supported by Python's
    `re`) was silently dropped; a version in a file name was reported even when the file text said
    otherwise. Two pilot figures changed: sites with a known-exploited CVE 6 -> 5 (netmeds.com's
    "jQuery 3.4.1" is 3.7.1), and rbi.org.in's "jQuery 1.7.2" is 3.5.1 (it still has 1.11.2).
  - To repeat on the 100-site study sample once it is crawled: `export`, run retire.js
    (`retire -v --path <folder> --jsrepo data/raw/retire/jsrepository-v4.json --outputformat json`), `validate`.

## Limits

- retire.js's `func` and `ast` detectors need a JavaScript engine and are not used, so detection is a
  lower bound (libraries bundled without a version banner are missed).
- A site may patch an old version itself; we cannot see that.
- Advisory data changes daily: every report states the KEV catalogue version and the fetch dates.

## Pilot result (49 sites, quick passive scans of 7 Oct 2026, re-analysed 6 Dec 2026)

| Sector | Sites | Vulnerable library | CVSS >= 7 | On CISA KEV | Vulnerable copy on own server |
|---|---|---|---|---|---|
| Government | 10 | 8 | 3 | 2 | 5 |
| Banking | 10 | 4 | 2 | 0 | 3 |
| Health | 10 | 7 | 3 | 0 | 5 |
| E-commerce | 9 | 6 | 4 | 1 | 2 |
| Education | 10 | 6 | 4 | 2 | 3 |
| **All** | 49 | **31** | 16 | **5** | 18 |

- Most common: Swiper (7 sites), Bootstrap (6), jQuery (5), axios (5), Next.js (5), DOMPurify (4).
- The only known-exploited CVE seen: **CVE-2020-11023** (jQuery < 3.5.0, cross-site scripting; on CISA KEV,
  EPSS ~85%), on 5 sites: mygov.in, rbi.org.in (jQuery 1.11.2 from its own server), amazon.in, byjus.com,
  simplilearn.com. (Figures after the retire.js comparison fixes of 6 Dec 2026; an earlier count of 6
  included netmeds.com through a file named jquery-3.4.1 that contains 3.7.1.)
- Pilot sample, not the study: no sector claims until the 1,500-site run.


---

# 2. Security headers and transport

Read from the landing page's document response (after redirects; a bot wall's 202 is skipped in favour of
the real page; if the page moves on with JavaScript, the site's own document whose address the final one
starts with). Modelled on the MDN HTTP Observatory tests.

| Check | Fail | Warn | Label |
|---|---|---|---|
| HTTPS | page over plain HTTP | | CWE-319, A02 |
| HSTS | no header | max-age under 180 days | CWE-319, A05 |
| Content-Security-Policy | none | report-only; `unsafe-inline` (without nonce/hash/strict-dynamic), `unsafe-eval`, `*`/`https:` sources, no `object-src 'none'` | CWE-693, A05 |
| Clickjacking | neither X-Frame-Options nor `frame-ancestors` | | CWE-1021, A05 |
| X-Content-Type-Options | not `nosniff` | | CWE-693, A05 |
| Referrer-Policy | `unsafe-url`, `no-referrer-when-downgrade` (full address to third parties) | | CWE-200, A05 |
| Cookie flags (site's own cookies) | login/session cookie without Secure (on HTTPS) or HttpOnly | other cookies without Secure | CWE-614 / CWE-1004, A05 |
| Mixed content | scripts/data over HTTP on an HTTPS page | images/media over HTTP | CWE-319, A02 |
| Software versions | (info) `Server`/`X-Powered-By` with a version number | | CWE-200 |

Limits: only HTTP headers are read (a CSP in a `<meta>` tag is not seen); only the landing page is graded;
cookie deletions (`Max-Age=0`, past `Expires`) are ignored.

**Pilot (49 sites, re-analysed 6 Dec 2026)** - sites with the weakness:

| Sector | Sites | No/weak HSTS | CSP missing or weak | No clickjacking protection | No nosniff | Leaky Referrer-Policy | Cookie flags |
|---|---|---|---|---|---|---|---|
| Government | 10 | 0 | 8 | 0 | 2 | 2 | 6 |
| Banking | 9 | 0 | 9 | 0 | 0 | 1 | 0 |
| Health | 10 | 3 | 10 | 3 | 3 | 0 | 6 |
| E-commerce | 10 | 4 | 10 | 2 | 4 | 0 | 9 |
| Education | 10 | 5 | 10 | 4 | 5 | 1 | 3 |
| **All** | 49 | 12 | **47** (14 none, 33 weak) | 9 | 14 | 4 | 24 (11 on login/session cookies) |

Only 2 of 49 sites have a CSP that restricts scripts. Mixed active content on 2 sites; software
versions announced by 2. Pilot sample: no sector claims until the 1,500-site run.

---

# 3. Script integrity (SRI) on login and payment pages

A third-party script on a login or card page can read what is typed there. If its server is hacked, the
page runs the changed code (British Airways 2018, Magecart). `integrity="sha384-..."` makes the browser
refuse a changed file. PCI DSS v4 req. 6.4.3 asks payment pages to authorise and integrity-check every script.

- The crawler records every `<script src>` tag with its `integrity` attribute, and marks a page as
  sensitive if it has a password field, a card-number/CVV field, or a login/payment address. When choosing
  subpages it puts one login-like link first.
- For each third-party script tag (not the site's own domain, not a domain of the same company): has a
  hash? does the hash match the file the browser received (sha256/384/512, browser rules)? was the tag in
  the page HTML (could carry a hash) or added by another script (cannot: needs a script inventory instead)?
- Findings: `SRI_SENSITIVE_PAGE` (medium), `SRI_PUBLIC_CDN` (low: a public CDN file without a hash, on any
  page), `SRI_MISMATCH` (info: the browser refused the file).
- Scans made before this check (the pilot) have no tags recorded and are shown as "not recorded", never as
  "no problem".

---

# 4. Dead (dangling) third-party domains

If a page still loads a script from a domain that has expired, whoever registers the domain next can serve
their own code to every visitor (e.g. the 2024 polyfill.io case; many old analytics domains).

- A host counts if every request to it failed with `net::ERR_NAME_NOT_RESOLVED` and it answered in no
  visit (a single failure is a hiccup). Hosts of the site's own domain and IP addresses are skipped.
- Registered or not: if another host of the same domain answered during the crawl, it is registered.
  Otherwise TraceMap asks RDAP (on by default since 6 Dec 2026, team decision; `TRACEMAP_RDAP=0` turns
  it off). Only the domain name is sent, to rdap.org, which redirects to the domain's registry (e.g.
  Verisign for .com, NIXI for .in). A 404 **from the registry** = not registered. rdap.org itself answers
  404 for top-level domains it has no registry for (e.g. .de): that stays unknown, never "available".
  Reserved test names (.invalid, .localhost, .test, .example) are never sent. Answers are cached 7 days
  in `data/raw/rdapcache/`; errors stay unknown. Tests always run with it off.
- Findings: `DANGLING_SCRIPT_DOMAIN` for scripts, stylesheets or frames (high if not registered, medium if
  unknown, low if registered), `DANGLING_DOMAIN` for other files (medium / low).
- Pilot: 2 of 49 sites (amazon.in: an ad-sync image host; byjus.com: API hosts), none for scripts. RDAP
  (6 Dec 2026): yieldmo.com, byjusweb.com and tllms.com are all still registered, so both findings are low.

---

# 5. Script changes between two scans (`tracemap diff`)

PCI DSS v4 req. 11.6.1 asks payment pages to be alerted when their scripts or security headers change
without approval. Skimming attacks are caught this way.

```
python -m tracemap diff <old scan id or folder> <new scan id or folder> [--json out.json] [--fail-on-alert]
```

- Only pages that both scans visited are compared, so a different choice of subpages is not reported as
  new scripts.
- Scripts are matched by host + path, with build hashes replaced by `*` (`app.3f2a91c0.js` and
  `app.77b0e1d2.js` are the same script, changed). A script counts as changed only if none of the bodies
  recorded in one scan appears in the other (rotating ad code or A/B tests are not changes).
- Inline scripts are counted but not compared (they carry per-visit tokens).
- Watched headers: CSP (and report-only), HSTS, X-Frame-Options, nosniff, Referrer-Policy,
  Permissions-Policy; CSP nonces are normalised (new on every response by design).
- Alerts: a third-party script added or changed on a login/payment page; any new third-party script
  domain; CSP or HSTS added, changed or removed. `--fail-on-alert` exits with code 2 (for scheduled
  monitoring). The UI's Security tab shows the same comparison against any earlier scan of the site.
- Real data: Flipkart scanned 30 minutes apart showed one changed script (Google's gtag file, which is
  rebuilt per request) and, before nonces were normalised, a false "CSP changed" alert; that is now
  fixed and tested. Third-party tag files that change on every load will show as "changed": the size
  difference is shown so a reviewer can judge.
