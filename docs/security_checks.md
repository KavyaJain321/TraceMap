# Security checks: JavaScript libraries with known vulnerabilities (CVE, CVSS, KEV, EPSS)

First security check of Phase 7 (6 Dec 2026). OWASP Top 10 2021 **A06 Vulnerable and Outdated Components**.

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
- **Planned:** run the official retire.js CLI on 100 study sites and report agreement.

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
| Health | 10 | 7 | 3 | 1 | 5 |
| E-commerce | 9 | 6 | 4 | 1 | 2 |
| Education | 10 | 6 | 4 | 2 | 3 |
| **All** | 49 | **31** | 16 | **6** | 18 |

- Most common: Swiper (7 sites), jQuery (6), Bootstrap (6), axios (5), Next.js (5), DOMPurify (4).
- The only known-exploited CVE seen: **CVE-2020-11023** (jQuery < 3.5.0, cross-site scripting; on CISA KEV,
  EPSS ~85%), on 6 sites including rbi.org.in (served from its own server) and amazon.in.
- Pilot sample, not the study: no sector claims until the 1,500-site run.
