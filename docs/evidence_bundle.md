# Evidence bundles and the sector dashboard (step 10)

## Evidence bundle

One zip per scan, for site owners, CERT-In and journalists. It holds everything a finding rests on,
plus SHA-256 hashes, so anyone can check that nothing was changed after the scan.

There are three ways to get one:
- **UI:** the **Download evidence (.zip)** button on a case file.
- **API:** `GET /api/scans/<scan_id>/evidence`. The `X-Evidence-SHA256` response header carries
  the zip's hash.
- **Command line:**
  ```
  python -m tracemap evidence <scan_id> [--out folder]
  python -m tracemap evidence --verify <zip>
  ```

Code: `tracemap/evidence.py`. Tests: `tests/test_evidence.py`.

### What is inside

The bundle is a BagIt bag (RFC 8493), the Library of Congress packaging format. It has one
top-level folder, `tracemap-evidence-<scan_id>/`.

| File | What it is |
|---|---|
| `bagit.txt`, `bag-info.txt` | Bag version; scan URL, start and end times, browser version, tool version, `Payload-Oxum` (bytes.files) |
| `manifest-sha256.txt` | SHA-256 of every file under `data/` |
| `tagmanifest-sha256.txt` | SHA-256 of the three files above, so `bag-info.txt` cannot be edited unnoticed |
| `data/findings.md` | Every finding, with the request IDs behind it. Each ID names its HAR file, and each script finding names its script file |
| `data/har/<profile>.har` | HAR 1.2, one file per browser profile (A, B, A2, L). Opens in browser developer tools and HAR viewers |
| `data/screenshots/` | What each page looked like |
| `data/scripts/<sha256>.js` | Bodies of the scripts behind security findings: vulnerable libraries, fingerprinting or key-listening scripts, and scripts without SRI on login/payment pages. `index.csv` says which script is which and why it is included |
| `data/result.json`, `data/crawl.json` | TraceMap's stored files, copied byte for byte |
| `data/events.jsonl` | The scan's progress log, with timestamps |

**HAR notes:**
- The crawler does not keep response bodies, so `content` is empty.
- Timings were not measured, so they are 0.
- `startedDateTime` is when the browser issued the request.
- TraceMap's own fields start with `_`, as the HAR spec allows: `_request_id`, `_initiator`,
  `_resource_type`, `_frame_url`, `_failed`.

### Checking a bundle

Any of these works:
- `python -m tracemap evidence --verify file.zip`. It checks every hash, flags files missing from
  or not listed in the manifest, and checks `Payload-Oxum`, the tag manifest and unsafe paths.
- Unzip the bundle and run `sha256sum -c manifest-sha256.txt` in the bag folder.
- Any BagIt validator.

The bag is written with the Python standard library, so it needs no new dependency.

**Same bytes every time.** The same scan zips to the same bytes on the same day: file times inside
the zip are fixed to the scan's start, and only `Bagging-Date` changes from day to day.

**Checked on 6 Dec 2026** with the MyGov scan from the full pilot:
- 29 files: 3 HAR files with 849 requests in profile A, 3 screenshots and 17 scripts;
- 3.6 MB zipped, 23 MB unzipped, built in about 3 s;
- `sha256sum -c` passes on both manifests.

### Privacy

- The browser profiles were throwaway: no account, no login, no real person behind them.
- Test email addresses and phone numbers are synthetic canaries.
- Cookies and identifiers in the HAR files belong only to those throwaway profiles.
- **Before sending a bundle outside the team, check `findings.md`.** Bundles are for responsible
  disclosure (`docs/ethics_protocol.md`); do not publish them.

## Sector dashboard

The **Sector dashboard** page (`#/pilot`, or `#/pilot/<run>` for one run) reads any run folder
under `var/pilot/`, so it will work for the study as well. The API is `GET /api/pilots`, which lists
runs newest first, and `GET /api/pilots/<run>`.

It shows:
- **Run picker.** The page refreshes itself while a run is still going.
- **Sector × issue grid.** Each cell gives the sites in that sector with the issue, out of the
  sites where the check ran. Click a cell to list the sites.
  - *Privacy:* trackers before any choice, session-recording tool, third-party fingerprinting
    script, ID shared between companies, and form details sent before submit (shown only once forms
    are tested).
  - *Security:* vulnerable JS library, known-exploited CVE (CISA KEV), no CSP, no HSTS, scripts
    without SRI on login/payment pages, script from a dead domain.
  - *Not-run checks:* a check that did not run (for example SRI on scans made before 6 Dec 2026)
    is counted as not checked, not as "no".
- **Colours.** There are five binned shades of one hue. They are binned so that cell text always
  has at least 6:1 contrast; no continuous colour ramp can guarantee that.
- **Other sections:** tracking domains per site, companies across sites, and the corpus ID graph
  (only if `python -m tracemap graph` has been run on the folder), with its robustness check.
  These are followed by unlisted third parties, the sector table and the full site list.

Issue definitions: `ISSUES` and `site_issues()` in `tracemap/measure/report.py`. Tests:
`tests/test_report.py`.
