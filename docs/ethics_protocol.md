# Ethics protocol (for the institutional ethics committee)

> Status (6 Dec 2026): **ready to submit**. The application text is in `docs/ethics_application.md`.
> Until approval, the code itself refuses to run the form test on real websites (see "Enforced in
> code" below). Passive scans of public pages follow normal web-measurement practice and continue.

## What the study does

An automated browser visits public pages of about 1,500 Indian websites (government, banking,
health, e-commerce, education), records the network requests the page makes, and on pages with
a newsletter/contact/sign-up form types a **made-up** email address and phone number into the
fields **without submitting the form**, to see whether scripts send these values to third parties.

## Principles (Menlo Report) and how we meet them

| Principle | Commitment |
|---|---|
| Respect for persons | No human participants and no real personal data. Canary emails go to a mailbox or domain the team controls; phone canaries use team-owned numbers only. Never Aadhaar/PAN/card-like values. |
| Beneficence | One visit per site at a time, a delay between sites, short sessions (~1–4 min). No load testing. Forms are never submitted, so no records are created on the site and no staff member is contacted. |
| Justice | Sites are sampled by sector and popularity (CrUX India), not singled out. Public outputs report sectors; per-site findings are shared with the site first. |
| Respect for law and public interest | Public pages only; no login, no CAPTCHA solving, no bot-wall evasion, no access controls bypassed. Findings phrased as *readiness gaps* under the DPDP Act, never as legal violations. |

## Enforced in code (not just promised)

| Safeguard | Where |
|---|---|
| **Ethics gate:** on real websites the form test runs only when `TRACEMAP_ETHICS_APPROVAL` holds the committee's approval reference; otherwise it is switched off and the case file says so. It always runs on the local test sites (`*.localhost`, `*.test`, loopback). | `tracemap/pipeline.py` (`run_scan`), `tracemap/util/domains.py` (`is_local_test_site`) |
| Form submission is blocked in the leak-test browser (submit events cancelled). | `tracemap/leak/` |
| Password, OTP, PIN, card, Aadhaar/PAN-like fields are never touched. | `tracemap/leak/` |
| Phone fields are skipped unless a team-owned number is configured (a random number could be a real person's). | `tracemap/leak/canary.py` |
| **Opt-out:** sites whose owners ask us to stop are listed in `data/corpus/optout.txt`; scans of them are refused. | `tracemap/config.py` (`opted_out`) |
| Bot-check pages are recorded as `blocked` and the site is skipped; no evasion. | `tracemap/crawl/blocks.py` |
| Hard time budget per site; one site at a time in batch runs. | `tracemap/pipeline.py`, `tracemap/measure/` |
| Local/private addresses refused by the web app (SSRF guard). | `tracemap/api/scans.py` |
| Dangling-domain checks (second half) are passive lookups; we never register a domain. | planned, `docs/threat_model.md` |

## Data handling

- Stored: request URLs/headers/bodies observed during the visit, cookies set on our synthetic
  profiles, page screenshots, script files. No data about real people is collected.
- Kept on team machines (`var/`, not in the Git repository). Raw crawls are deleted 12 months
  after the final report. The released dataset contains aggregate statistics and per-site
  observations, with tracker-list-derived labels under CC BY-NC-SA 4.0.

## Responsible disclosure

- Verified leaks of form data and critical supply-chain findings are reported privately to the
  site (security/privacy contact) before publication, and to **CERT-In** for government sites.
- 45-day embargo; organisations get a right of reply. Company names appear with neutral wording
  ("identifier-sharing evidence"), never "collusion".
- Any site can ask to be excluded; it is added to `data/corpus/optout.txt` and removed from
  future runs and the released dataset.

## Disclosure of one earlier test

On 8 Oct 2026, before this gate existed, one demo scan typed a made-up email into the contact and
admission forms of our own university's public website (upes.ac.in). Nothing was submitted, no
phone number was typed, and the email reached only the university's own server (an "is this email
already registered?" check). We report it here for transparency; such tests now need approval.

## Legal note (to confirm with the faculty legal cell)

Passive loading of public pages and typing synthetic values without submission is not access
"without permission" in our reading of IT Act 2000 s.43/s.66, but this is not legal advice and
must be confirmed. No real personal data is processed, so the DPDP Act's duties do not arise for
our own processing; its research provisions are noted in case the committee asks.
