# Application for ethics review: TraceMap

Ready-to-copy text for the university's ethics review form (adapt to the form's headings; the
full protocol is `docs/ethics_protocol.md`). Fill in the bracketed items before submitting.

---

**To:** The Chairperson, Institutional Ethics Committee, UPES, Dehradun
**Through:** Sumitra Ma'am (Project Guide), School of Computer Science
**Date:** [date of submission]

**Subject:** Request for ethics review of the final-year project "TraceMap: A Web Privacy & Security
Intelligence Platform for Detecting Third-Party Tracker Collusion Networks"

Respected Ma'am/Sir,

We request ethics review of the measurement study in our final-year major project. The study
involves **no human participants and no real personal data**. We seek approval mainly for one
step: typing made-up contact details into public web forms (never submitting them) to check
whether third-party scripts collect what visitors type.

## 1. Team

| Name | SAP ID | Specialisation (batch) |
|---|---|---|
| Kavya Jain | 500119143 | CSF (B3) |
| Krati Dhenkawat | 500122776 | DS (B1) |
| Nityavardhan Singh Hartala | 500123381 | CSF (B1) |
| Kartik Arora | 500120979 | CSF (B1) |

Guide: Sumitra Ma'am, School of Computer Science.

## 2. Purpose

Websites load code from advertising and analytics companies. Studies abroad (Leaky Forms, USENIX
Security 2022) found that such code can send what a visitor types into a form to other companies
even before the form is submitted. No study has measured this for Indian websites. India's
Digital Personal Data Protection Act's duties apply from 2027; our measurement is a baseline
taken before that.

## 3. What will be done

1. An automated Chrome browser visits the public pages of about 1,500 popular Indian websites in
   five sectors (government, banking, health, e-commerce, education), one site at a time, for
   1–4 minutes each, and records the network requests the pages make. This is what any
   visitor's browser does.
2. On pages with a contact, newsletter or sign-up form, it types a **made-up** email address
   (unique per site, pointing to a team-controlled mailbox) and, if configured, a **team-owned**
   phone number. It **never submits** any form and never touches password, OTP, card, Aadhaar
   or PAN fields.
3. It checks whether those made-up values appear in requests to other companies.

## 4. Participants and data

- Human participants: **none**.
- Personal data of any real person: **none collected**. All values typed are synthetic or belong to the team.
- Stored: network requests, cookies set on our own test browsers, page screenshots and script
  files from public pages. Kept on team machines; raw data deleted 12 months after the final report.

## 5. Risks and how we reduce them

| Risk | Mitigation |
|---|---|
| Load on websites | One visit per site at a time, short sessions, delays between sites; far less than a normal visitor session. |
| Creating records or contacting site staff | Forms are never submitted (blocked in code); nothing reaches the site's staff. |
| A typed phone number belonging to a real person | Only a team-owned number is used; otherwise phone fields are skipped. |
| Bypassing security | No logins, no CAPTCHA solving, no bot-check evasion; blocked sites are skipped. |
| Harm to a site's reputation | Neutral wording; per-site findings sent privately to the site first (45-day embargo, right of reply); CERT-In informed for government sites; public outputs report sector statistics. |
| A site not wanting to be studied | Opt-out list: any site that asks is excluded from runs and from the dataset. |
| Running the form test before approval | Enforced in code: without an approval reference configured, the tool refuses to type into real websites' forms. |

## 6. Benefits

Evidence for website owners, privacy officers and regulators on where visitor data leaks before
the DPDP Act's duties apply; an open list of Indian tracking companies for public blocklists;
private notifications that let sites fix leaks.

## 7. Precedent

Comparable methods have passed peer review at major security venues: the Princeton web census of
one million sites (ACM CCS 2016), email-tracking measurements that filled sign-up forms with test
addresses (PETS 2018), and the Leaky Forms study of the top 100,000 sites (USENIX Security 2022),
which also typed test values without submitting forms.

## 8. Disclosure

On 8 Oct 2026, before this application, one demo scan typed a made-up email into our own
university's public contact and admission forms (not submitted; it reached only the university's
own server). No other real-site form tests have been run.

## 9. Declaration

We will follow the protocol as approved, report any change to the committee, and stop and inform
the committee if any unexpected harm arises.

| | Signature | Date |
|---|---|---|
| Kavya Jain | | |
| Krati Dhenkawat | | |
| Nityavardhan Singh Hartala | | |
| Kartik Arora | | |
| Guide: Sumitra Ma'am | | |
