"""Plain-English findings with stable reason codes. Every finding links to proof
(request ids) so the UI can show the exact request behind each sentence."""

from __future__ import annotations

from collections import defaultdict

from .security.dangling import runs_code
from .security.sri import is_public_cdn
from .contracts import (CrawlRecord, DetectedParty, Finding, LeakReport, LibraryUse, RiskyScript, ScanSummary,
                        SecurityChecks, SiteGraph)

FLAG_TEXT = {
    "canvas_fp": "drew hidden text on a canvas and read it back (canvas fingerprinting)",
    "font_fp": "probed installed fonts (font fingerprinting)",
    "webgl_fp": "read graphics-card details (WebGL fingerprinting)",
    "audio_fp": "ran a silent audio test (audio fingerprinting)",
    "webrtc_ip": "set up WebRTC in a way used to discover your local IP address",
    "device_enum": "collected many device/browser properties",
    "reads_form": "read what was typed into form fields",
    "listens_keys": "listens to typing/input events on the page",
    "reads_keys": "read which keys were pressed",
    "motion_sensors": "read the phone's motion/orientation sensors",
}
SOURCE_NAME = {"ddg-tds": "DuckDuckGo", "ghostery": "Ghostery", "disconnect": "Disconnect",
               "third-party-web": "third-party-web", "supplement:india": "TraceMap India list",
               "supplement:testbed": "testbed labels", "easyprivacy": "EasyPrivacy", "easylist": "EasyList",
               "indianlist": "IndianList", "adguard_tracking": "AdGuard"}
HASHES = ("md5", "sha", "mmh3", "blake")
CHANNEL_TEXT = {"url": "address", "post_body": "body", "cookie": "cookies", "referer": "Referer header"}


def _who(owner: str | None, domain: str) -> str:
    """'Google (googletagmanager.com)'; just 'google.com' when the domain already is the owner's name."""
    if not owner or domain.split(".")[0] == owner.lower().replace(" ", ""):
        return domain
    return f"{owner} ({domain})"


def _sources(names: list[str]) -> str:
    return ", ".join(dict.fromkeys(SOURCE_NAME.get(n, n) for n in names))


def _enc(e: str) -> str:
    base = e.split(" inside ")[0]
    if "(" not in base:
        how = "in plain text"
    elif any(h in base for h in HASHES):
        how = f"hashed ({base})"
    else:
        how = f"encoded ({base})"
    return how + (" inside an encoded payload" if " inside " in e else "")


def build_findings(record: CrawlRecord, parties: list[DetectedParty], scripts: list[RiskyScript],
                   leaks: LeakReport, graph: SiteGraph, libraries: list[LibraryUse] | None = None,
                   security: SecurityChecks | None = None) -> tuple[list[Finding], ScanSummary]:
    site = record.site
    out: list[Finding] = []
    third = [p for p in parties if not p.first_party]
    trackers = [p for p in third if p.is_tracker]
    owners = {p.owner or p.domain for p in third}
    info = {p.domain: p for p in parties}

    pages = [pg for v in record.visits for pg in v.pages]
    blocked = bool(pages) and pages[0].status == "blocked"
    if blocked:
        out.append(Finding(severity="info", code="SCAN_BLOCKED",
                           title="The site showed a bot-check page, so results are incomplete.",
                           detail=pages[0].block_reason))

    # --- verified leaks (strongest evidence)
    third_leaks = [e for e in leaks.leaks if not e.first_party]
    by_recipient: dict[str, list] = defaultdict(list)
    for e in third_leaks:
        by_recipient[e.recipient_domain].append(e)
    for dom, evs in sorted(by_recipient.items(), key=lambda kv: min(e.ms_after_typing for e in kv[1])):
        kinds = sorted({e.kind for e in evs})
        first = min(evs, key=lambda e: e.ms_after_typing)
        what = " and ".join("email" if k == "email" else "phone number" for k in kinds)
        verb = "were" if len(kinds) > 1 else "was"
        out.append(Finding(
            severity="high", code="LEAK_BEFORE_SUBMIT",
            title=f"Your {what} {verb} sent to {_who(first.recipient_owner, dom)} before you pressed Submit.",
            detail=f"Sent {_enc(first.encoding)} in the request {CHANNEL_TEXT.get(first.channel, first.channel)}, "
                   f"{first.ms_after_typing / 1000:.1f}s after typing."
                   + (f" {len(evs)} separate leak events in total." if len(evs) > 1 else ""),
            request_ids=[e.request_id for e in evs][:10]))

    # --- session replay / fingerprinting / form readers (capability)
    replay = [p for p in third if p.category == "session_replay"]
    for p in replay:
        out.append(Finding(severity="high", code="SESSION_REPLAY",
                           title=f"A session-recording service, {_who(p.owner, p.domain)}, is loaded. These can record clicks, scrolling and typing.",
                           detail="Labelled session recording by: " + _sources(p.sources)))
    fp_flags = {"canvas_fp", "font_fp", "webgl_fp", "audio_fp", "webrtc_ip"}
    for s in scripts:
        party = info.get(s.domain)
        if s.domain == site:
            continue
        fp = [f for f in s.flags if f in fp_flags]
        if fp:
            out.append(Finding(severity="medium", code="FINGERPRINTING",
                               title=f"{_who(party.owner if party else None, s.domain)} tried to fingerprint your device.",
                               detail="It " + "; ".join(FLAG_TEXT[f] for f in fp) + f". Script: {s.src}"))
        if "reads_form" in s.flags and s.domain not in by_recipient and not (party and party.same_owner_as_site):
            out.append(Finding(severity="medium", code="READS_FORM",
                               title=f"A script from {_who(party.owner if party else None, s.domain)} read what you typed into a form.",
                               detail=f"No leak of the test values was seen from it, but it had access. Script: {s.src}"))

    # --- identifier sharing
    shared = [e for e in graph.edges if e.kind == "shared_id" and site not in (e.a, e.b)]
    same_company = [e for e in shared if e.same_entity]
    if same_company:
        same_owners = sorted({info[e.a].owner for e in same_company if e.a in info and info[e.a].owner})
        out.append(Finding(severity="info", code="ID_SHARING_SAME_COMPANY",
                           title=f"{len(same_company)} identifier link{'s' if len(same_company) != 1 else ''} stayed within one company "
                                 f"({', '.join(same_owners[:4])}{'…' if len(same_owners) > 4 else ''}).",
                           detail="Expected when one company runs several domains; shown on the ID-sharing map, not counted as cross-company sharing.",
                           request_ids=[r for e in same_company for r in e.request_ids][:10]))
    cross = sorted((e for e in shared if not e.same_entity), key=lambda e: -e.confidence)
    unconfirmed = [e for e in cross if e.confidence < 0.6]
    if len(unconfirmed) > 5:
        rest = unconfirmed[5:]
        cross = [e for e in cross if e not in rest]
        out.append(Finding(severity="low", code="ID_SHARING_POSSIBLE",
                           title=f"{len(rest)} more possible identifier links between companies (unconfirmed).",
                           detail="See the ID-sharing map. Run a thorough scan (two separate visitors) to confirm or rule them out."))
    for e in cross:
        a, b = info.get(e.a), info.get(e.b)
        note = " (same company)" if e.same_entity else ""
        confirmed = e.confidence >= 0.6  # passed the two-visitor (A/B/A2) test
        verb = "exchanged" if confirmed else "may have exchanged"
        out.append(Finding(severity="low" if e.same_entity or not confirmed else "medium",
                           code="ID_SHARING" if confirmed else "ID_SHARING_POSSIBLE",
                           title=f"{_who(a.owner if a else None, e.a)} and {_who(b.owner if b else None, e.b)} {verb} an identifier for you{note}.",
                           detail=f"Evidence: the same ID-like value was seen at both via {e.evidence_type}; confidence {e.confidence:.0%}. "
                                  + ("Confirmed by comparing two separate visitors. This is how 'cookie syncing' links your profiles across companies."
                                     if confirmed else "Unconfirmed: a quick scan uses one visitor, so this could be a shared constant. Run a thorough scan to confirm."),
                           request_ids=e.request_ids))
    fp_shared = [e for e in graph.edges if e.kind == "shared_id" and site in (e.a, e.b)]
    if fp_shared:
        # count companies, not domains: Google's google.com, doubleclick.net, ... are one company
        by_company: dict[str, set[str]] = defaultdict(set)
        for x in {x for e in fp_shared for x in (e.a, e.b) if x != site}:
            by_company[(info[x].owner if x in info and info[x].owner else x)].add(x)
        n_dom = sum(len(d) for d in by_company.values())
        listed = [f"{c} ({', '.join(sorted(d))})" if sorted(d) != [c] else c for c, d in sorted(by_company.items())]
        out.append(Finding(severity="low", code="FIRST_PARTY_ID_SHARED",
                           title=f"Your visitor ID on this site is shared with {len(by_company)} other "
                                 f"compan{'y' if len(by_company) == 1 else 'ies'}"
                                 + (f" ({n_dom} domains)." if n_dom != len(by_company) else "."),
                           detail="; ".join(listed[:8]) + ("…" if len(listed) > 8 else "")))

    # --- trackers and consent
    a = record.visit("A") or (record.visits[0] if record.visits else None)
    banner = bool(a and a.consent.popup_found)
    if trackers:
        names = sorted({p.owner or p.domain for p in trackers})
        out.append(Finding(severity="medium" if len(trackers) >= 5 else "low", code="TRACKERS_PRESENT",
                           title=f"{len(trackers)} tracking domain{'s' if len(trackers) != 1 else ''} from {len(names)} "
                                 f"compan{'ies' if len(names) != 1 else 'y'} loaded"
                                 + (" before you made any cookie choice." if record.config.get("consent_mode", "none") == "none" else "."),
                           detail=", ".join(names[:12]) + (" ..." if len(names) > 12 else "")))
    cloaked = [p for p in parties if p.cloaked]
    for p in cloaked:
        out.append(Finding(severity="medium", code="CNAME_CLOAKING",
                           title="A tracker is disguised as part of this website (CNAME cloaking).",
                           detail="; ".join(x for x in p.evidence if x.startswith("cname:"))))
    if trackers and not banner:
        out.append(Finding(severity="info", code="NO_CONSENT_BANNER",
                           title="No cookie-consent banner was detected.",
                           detail="Detection uses DuckDuckGo autoconsent rules; banners it does not know may be missed."))
    if leaks.tested and not leaks.fields:
        out.append(Finding(severity="info", code="NO_FORM_TESTED", title="No email/phone field was found to test for leaks.",
                           detail="; ".join(leaks.notes)))
    elif not leaks.tested and leaks.notes:
        out.append(Finding(severity="info", code="NO_FORM_TESTED", title="Forms were not tested on this site.",
                           detail="; ".join(leaks.notes)))
    elif leaks.tested and not third_leaks:
        out.append(Finding(severity="info", code="NO_LEAK_SEEN",
                           title="The test email/phone typed into this site's forms was not seen going to other companies.",
                           detail="Server-side sharing after submission cannot be observed from the browser."))

    # --- JavaScript libraries with published vulnerabilities (passive: versions read from the scripts)
    vulnerable = [u for u in (libraries or []) if u.vulns]
    for u in vulnerable:
        out.append(_library_finding(u))

    if security is not None:
        out.extend(security_findings(security))

    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    out.sort(key=lambda f: order[f.severity])

    tracking_cookies = 0
    tracker_domains = {p.domain for p in trackers}
    for c in (a.cookies if a else []):
        from .util.domains import etld1
        if etld1(c.domain.lstrip(".")) in tracker_domains or (c.set_by == "js" and c.setter_url and etld1(c.setter_url) in tracker_domains):
            tracking_cookies += 1
    summary = ScanSummary(
        pages_visited=len(a.pages) if a else 0, requests=sum(len(v.requests) for v in record.visits),
        third_parties=len(third), trackers=len(trackers), companies=len(owners), tracking_cookies=tracking_cookies,
        leaks=len(third_leaks), leak_recipients=len(by_recipient), shared_id_edges=len([e for e in shared if not e.same_entity]),
        risky_scripts=len([s for s in scripts if s.domain != site]), blocked=blocked, consent_banner=banner,
        vulnerable_libraries=len(vulnerable), known_exploited=len({v.id for u in vulnerable for v in u.vulns if v.kev}))
    return out, summary


LIB_NAMES = {"jquery": "jQuery", "jquery-ui": "jQuery UI", "DOMPurify": "DOMPurify", "bootstrap": "Bootstrap",
             "nextjs": "Next.js", "moment.js": "Moment.js", "underscore.js": "Underscore", "angularjs": "AngularJS",
             "ua-parser-js": "UAParser.js", "video.js": "Video.js", "vue": "Vue"}


def _library_finding(u: LibraryUse) -> Finding:
    name = LIB_NAMES.get(u.library, u.library)
    scored = [v for v in u.vulns if v.cvss_score is not None]
    top = max(scored, key=lambda v: v.cvss_score) if scored else None
    kev = [v for v in u.vulns if v.kev]
    epss = max((v.epss for v in u.vulns if v.epss is not None), default=None)
    n = len(u.vulns)
    if kev or (top and top.cvss_score >= 9):
        sev = "high"
    elif top and top.cvss_score >= 7:
        sev = "medium"
    else:
        sev = "low"
    where = "the site's own server" if u.first_party else ", ".join(u.domains[:2]) or "an inline script"
    title = (f"{name} {u.version} (from {where}) has {n} published vulnerabilit{'y' if n == 1 else 'ies'}"
             + (f"; highest CVSS {top.cvss_score} {top.cvss_rating}" if top else "")
             + (f"; {len(kev)} on CISA's known-exploited list" if kev else "")
             + ("; this version line is end of life (no more security fixes)." if u.end_of_life else "."))
    worst = sorted(u.vulns, key=lambda v: (not v.kev, -(v.cvss_score or 0)))[:3]
    parts = [f"{v.id}" + (f" (CVSS {v.cvss_score})" if v.cvss_score is not None else "")
             + (" [exploited in the wild, CISA KEV]" if v.kev else "") + (f": {v.summary[:90]}" if v.summary else "")
             for v in worst]
    detail = ("; ".join(parts) + (f"; and {n - 3} more" if n > 3 else "") + ". "
              + (f"Fixed in {u.fixed_in}. " if u.fixed_in else "")
              + (f"Highest EPSS (chance of exploitation in 30 days): {epss:.1%}. " if epss is not None else "")
              + "A known vulnerability is not proof the site can be attacked: it depends on how the site uses the "
                "library, and some advisories only apply when the library runs on a server. Script: "
              + (u.scripts[0] if u.scripts else "?"))
    return Finding(severity=sev, code="VULNERABLE_LIBRARY", title=title, detail=detail)


HEADER_NAME = {"hsts": "HSTS", "csp": "Content-Security-Policy", "clickjacking": "clickjacking protection",
               "nosniff": "X-Content-Type-Options", "cookies": "cookie flags"}


def security_findings(sec: SecurityChecks) -> list[Finding]:
    """Findings from the passive security checks. Weaknesses carry CWE/OWASP labels, not CVSS."""
    out: list[Finding] = []
    by = {c.check: c for c in sec.headers}

    def tag(c) -> str:
        return " ".join(x for x in (f"[{c.cwe}]" if c.cwe else "", f"[OWASP {c.owasp.split()[0]}]" if c.owasp else "") if x)

    if (c := by.get("https")) and c.status == "fail":
        out.append(Finding(severity="medium", code="HTTPS_MISSING", title="The site is served over plain HTTP, not HTTPS.",
                           detail=c.detail + " " + tag(c), request_ids=c.request_ids))
    if (c := by.get("mixed_content")) and c.status == "fail":
        out.append(Finding(severity="medium", code="MIXED_CONTENT", title="Scripts or data are loaded over plain HTTP on this HTTPS site.",
                           detail=c.detail + " " + tag(c), request_ids=c.request_ids))
    if (c := by.get("cookies")) and c.status == "fail":
        out.append(Finding(severity="medium", code="COOKIE_FLAGS", title="The site's login/session cookies are not fully protected.",
                           detail=c.detail + ". Without HttpOnly a script can read them; without Secure they can travel over plain HTTP. " + tag(c),
                           request_ids=c.request_ids))
    if (c := by.get("referrer_policy")) and c.status == "fail":
        out.append(Finding(severity="medium", code="REFERRER_LEAK", title="The site tells browsers to send its full page addresses to third parties.",
                           detail=c.detail + " " + tag(c), request_ids=c.request_ids))
    weak = [c for c in sec.headers if c.check in HEADER_NAME and c.status in ("fail", "warn")
            and not (c.check == "cookies" and c.status == "fail")]
    if weak:
        out.append(Finding(severity="low", code="SECURITY_HEADERS",
                           title="Missing or weak browser protections: " + ", ".join(HEADER_NAME[c.check] for c in weak) + ".",
                           detail=" ".join(f"{HEADER_NAME[c.check]}: {c.detail} {tag(c)}." for c in weak),
                           request_ids=weak[0].request_ids))
    # script integrity (SRI)
    sens = [i for i in sec.sri if i.sensitive and not i.has_integrity]
    if sens:
        pages = sorted({i.page_url for i in sens})
        doms = sorted({i.domain for i in sens})
        static = [i for i in sens if i.static]
        out.append(Finding(severity="medium", code="SRI_SENSITIVE_PAGE",
                           title=f"{len({i.src for i in sens})} third-party script(s) from {len(doms)} compan{'y' if len(doms) == 1 else 'ies'} "
                                 f"run on a login/payment page without an integrity check.",
                           detail=f"Pages: {', '.join(pages[:3])}. Domains: {', '.join(doms[:8])}. These scripts can read what is typed there; "
                                  f"if one of these companies is hacked, the page runs the changed code. "
                                  + (f"{len(static)} are written in the page's HTML and could carry an integrity hash (SRI); the rest are "
                                     f"added by other scripts and need a script inventory instead (PCI DSS 6.4.3). " if static else
                                     "They are added by other scripts, so the fix is a script inventory and fewer third parties (PCI DSS 6.4.3). ")
                                  + "[CWE-353] [CWE-829] [OWASP A08]"))
    cdn = [i for i in sec.sri if not i.has_integrity and i.static and is_public_cdn(i.src)]
    if cdn:
        out.append(Finding(severity="low", code="SRI_PUBLIC_CDN",
                           title=f"{len({i.src for i in cdn})} script(s) are loaded from a public CDN without an integrity hash.",
                           detail="Add integrity=\"sha384-...\" so the browser refuses a changed file: " + ", ".join(sorted({i.src for i in cdn})[:5])
                                  + " [CWE-353] [OWASP A08]"))
    bad = [i for i in sec.sri if i.has_integrity and i.integrity_matches is False]
    if bad:
        out.append(Finding(severity="info", code="SRI_MISMATCH",
                           title=f"{len(bad)} script(s) failed their integrity check, so the browser refused to run them.",
                           detail="The file no longer matches the hash the site expects (the site may be broken, or the file changed): "
                                  + ", ".join(sorted({i.src for i in bad})[:5])))
    # dangling (non-resolving) third-party domains
    code_doms = [d for d in sec.dangling if runs_code(d)]
    other_doms = [d for d in sec.dangling if not runs_code(d)]

    def state(d) -> str:
        return {True: "registered", False: "NOT registered", None: "registration not checked"}[d.registered]

    if code_doms:
        sev = "high" if any(d.registered is False for d in code_doms) else (
            "medium" if any(d.registered is None for d in code_doms) else "low")
        out.append(Finding(severity=sev, code="DANGLING_SCRIPT_DOMAIN",
                           title=f"The page loads code from {len(code_doms)} domain(s) that no longer resolve.",
                           detail="Domains: " + "; ".join(f"{d.domain} ({', '.join(d.resource_types)}, {state(d)})" for d in code_doms[:6])
                                  + ". If such a domain expires, whoever registers it next can serve their own script to every visitor "
                                    "of this page. Remove the include or take back the domain. [CWE-829] [OWASP A08]",
                           request_ids=[r for d in code_doms for r in d.request_ids][:10]))
    if other_doms:
        sev = "medium" if any(d.registered is False for d in other_doms) else "low"
        out.append(Finding(severity=sev, code="DANGLING_DOMAIN",
                           title=f"The page requests files from {len(other_doms)} domain(s) that no longer resolve.",
                           detail="Domains: " + "; ".join(f"{d.domain} ({', '.join(d.resource_types)}, {state(d)})" for d in other_doms[:6])
                                  + ". Not code, but a new owner of the domain would receive these requests (and their referrers/cookies).",
                           request_ids=[r for d in other_doms for r in d.request_ids][:10]))
    if (c := by.get("server_disclosure")) and c.status == "info":
        out.append(Finding(severity="info", code="SERVER_VERSION", title="The server announces its software versions.",
                           detail=c.detail + ". Attackers use this to pick exploits; it is not a vulnerability by itself. " + tag(c),
                           request_ids=c.request_ids))
    return out
