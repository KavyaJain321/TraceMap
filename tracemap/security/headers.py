"""Security headers and transport checks on the landing page (passive: read from the recorded
responses). Modelled on the tests of the MDN HTTP Observatory; each result carries a CWE and an
OWASP Top 10 2021 category instead of a CVSS score, because these are weaknesses, not CVEs.

Limits: only HTTP response headers are read (a CSP set by <meta> is not seen); only the landing
page's document response is graded.
"""

from __future__ import annotations

import re

from ..contracts import CrawlRecord, HeaderCheck, Request, Visit
from ..util.domains import etld1, is_local_test_site

A02, A05 = "A02 Cryptographic Failures", "A05 Security Misconfiguration"
HSTS_MIN = 15_552_000  # 180 days, as the Observatory requires
SESSION_COOKIE = re.compile(r"sess|sid$|^sid|token|auth|jwt|login|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid", re.I)
ACTIVE_TYPES = {"Script", "XHR", "Fetch", "Document", "Stylesheet", "WebSocket", "EventSource"}
VERSION_IN = re.compile(r"\d+\.\d+")


def _h(r: Request) -> dict[str, str]:
    return {k.lower(): v for k, v in r.response_headers.items()}


def landing_document(v: Visit) -> Request | None:
    """The document response that produced the first page.

    Preference: a 200 for the final address (the last one: bot walls answer 202 first and then
    serve the page); else the site's own document whose address the final one starts with
    (pages that move on with JavaScript, e.g. irctc.co.in -> /nget/train-search); else the
    site's first successful document.
    """
    if not v.pages:
        return None
    final = (v.pages[0].final_url or v.pages[0].url).rstrip("/")
    base = final.split("?")[0].split("#")[0]
    site = etld1(final)
    docs = [r for r in v.requests if r.resource_type == "Document" and r.page_index == 0 and r.status
            and etld1(r.url) == site]
    ok = [r for r in docs if r.status == 200] or [r for r in docs if 200 <= r.status < 300]
    exact = [r for r in ok if r.url.rstrip("/") == final]
    if exact:
        return exact[-1]
    prefix = [r for r in ok if base.startswith(r.url.split("?")[0].rstrip("/"))]
    if prefix:
        return max(prefix, key=lambda r: len(r.url.split("?")[0]))
    return ok[0] if ok else None


def parse_csp(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        bits = part.strip().split()
        if bits and bits[0].lower() not in out:  # the first occurrence of a directive wins
            out[bits[0].lower()] = [b for b in bits[1:]]
    return out


def csp_problems(policy: dict[str, list[str]]) -> list[str]:
    scripts = policy.get("script-src", policy.get("default-src"))
    if scripts is None:
        return ["no script-src or default-src, so scripts are not restricted"]
    low = [s.lower() for s in scripts]
    strong = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'" for s in low)
    probs = []
    if "'unsafe-inline'" in low and not strong:
        probs.append("script-src allows 'unsafe-inline' (inline scripts, the usual XSS route)")
    if "'unsafe-eval'" in low:
        probs.append("script-src allows 'unsafe-eval'")
    wild = [s for s in low if s in ("*", "http:", "https:", "data:", "blob:") or s.startswith("http://")]
    if wild and "'strict-dynamic'" not in low:
        probs.append("script-src allows broad or insecure sources: " + " ".join(sorted(set(wild))))
    if "object-src" not in policy and "'none'" not in [s.lower() for s in policy.get("default-src", [])]:
        probs.append("no object-src 'none'")
    return probs


def _is_deletion(parts: list[str]) -> bool:
    for a in parts:
        k, _, val = a.partition("=")
        k = k.strip().lower()
        if k == "max-age" and val.strip().lstrip("-").isdigit() and int(val) <= 0:
            return True
        if k == "expires" and re.search(r"19[0-9]{2}|200[0-9]", val):
            return True
    return False


def check_headers(record: CrawlRecord) -> list[HeaderCheck]:
    v = record.visit("A") or (record.visits[0] if record.visits else None)
    doc = landing_document(v) if v else None
    if doc is None:
        return [HeaderCheck(check="landing", status="n/a", detail="No landing-page response was recorded.")]
    h = _h(doc)
    url = doc.url
    https = url.startswith("https://")
    local = is_local_test_site(url)
    rid = [doc.request_id]
    out: list[HeaderCheck] = []

    # 1. HTTPS
    if local:
        out.append(HeaderCheck(check="https", status="n/a", detail="Local test site (plain HTTP by design)."))
    elif https:
        out.append(HeaderCheck(check="https", status="pass", detail="Page served over HTTPS.", request_ids=rid))
    else:
        out.append(HeaderCheck(check="https", status="fail", detail="Page served over plain HTTP: anyone on the network can read or change it.",
                               cwe="CWE-319", owasp=A02, request_ids=rid))

    # 2. HSTS
    if not https:
        out.append(HeaderCheck(check="hsts", status="n/a", detail="Only meaningful on HTTPS pages."))
    else:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", h.get("strict-transport-security", ""), re.I)
        if not m:
            out.append(HeaderCheck(check="hsts", status="fail", detail="No Strict-Transport-Security header: the first visit can be downgraded to HTTP.",
                                   cwe="CWE-319", owasp=A05, request_ids=rid))
        elif int(m.group(1)) < HSTS_MIN:
            out.append(HeaderCheck(check="hsts", status="warn", detail=f"HSTS max-age {m.group(1)} s is under 180 days.",
                                   cwe="CWE-319", owasp=A05, request_ids=rid))
        else:
            out.append(HeaderCheck(check="hsts", status="pass", detail=f"HSTS max-age {m.group(1)} s.", request_ids=rid))

    # 3. CSP
    csp, ro = h.get("content-security-policy"), h.get("content-security-policy-report-only")
    policy = parse_csp(csp) if csp else {}
    if not csp:
        out.append(HeaderCheck(check="csp", status="warn" if ro else "fail",
                               detail=("Content-Security-Policy is only in report-only mode, so nothing is blocked."
                                       if ro else "No Content-Security-Policy: any injected script can run and send data anywhere."),
                               cwe="CWE-693", owasp=A05, request_ids=rid))
    else:
        probs = csp_problems(policy)
        out.append(HeaderCheck(check="csp", status="warn" if probs else "pass",
                               detail="; ".join(probs) if probs else "Content-Security-Policy restricts scripts.",
                               cwe="CWE-693" if probs else None, owasp=A05 if probs else None, request_ids=rid))

    # 4. Clickjacking
    xfo = h.get("x-frame-options", "").strip().upper()
    if "frame-ancestors" in policy or xfo in ("DENY", "SAMEORIGIN"):
        how = "CSP frame-ancestors" if "frame-ancestors" in policy else f"X-Frame-Options {xfo}"
        out.append(HeaderCheck(check="clickjacking", status="pass", detail=f"Framing restricted ({how}).", request_ids=rid))
    else:
        out.append(HeaderCheck(check="clickjacking", status="fail",
                               detail="Neither X-Frame-Options nor CSP frame-ancestors: another site can frame this page (clickjacking).",
                               cwe="CWE-1021", owasp=A05, request_ids=rid))

    # 5. nosniff
    if h.get("x-content-type-options", "").strip().lower() == "nosniff":
        out.append(HeaderCheck(check="nosniff", status="pass", detail="X-Content-Type-Options: nosniff.", request_ids=rid))
    else:
        out.append(HeaderCheck(check="nosniff", status="fail", detail="No X-Content-Type-Options: nosniff.",
                               cwe="CWE-693", owasp=A05, request_ids=rid))

    # 6. Referrer-Policy (privacy: decides how much of the page address third parties receive)
    rp = [p.strip().lower() for p in h.get("referrer-policy", "").split(",") if p.strip()]
    eff = rp[-1] if rp else None
    if eff in ("unsafe-url", "no-referrer-when-downgrade"):
        out.append(HeaderCheck(check="referrer_policy", status="fail",
                               detail=f"Referrer-Policy {eff}: the full page address (paths, search terms, IDs) is sent to every third party.",
                               cwe="CWE-200", owasp=A05, request_ids=rid))
    elif eff:
        out.append(HeaderCheck(check="referrer_policy", status="pass", detail=f"Referrer-Policy {eff}.", request_ids=rid))
    else:
        out.append(HeaderCheck(check="referrer_policy", status="info",
                               detail="No Referrer-Policy; browsers default to strict-origin-when-cross-origin.", request_ids=rid))

    # 7. First-party cookie flags (deletions ignored; session/login cookies weigh more)
    site = record.site
    bad, ids, severe = [], [], False
    for r in (v.requests if v else []):
        if etld1(r.url) != site:
            continue
        for line in r.set_cookies:
            name = line.split("=", 1)[0].strip()
            parts = [a.strip() for a in line.split(";")[1:]]
            attrs = {a.split("=")[0].strip().lower() for a in parts}
            if _is_deletion(parts):
                continue
            session = bool(SESSION_COOKIE.search(name))
            probs = []
            if https and "secure" not in attrs:
                probs.append("no Secure")
            if session and "httponly" not in attrs:
                probs.append("no HttpOnly")
            if probs:
                severe = severe or session
                bad.append(f"{name} ({', '.join(probs)})")
                ids.append(r.request_id)
    bad = list(dict.fromkeys(bad))
    if bad:
        cwe = "CWE-1004" if all("HttpOnly" in b and "Secure" not in b for b in bad) else "CWE-614"
        out.append(HeaderCheck(check="cookies", status="fail" if severe else "warn",
                               detail=("Login/session cookies" if severe else "Site cookies") + " missing protection: " + ", ".join(bad[:8]),
                               cwe=cwe, owasp=A05, request_ids=ids[:10]))
    else:
        out.append(HeaderCheck(check="cookies", status="pass", detail="Site cookies carry the expected flags (or none were set)."))

    # 8. Mixed content
    if not https:
        out.append(HeaderCheck(check="mixed_content", status="n/a", detail="Only meaningful on HTTPS pages."))
    else:
        mixed = [r for r in v.requests if r.url.startswith("http://") and not is_local_test_site(r.url)]
        active = [r for r in mixed if r.resource_type in ACTIVE_TYPES]
        if active:
            out.append(HeaderCheck(check="mixed_content", status="fail",
                                   detail=f"{len(active)} script/data request(s) over plain HTTP on an HTTPS site, e.g. {active[0].url[:120]}",
                                   cwe="CWE-319", owasp=A02, request_ids=[r.request_id for r in active][:10]))
        elif mixed:
            out.append(HeaderCheck(check="mixed_content", status="warn",
                                   detail=f"{len(mixed)} image/media request(s) over plain HTTP, e.g. {mixed[0].url[:120]}",
                                   cwe="CWE-319", owasp=A02, request_ids=[r.request_id for r in mixed][:10]))
        else:
            out.append(HeaderCheck(check="mixed_content", status="pass", detail="No plain-HTTP requests."))

    # 9. Software version disclosure
    shown = [f"{k}: {h[k]}" for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
             if k in h and VERSION_IN.search(h[k])]
    if shown:
        out.append(HeaderCheck(check="server_disclosure", status="info", detail="Software versions announced: " + "; ".join(shown),
                               cwe="CWE-200", owasp=A05, request_ids=rid))
    else:
        out.append(HeaderCheck(check="server_disclosure", status="pass", detail="No software version numbers in headers."))
    return out
