"""Evidence bundle for one scan: a BagIt bag (RFC 8493) in a zip, with HAR, screenshots, raw JSON and scripts.

Layout of the zip (one top-level folder, as BagIt serialisation expects):

    tracemap-evidence-<scan_id>/
        bagit.txt                 BagIt version + encoding
        bag-info.txt              scan URL, times, browser, tool version, Payload-Oxum
        manifest-sha256.txt       SHA-256 of every payload file
        tagmanifest-sha256.txt    SHA-256 of the three tag files above
        data/README.txt           what each file is and how to check the bag
        data/findings.md          every finding with the HAR entries behind it
        data/result.json          TraceMap's interpretation (byte-for-byte the stored file)
        data/crawl.json           the raw capture (byte-for-byte the stored file)
        data/events.jsonl         the scan's progress log
        data/har/<profile>.har    HAR 1.2, one per browser profile (A, B, A2, L)
        data/screenshots/<profile>-page<n>.jpg
        data/scripts/<sha256>.js  script bodies behind security findings; index.csv says which and why

The bag is written with the standard library only; any BagIt validator (bagit-python, the Library
of Congress tools) or `sha256sum -c` on the manifest can check it, as can `verify_bundle` below.
Response bodies are not captured by the crawler, so HAR entries have empty content; scripts are
the exception and are included separately when a finding points at them.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import time
import zipfile
from datetime import datetime, timezone
from pathlib import PurePosixPath
from urllib.parse import parse_qsl, urlsplit

from . import __version__
from .contracts import CrawlRecord, Request, ScanResult, Visit
from .storage import Store

BAGIT_TXT = "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n"


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _nv(d: dict[str, str]) -> list[dict]:
    return [{"name": k, "value": v} for k, v in d.items()]


def _header(d: dict[str, str], name: str) -> str:
    return next((v for k, v in d.items() if k.lower() == name), "")


def _cookies_from_header(value: str) -> list[dict]:
    out = []
    for part in value.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.append({"name": k.strip(), "value": v.strip()})
    return out


def _set_cookies(lines: list[str]) -> list[dict]:
    out = []
    for line in lines:
        first = line.split(";", 1)[0]
        if "=" in first:
            k, v = first.split("=", 1)
            out.append({"name": k.strip(), "value": v.strip()})
    return out


def _entry(v: Visit, r: Request) -> dict:
    q = urlsplit(r.url).query
    req = {
        "method": r.method, "url": r.url, "httpVersion": "", "headers": _nv(r.headers),
        "cookies": _cookies_from_header(_header(r.headers, "cookie")),
        "queryString": [{"name": k, "value": val} for k, val in parse_qsl(q, keep_blank_values=True)],
        "headersSize": -1, "bodySize": len(r.post_data.encode("utf-8")) if r.post_data else 0,
    }
    if r.post_data is not None:
        req["postData"] = {"mimeType": _header(r.headers, "content-type"), "text": r.post_data}
    return {
        "pageref": f"{v.profile}_{r.page_index}",
        "startedDateTime": _iso(v.started_at + r.t),
        "time": 0,
        "request": req,
        "response": {
            "status": r.status or 0, "statusText": r.failed or "", "httpVersion": "",
            "headers": _nv(r.response_headers), "cookies": _set_cookies(r.set_cookies),
            "content": {"size": 0, "mimeType": _header(r.response_headers, "content-type"),
                        "comment": "response bodies are not captured"},
            "redirectURL": _header(r.response_headers, "location"), "headersSize": -1, "bodySize": -1,
        },
        "cache": {},
        "timings": {"send": 0, "wait": 0, "receive": 0},
        "serverIPAddress": (r.remote_ip or "").strip("[]"),
        "comment": "timings not measured; startedDateTime is when the browser issued the request",
        "_request_id": r.request_id, "_resource_type": r.resource_type, "_frame_url": r.frame_url,
        "_initiator": r.initiator.model_dump(), "_redirect_from": r.redirect_from, "_failed": r.failed,
    }


def har_for_visit(v: Visit, browser_version: str = "") -> dict:
    """HAR 1.2 for one browser profile's visit. Custom fields start with '_', as the spec allows."""
    pages = [{
        "startedDateTime": _iso(v.started_at + (min((r.t for r in v.requests if r.page_index == p.index), default=0.0))),
        "id": f"{v.profile}_{p.index}", "title": p.title or p.url,
        "pageTimings": {"onContentLoad": -1, "onLoad": p.load_ms if p.load_ms is not None else -1},
        "_url": p.url, "_final_url": p.final_url, "_status": p.status, "_http_status": p.http_status,
        "_screenshot": f"screenshots/{v.profile}-page{p.index}.jpg" if p.screenshot_sha256 else None,
    } for p in v.pages]
    return {"log": {
        "version": "1.2",
        "creator": {"name": "TraceMap", "version": __version__},
        "browser": {"name": "Chromium", "version": browser_version},
        "comment": f"profile {v.profile}",
        "pages": pages,
        "entries": [_entry(v, r) for r in sorted(v.requests, key=lambda r: r.t)],
    }}


def _flagged_scripts(res: ScanResult) -> dict[str, list[str]]:
    """Script URL -> why it is in the bundle."""
    why: dict[str, list[str]] = {}
    for lib in res.libraries:
        if lib.vulns:
            for u in lib.scripts:
                why.setdefault(u, []).append(f"vulnerable library {lib.library} {lib.version}")
    for rs in res.risky_scripts:
        why.setdefault(rs.src, []).append("behaviour: " + ", ".join(rs.flags))
    if res.security:
        for s in res.security.sri:
            if not s.has_integrity or s.integrity_matches is False:
                why.setdefault(s.src, []).append("no subresource integrity on a sensitive page" if not s.has_integrity
                                                  else "integrity hash does not match")
    return why


def _findings_md(res: ScanResult, rec: CrawlRecord | None, where: dict[str, tuple[str, str]], included: dict[str, str]) -> str:
    s = res.summary
    lines = [f"# Evidence: {res.site}", "",
             f"- Scanned URL: {res.url}",
             f"- Scan ID: {res.scan_id} ({'thorough, profiles A/B/A2' if res.mode == 'full' else 'quick, one profile'})",
             f"- Started: {_iso(res.created_at)}" + (f"; finished: {_iso(res.finished_at)}" if res.finished_at else ""),
             f"- Tool: TraceMap {__version__}" + (f"; browser {rec.config.get('browser', 'chromium')} {rec.config.get('browser_version', '')}" if rec else ""),
             f"- Third parties: {s.third_parties}; tracking domains: {s.trackers}; companies: {s.companies}; "
             f"ID links between companies: {s.shared_id_edges}; leaks of test details: {s.leaks}", "",
             "Every request ID below is the `_request_id` field of an entry in the HAR file named next to it.",
             "Identifier edges are evidence with a confidence, not proof of intent.", "", "## Findings", ""]
    for i, f in enumerate(res.findings, 1):
        lines.append(f"### {i}. [{f.severity}] {f.title}")
        if f.detail:
            lines += ["", f.detail]
        scripts = [(u, sha) for u, sha in sorted(included.items()) if u in f"{f.title} {f.detail or ''}"]
        if f.request_ids or scripts:
            lines.append("")
            for rid in f.request_ids:
                profile, url = where.get(rid, ("?", "not in the capture"))
                lines.append(f"- `{rid}` in `har/{profile}.har`: {url}")
            lines += [f"- script body: `scripts/{sha}.js` ({u})" for u, sha in scripts]
        lines.append("")
    if included:
        lines += ["## Scripts included", ""]
        lines += [f"- `scripts/{sha}.js`: {url}" for url, sha in sorted(included.items())]
        lines.append("")
    return "\n".join(lines)


README = """TraceMap evidence bundle
========================

This folder is the payload of a BagIt bag (RFC 8493). The files one level up list the SHA-256 of
every file here (manifest-sha256.txt) and describe the scan (bag-info.txt).

  findings.md        every finding, with the captured requests behind it
  result.json        TraceMap's interpretation of the scan
  crawl.json         the raw capture: requests, cookies, storage, scripts, API calls
  events.jsonl       the scan's progress log with timestamps
  har/*.har          the requests as HAR 1.2, one file per browser profile; opens in browser dev tools
                     and HAR viewers. Response bodies were not captured, so content is empty.
  screenshots/       what each page looked like during the scan
  scripts/           script bodies behind security findings, named by their SHA-256; index.csv

Profiles: A = first visitor, B = a separate second visitor, A2 = A coming back, L = form test.
The visitor profiles were fresh throwaway browser profiles: no account, no login, no real person.
Test email addresses and phone numbers, if any, are synthetic canaries made for this scan.

To check the bag:  python -m tracemap evidence --verify <this zip>
or, after unzipping, in the bag folder:  sha256sum -c manifest-sha256.txt
"""


def build_bundle(scan_id: str, store: Store, bagging_date: str | None = None) -> tuple[bytes, str]:
    """Return (zip bytes, file name). Raises FileNotFoundError if the scan has no stored result."""
    d = store.scan_dir(scan_id)
    if not (d / "result.json").exists():
        raise FileNotFoundError(scan_id)
    res = ScanResult.model_validate_json((d / "result.json").read_text(encoding="utf-8"))
    rec = CrawlRecord.model_validate_json((d / "crawl.json").read_text(encoding="utf-8")) if (d / "crawl.json").exists() else None

    payload: dict[str, bytes] = {"result.json": (d / "result.json").read_bytes()}
    if rec is not None:
        payload["crawl.json"] = (d / "crawl.json").read_bytes()
    if (d / "events.jsonl").exists():
        payload["events.jsonl"] = (d / "events.jsonl").read_bytes()

    where: dict[str, tuple[str, str]] = {}
    included: dict[str, str] = {}
    missing_shots = 0
    if rec is not None:
        bv = rec.config.get("browser_version", "")
        for v in rec.visits:
            payload[f"har/{v.profile}.har"] = json.dumps(har_for_visit(v, bv), indent=1, ensure_ascii=False).encode("utf-8")
            for r in v.requests:
                where.setdefault(r.request_id, (v.profile, r.url))
            for p in v.pages:
                if p.screenshot_sha256:
                    img = store.get_blob(p.screenshot_sha256)
                    if img is None:
                        missing_shots += 1
                    else:
                        payload[f"screenshots/{v.profile}-page{p.index}.jpg"] = img
        sha_of = {s.url: s.sha256 for v in rec.visits for s in v.scripts if not s.inline}
        index_rows = []
        for url, why in sorted(_flagged_scripts(res).items()):
            sha = sha_of.get(url)
            body = store.get_blob(sha) if sha else None
            if body is not None:
                payload[f"scripts/{sha}.js"] = body
                included[url] = sha
            index_rows.append({"url": url, "sha256": sha or "", "included": "yes" if body is not None else "no (not stored)",
                               "why": "; ".join(dict.fromkeys(why))})
        if index_rows:
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=["url", "sha256", "included", "why"], lineterminator="\n")
            w.writeheader()
            w.writerows(index_rows)
            payload["scripts/index.csv"] = buf.getvalue().encode("utf-8")
    payload["findings.md"] = _findings_md(res, rec, where, included).encode("utf-8")
    payload["README.txt"] = README.encode("utf-8")

    root = f"tracemap-evidence-{scan_id}"
    manifest = "".join(f"{hashlib.sha256(b).hexdigest()}  data/{p}\n" for p, b in sorted(payload.items()))
    info = {
        "Source-Organization": "TraceMap",
        "Bagging-Date": bagging_date or time.strftime("%Y-%m-%d", time.gmtime()),
        "Bag-Software-Agent": f"TraceMap {__version__} (BagIt writer, Python standard library)",
        "External-Identifier": scan_id,
        "External-Description": f"Passive scan of {res.url} ({res.mode} mode)",
        "Scan-URL": res.url,
        "Scan-Site": res.site,
        "Scan-Started": _iso(res.created_at),
        "Scan-Finished": _iso(res.finished_at) if res.finished_at else "",
        "Browser": f"{rec.config.get('browser', '')} {rec.config.get('browser_version', '')}".strip() if rec else "",
        "Payload-Oxum": f"{sum(len(b) for b in payload.values())}.{len(payload)}",
    }
    if missing_shots:
        info["Internal-Sender-Description"] = f"{missing_shots} screenshot(s) referenced by the crawl were not in the blob store"
    bag_info = "".join(f"{k}: {v}\n" for k, v in info.items() if v)
    tags = {"bagit.txt": BAGIT_TXT, "bag-info.txt": bag_info, "manifest-sha256.txt": manifest}
    tagmanifest = "".join(f"{hashlib.sha256(t.encode('utf-8')).hexdigest()}  {n}\n" for n, t in tags.items())

    # fixed timestamps (the scan's start) so the same scan always zips to the same bytes on the same day
    stamp = time.gmtime(max(res.created_at, 315532800))[:6]
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        def put(name: str, data: bytes) -> None:
            zi = zipfile.ZipInfo(f"{root}/{name}", date_time=stamp)
            zi.compress_type = zipfile.ZIP_STORED if name.endswith(".jpg") else zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, data)
        for n, t in tags.items():
            put(n, t.encode("utf-8"))
        put("tagmanifest-sha256.txt", tagmanifest.encode("utf-8"))
        for p, b in sorted(payload.items()):
            put(f"data/{p}", b)
    return out.getvalue(), f"{root}.zip"


def _parse_manifest(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if line.strip():
            digest, path = line.split(None, 1)
            out[path.strip()] = digest.lower()
    return out


def verify_bundle(data: bytes) -> dict:
    """Check a bundle the way a BagIt validator would. Returns {"valid": bool, "errors": [...], "files": n}."""
    errors: list[str] = []
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return {"valid": False, "errors": ["not a zip file"], "files": 0}
    names = [n for n in z.namelist() if not n.endswith("/")]
    roots = {n.split("/", 1)[0] for n in names}
    if len(roots) != 1:
        return {"valid": False, "errors": ["the zip must hold exactly one bag folder"], "files": 0}
    root = roots.pop()
    files: dict[str, bytes] = {}
    for n in names:
        rel = n[len(root) + 1:]
        pp = PurePosixPath(rel)
        if pp.is_absolute() or ".." in pp.parts or "\\" in rel:
            errors.append(f"unsafe path in zip: {n}")
            continue
        files[rel] = z.read(n)
    if files.get("bagit.txt", b"").decode("utf-8", "replace") != BAGIT_TXT:
        errors.append("bagit.txt missing or not BagIt 1.0 / UTF-8")
    if "manifest-sha256.txt" not in files:
        errors.append("manifest-sha256.txt missing")
        return {"valid": False, "errors": errors, "files": len(files)}
    manifest = _parse_manifest(files["manifest-sha256.txt"].decode("utf-8"))
    payload = {p for p in files if p.startswith("data/")}
    for p, digest in manifest.items():
        if p not in files:
            errors.append(f"listed in manifest but missing: {p}")
        elif hashlib.sha256(files[p]).hexdigest() != digest:
            errors.append(f"SHA-256 mismatch: {p}")
    for p in sorted(payload - set(manifest)):
        errors.append(f"payload file not in manifest: {p}")
    info = files.get("bag-info.txt", b"").decode("utf-8")
    oxum = next((line.split(":", 1)[1].strip() for line in info.splitlines() if line.startswith("Payload-Oxum:")), None)
    if oxum:
        want = f"{sum(len(files[p]) for p in payload)}.{len(payload)}"
        if oxum != want:
            errors.append(f"Payload-Oxum {oxum} does not match the payload ({want})")
    if "tagmanifest-sha256.txt" in files:
        for p, digest in _parse_manifest(files["tagmanifest-sha256.txt"].decode("utf-8")).items():
            if p not in files or hashlib.sha256(files[p]).hexdigest() != digest:
                errors.append(f"tag file changed or missing: {p}")
    return {"valid": not errors, "errors": errors, "files": len(payload), "bag": root}


def main(args) -> None:
    from pathlib import Path

    from .config import settings

    if args.verify:
        r = verify_bundle(Path(args.verify).read_bytes())
        print(f"{'VALID' if r['valid'] else 'INVALID'}: {args.verify} ({r['files']} payload files)")
        for e in r["errors"]:
            print("  -", e)
        raise SystemExit(0 if r["valid"] else 1)
    if not args.scan_id:
        raise SystemExit("give a scan id, or --verify <zip>")
    data, name = build_bundle(args.scan_id, Store(settings.data_dir))
    out = Path(args.out or ".") / name
    out.write_bytes(data)
    print(f"wrote {out} ({len(data) / 1e6:.1f} MB), SHA-256 {hashlib.sha256(data).hexdigest()}")
