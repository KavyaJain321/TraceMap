"""Evidence bundle: BagIt structure, SHA-256 manifests, HAR 1.2 fields, findings index, tamper detection, API."""

import hashlib
import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from tracemap.api.app import create_app
from tracemap.contracts import (CrawlRecord, Finding, Initiator, LibraryUse, LibraryVuln, PageVisit, Request, RiskyScript,
                                ScanResult, Script, Visit)
from tracemap.evidence import build_bundle, har_for_visit, verify_bundle
from tracemap.storage import Store

SID = "20261206-100000-abcdef"
LIB_URL = "https://cdn.vendor.com/purify.js"
FP_URL = "https://fp.tracker.com/fp.js"


@pytest.fixture
def store(tmp_path):
    st = Store(tmp_path)
    shot = st.put_blob(b"\xff\xd8\xff fake jpeg")
    lib_sha = st.put_blob(b"/*! DOMPurify 2.3.5 */")
    fp_sha = hashlib.sha256(b"never stored").hexdigest()  # body missing from the blob store
    reqs = [
        Request(request_id="A:1:0", url="https://x.in/", resource_type="Document", t=0.1, status=200,
                headers={"user-agent": "UA"}, response_headers={"Content-Type": "text/html", "Set-Cookie": "sid=1"},
                set_cookies=["sid=abc; Path=/; HttpOnly"], remote_ip="[2001:db8::1]"),
        Request(request_id="A:2:0", url="https://t.com/collect?uid=42&e=", method="POST", resource_type="Ping", t=1.5,
                headers={"content-type": "application/json", "cookie": "a=1; b=2"}, post_data='{"uid":"42"}', status=204,
                initiator=Initiator(type="script", url=FP_URL, stack_urls=[FP_URL])),
        Request(request_id="A:3:0", url="https://gone.example/x.js", resource_type="Script", t=2.0, failed="net::ERR_NAME_NOT_RESOLVED",
                page_index=1),
        Request(request_id="A:4:0", url="https://x.in/old", t=0.05, status=301, response_headers={"location": "https://x.in/"}),
    ]
    rec = CrawlRecord(crawl_id=SID, input_url="https://x.in/", site="x.in", started_at=1_765_000_000.0,
                      config={"browser": "chromium", "browser_version": "158.0"}, visits=[
        Visit(profile="A", started_at=1_765_000_000.0, requests=reqs,
              pages=[PageVisit(index=0, url="https://x.in/", title="Home", screenshot_sha256=shot, load_ms=900),
                     PageVisit(index=1, url="https://x.in/login", screenshot_sha256="0" * 64)],
              scripts=[Script(url=LIB_URL, sha256=lib_sha, size=22), Script(url=FP_URL, sha256=fp_sha, size=12)]),
        Visit(profile="B", started_at=1_765_000_100.0, pages=[PageVisit(index=0, url="https://x.in/")],
              requests=[Request(request_id="B:1:0", url="https://x.in/", t=0.2, status=200)]),
    ])
    res = ScanResult(scan_id=SID, url="https://x.in/", site="x.in", mode="full", status="done",
                     created_at=1_765_000_000.0, finished_at=1_765_000_200.0,
                     findings=[Finding(severity="high", code="ID_SHARING", title="t.com received an ID", request_ids=["A:2:0", "Z:9:9"]),
                               Finding(severity="medium", code="FINGERPRINTING", title="Tracker fingerprinted you",
                                       detail=f"Script: {FP_URL}"),
                               Finding(severity="high", code="VULNERABLE_LIBRARY", title="DOMPurify 2.3.5",
                                       detail=f"Script: {LIB_URL}")],
                     libraries=[LibraryUse(library="DOMPurify", version="2.3.5", scripts=[LIB_URL],
                                           vulns=[LibraryVuln(id="CVE-2024-47875")])],
                     risky_scripts=[RiskyScript(src=FP_URL, domain="tracker.com", flags=["canvas_fp"])])
    st.save_doc(SID, "crawl", rec)
    st.save_doc(SID, "result", res)
    st.append_event(SID, {"stage": "done", "message": "Scan complete", "t": 1})
    st.upsert_scan(SID, url="https://x.in/", status="done", created_at=1_765_000_000.0)
    return st


def _files(data: bytes) -> dict[str, bytes]:
    z = zipfile.ZipFile(io.BytesIO(data))
    return {n.split("/", 1)[1]: z.read(n) for n in z.namelist()}


def test_bundle_is_a_valid_bag(store):
    data, name = build_bundle(SID, store, bagging_date="2026-12-06")
    assert name == f"tracemap-evidence-{SID}.zip"
    z = zipfile.ZipFile(io.BytesIO(data))
    assert {n.split("/")[0] for n in z.namelist()} == {f"tracemap-evidence-{SID}"}
    f = _files(data)
    assert f["bagit.txt"] == b"BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n"
    payload = {p for p in f if p.startswith("data/")}
    assert payload == {"data/README.txt", "data/findings.md", "data/result.json", "data/crawl.json", "data/events.jsonl",
                       "data/har/A.har", "data/har/B.har", "data/screenshots/A-page0.jpg", "data/scripts/index.csv",
                       f"data/scripts/{hashlib.sha256(b'/*! DOMPurify 2.3.5 */').hexdigest()}.js"}
    manifest = dict(reversed(line.split("  ", 1)) for line in f["manifest-sha256.txt"].decode().splitlines())
    assert set(manifest) == payload and all(hashlib.sha256(f[p]).hexdigest() == h for p, h in manifest.items())
    info = f["bag-info.txt"].decode()
    assert f"Payload-Oxum: {sum(len(f[p]) for p in payload)}.{len(payload)}" in info
    assert "Bagging-Date: 2026-12-06" in info and "Scan-URL: https://x.in/" in info and f"External-Identifier: {SID}" in info
    assert "1 screenshot(s)" in info  # page 1's screenshot blob is missing and the bag says so
    # stored documents are copied byte for byte
    assert f["data/result.json"] == (store.scan_dir(SID) / "result.json").read_bytes()
    r = verify_bundle(data)
    assert r == {"valid": True, "errors": [], "files": len(payload), "bag": f"tracemap-evidence-{SID}"}


def test_same_scan_same_day_gives_identical_bytes(store):
    a, _ = build_bundle(SID, store, bagging_date="2026-12-06")
    b, _ = build_bundle(SID, store, bagging_date="2026-12-06")
    assert a == b


HAR_REQ = {"method", "url", "httpVersion", "cookies", "headers", "queryString", "headersSize", "bodySize"}
HAR_RESP = {"status", "statusText", "httpVersion", "cookies", "headers", "content", "redirectURL", "headersSize", "bodySize"}


def test_har_has_the_required_fields(store):
    rec = store.load_doc(SID, "crawl", CrawlRecord)
    har = har_for_visit(rec.visits[0], "158.0")["log"]
    assert har["version"] == "1.2" and har["creator"]["name"] == "TraceMap" and har["browser"]["version"] == "158.0"
    assert [p["id"] for p in har["pages"]] == ["A_0", "A_1"] and har["pages"][0]["_screenshot"] == "screenshots/A-page0.jpg"
    assert har["pages"][0]["pageTimings"]["onLoad"] == 900
    ids = {p["id"] for p in har["pages"]}
    for e in har["entries"]:
        assert HAR_REQ <= set(e["request"]) and HAR_RESP <= set(e["response"])
        assert {"send", "wait", "receive"} <= set(e["timings"]) and all(v >= 0 for v in e["timings"].values())
        assert e["pageref"] in ids and e["startedDateTime"].endswith("Z") and {"size", "mimeType"} <= set(e["response"]["content"])
    assert [e["_request_id"] for e in har["entries"]] == ["A:4:0", "A:1:0", "A:2:0", "A:3:0"]  # time order
    redirect, doc, post, failed = har["entries"]
    assert redirect["response"]["redirectURL"] == "https://x.in/"
    assert doc["response"]["cookies"] == [{"name": "sid", "value": "abc"}] and doc["serverIPAddress"] == "2001:db8::1"
    assert doc["response"]["content"]["mimeType"] == "text/html"  # header names matched case-insensitively
    assert post["request"]["postData"] == {"mimeType": "application/json", "text": '{"uid":"42"}'}
    assert post["request"]["bodySize"] == 12 and post["request"]["cookies"] == [{"name": "a", "value": "1"}, {"name": "b", "value": "2"}]
    assert post["request"]["queryString"] == [{"name": "uid", "value": "42"}, {"name": "e", "value": ""}]
    assert post["startedDateTime"] == "2025-12-06T05:46:41.500Z" and post["_initiator"]["url"] == FP_URL
    assert failed["response"]["status"] == 0 and failed["response"]["statusText"] == "net::ERR_NAME_NOT_RESOLVED"
    assert failed["pageref"] == "A_1"
    json.dumps(har)  # serialisable


def test_findings_index_points_at_har_entries_and_scripts(store):
    f = _files(build_bundle(SID, store)[0])
    md = f["data/findings.md"].decode()
    lib_sha = hashlib.sha256(b"/*! DOMPurify 2.3.5 */").hexdigest()
    assert "`A:2:0` in `har/A.har`: https://t.com/collect?uid=42&e=" in md
    assert "`Z:9:9` in `har/?.har`: not in the capture" in md
    assert f"script body: `scripts/{lib_sha}.js` ({LIB_URL})" in md
    assert "thorough, profiles A/B/A2" in md and "browser chromium 158.0" in md
    idx = f["data/scripts/index.csv"].decode().splitlines()
    assert idx[0] == "url,sha256,included,why"
    assert any(line.startswith(FP_URL) and "no (not stored)" in line and "canvas_fp" in line for line in idx)
    assert any(line.startswith(LIB_URL) and ",yes," in line and "DOMPurify 2.3.5" in line for line in idx)


def _rezip(files: dict[str, bytes], root: str = "bag") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n, b in files.items():
            z.writestr(f"{root}/{n}" if root else n, b)
    return out.getvalue()


def test_verify_catches_tampering(store):
    f = _files(build_bundle(SID, store)[0])
    changed = dict(f, **{"data/findings.md": f["data/findings.md"] + b"edited"})
    r = verify_bundle(_rezip(changed))
    assert not r["valid"] and "SHA-256 mismatch: data/findings.md" in r["errors"]
    assert any("Payload-Oxum" in e for e in r["errors"])
    extra = dict(f, **{"data/planted.txt": b"x"})
    assert "payload file not in manifest: data/planted.txt" in verify_bundle(_rezip(extra))["errors"]
    gone = {k: v for k, v in f.items() if k != "data/har/B.har"}
    assert "listed in manifest but missing: data/har/B.har" in verify_bundle(_rezip(gone))["errors"]
    retagged = dict(f, **{"bag-info.txt": f["bag-info.txt"] + b"Note: added later\n"})
    assert "tag file changed or missing: bag-info.txt" in verify_bundle(_rezip(retagged))["errors"]
    assert verify_bundle(b"not a zip")["errors"] == ["not a zip file"]
    assert not verify_bundle(_rezip({"a/bagit.txt": b"", "b/x": b""}, root=""))["valid"]  # two bag folders
    sneaky = dict(f, **{"../evil.txt": b"x"})
    assert any("unsafe path" in e for e in verify_bundle(_rezip(sneaky))["errors"])


def test_bundle_without_crawl_still_valid(tmp_path):
    st = Store(tmp_path)
    st.save_doc("s1", "result", ScanResult(scan_id="s1", url="https://y.in/", site="y.in", mode="quick", status="done", created_at=0))
    data, _ = build_bundle("s1", st)
    assert verify_bundle(data)["valid"]
    assert not any(p.startswith("data/har/") for p in _files(data))
    with pytest.raises(FileNotFoundError):
        build_bundle("nothing-here", st)


def test_api_download(store):
    c = TestClient(create_app(store))
    r = c.get(f"/api/scans/{SID}/evidence")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    assert f'filename="tracemap-evidence-{SID}.zip"' in r.headers["content-disposition"]
    assert r.headers["x-evidence-sha256"] == hashlib.sha256(r.content).hexdigest()
    assert verify_bundle(r.content)["valid"]
    store.scan_dir("20261206-000000-empty0")
    assert c.get("/api/scans/20261206-000000-empty0/evidence").status_code == 404
    assert c.get("/api/scans/..%2Fx/evidence").status_code == 404
