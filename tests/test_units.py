"""Fast unit tests (no browser)."""

import base64
import hashlib
import json
import time
from urllib.parse import quote

import pytest

from tracemap.collusion.ids import id_like
from tracemap.contracts import Canary, CrawlRecord, Request, Visit
from tracemap.crawl.blocks import detect_block
from tracemap.crawl.consent import filter_compact_rules
from tracemap.crawl.links import choose_subpages
from tracemap.leak.canary import make_email, make_phone
from tracemap.leak.encodings import CanaryPool
from tracemap.storage import Store
from tracemap.util.domains import etld1, is_third_party


# ---------------------------------------------------------------- domains

@pytest.mark.parametrize("url,expected", [
    ("https://www.sbi.co.in/web/personal", "sbi.co.in"),
    ("https://onlinesbi.sbi/", "onlinesbi.sbi"),
    ("https://sbi.bank.in/", "sbi.bank.in"),
    ("https://www.axis.bank.in/x", "axis.bank.in"),
    ("https://app.bajaj.fin.in/", "bajaj.fin.in"),
    ("https://a.b.uidai.gov.in/x", "uidai.gov.in"),
    ("http://shop.localhost:8765/", "shop.localhost"),
    ("http://127.0.0.1:8000/", "127.0.0.1"),
    ("https://d2r1yp2w7bby2u.cloudfront.net/js/a.js", "cloudfront.net"),
])
def test_etld1(url, expected):
    assert etld1(url) == expected


def test_third_party():
    assert is_third_party("https://www.google-analytics.com/g/collect", "flipkart.com")
    assert not is_third_party("https://rukminim1.flipkart.com/x.jpg", "flipkart.com")


# ---------------------------------------------------------------- subpage choice

def test_choose_subpages_prefers_variety_and_same_site():
    hrefs = ["https://x.in/", "https://x.in/a/1", "https://x.in/a/2", "https://x.in/b", "https://y.com/c",
             "https://x.in/terms.pdf", "https://x.in/logout", "mailto:a@b.c", "https://x.in/c#top", "https://x.in/d"]
    got = choose_subpages("https://x.in/", hrefs, 4)
    assert got == ["https://x.in/a/1", "https://x.in/b", "https://x.in/c", "https://x.in/d"]
    assert choose_subpages("https://x.in/", hrefs, 4) == got  # deterministic


# ---------------------------------------------------------------- bot walls

def test_block_detection():
    assert detect_block(403, "Just a moment...", "Checking your browser", [])
    assert detect_block(200, "Home", "x" * 100, ["https://challenges.cloudflare.com/turnstile/v0"])
    assert detect_block(200, "SBI - Home", "Welcome to State Bank of India " * 200, []) is None


# ---------------------------------------------------------------- consent rule filter (port of autoconsent)

def test_compact_rule_filter():
    main = filter_compact_rules("https://www.example.in/", True)
    frame = filter_compact_rules("https://cmp.example.net/frame", False)
    assert main["r"] and isinstance(main["s"], list)
    assert len(frame["r"]) < len(main["r"])


# ---------------------------------------------------------------- canary encodings

def _pool():
    email = Canary(canary_id="em-1", kind="email", value="tm.abcdefghjk@example.com", site="x.in", created_at=0)
    phone = Canary(canary_id="ph-1", kind="phone", value="9876543210", site="x.in", created_at=0)
    return CanaryPool([email, phone]), email, phone


def test_pool_finds_plain_hashed_and_nested():
    pool, email, phone = _pool()
    sha = hashlib.sha256(email.value.encode()).hexdigest()
    cases = {
        f"https://t.com/p?em={sha}": "sha256(email)",
        f"https://t.com/p?em={sha.upper()}": "sha256(email) [upper]",
        "https://t.com/p?e=" + base64.b64encode(hashlib.md5(email.value.encode()).hexdigest().encode()).decode(): "base64(md5(email))",
        "d=" + quote(json.dumps([{"v": email.value}])): "url(email)",
        json.dumps({"ph": base64.b64encode(b"+919876543210").decode()}): "base64(+91 phone)",
    }
    for text, enc in cases.items():
        hits = pool.search(text)
        assert any(m.encoding == enc and w == "raw" for _n, m, w in hits), (text, [(m.encoding, w) for _n, m, w in hits])


def test_pool_finds_inside_encoded_payload():
    pool, email, _ = _pool()
    blob = base64.b64encode(json.dumps({"user": {"email": email.value}, "x": 1}).encode()).decode()
    hits = pool.search(f"payload={blob}")
    assert any(m.canary.kind == "email" and w.startswith("base64") for _n, m, w in hits)


def test_pool_no_false_positive_on_other_values():
    pool, _, _ = _pool()
    noise = "https://t.com/p?em=" + hashlib.sha256(b"someone.else@example.com").hexdigest() + "&ph=9876543211&ts=1700000000"
    assert pool.search(noise) == []


def test_canary_rules():
    e = make_email("x.in", "example.com")
    assert e.value.startswith("tm.") and e.value.endswith("@example.com")
    assert make_email("x.in", "example.com").value != e.value  # unique per run
    assert make_phone("x.in", "+91 98765 43210").value == "9876543210"
    with pytest.raises(ValueError):
        make_phone("x.in", "12345")


# ---------------------------------------------------------------- identifier heuristics

@pytest.mark.parametrize("v,ok", [
    ("714dbf54fc0aa8df998a3d7d", True), ("v=1&p=2", False), ("af3bl55j12v64vfyprrsrn", True),
    ("products", False), (str(int(time.time())), False), (str(int(time.time() * 1000)), False),
    ("aaaaaaaaaaaa1", False), ("x" * 120, False),
])
def test_id_like(v, ok):
    assert id_like(v) is ok


# ---------------------------------------------------------------- storage

def test_ga_cookie_tokens():
    from tracemap.collusion.ids import _tokens
    toks = [t for t in _tokens("GA1.2.1234567890.1700000000") if id_like(t)]
    assert toks == ["1234567890"]  # the random client-id part; the timestamp part is rejected


def test_store_roundtrip(tmp_path):
    s = Store(tmp_path)
    sid = s.new_scan_id()
    rec = CrawlRecord(crawl_id=sid, input_url="https://x.in", site="x.in", started_at=1.0,
                      visits=[Visit(profile="A", started_at=1.0, requests=[Request(request_id="A:1:0", url="https://x.in/")])])
    s.save_doc(sid, "crawl", rec)
    assert s.load_doc(sid, "crawl", CrawlRecord).visits[0].requests[0].url == "https://x.in/"
    sha = s.put_blob(b"hello")
    assert s.get_blob(sha) == b"hello" and s.get_blob("../etc") is None
    s.upsert_scan(sid, url="https://x.in", status="done", created_at=1.0, summary={"trackers": 3})
    assert s.list_scans()[0]["summary"]["trackers"] == 3
    with pytest.raises(ValueError):
        s.scan_dir("../escape")


# ---------------------------------------------------------------- canaries and ethics gate

def test_canary_email_plus_addressing():
    from tracemap.leak.canary import make_email
    assert make_email("x.in", "example.com").value.startswith("tm.")
    v = make_email("x.in", "team.tracemap@gmail.com").value
    assert v.startswith("team.tracemap+tm.") and v.endswith("@gmail.com")


@pytest.mark.parametrize("url,local", [
    ("http://shop.localhost:8765/", True), ("http://127.0.0.1:8000/", True), ("https://demo.test/", True),
    ("https://www.upes.ac.in/", False), ("https://sbi.bank.in/", False),
])
def test_local_test_site(url, local):
    from tracemap.util.domains import is_local_test_site
    assert is_local_test_site(url) is local


def test_optout(tmp_path, monkeypatch):
    from tracemap import config
    f = tmp_path / "optout.txt"
    f.write_text("# comment\nexample.co.in  # asked on 1 Dec\n", encoding="utf-8")
    monkeypatch.setattr(config.settings, "optout_file", f)
    assert config.opted_out("example.co.in") and not config.opted_out("upes.ac.in")


def test_supplement_domain_category(tmp_path):
    from tracemap.detect.classify import Classifier
    sup = tmp_path / "supplement"
    sup.mkdir()
    (sup / "x.json").write_text(json.dumps({"entities": {"Acme": {
        "country": "IN", "category": "functional", "domains": ["acme-chat.com", "acme-track.com"],
        "domain_category": {"acme-track.com": "analytics"}}}}), encoding="utf-8")
    c = Classifier.load(tmp_path, filter_lists=False)
    assert c.owner_category("acme-chat.com")[:2] == ("Acme", "functional")
    assert c.owner_category("acme-track.com")[:2] == ("Acme", "analytics")


def test_india_supplement_is_well_formed():
    from pathlib import Path
    data = json.loads(Path("data/lists/supplement/india.json").read_text(encoding="utf-8"))
    seen = {}
    for name, e in data["entities"].items():
        assert e["category"] in {"ad", "analytics", "social", "session_replay", "fingerprinting", "functional"}, name
        for d in e["domains"]:
            assert d == d.lower() and "/" not in d, d
            assert d not in seen, f"{d} in both {seen.get(d)} and {name}"
            seen[d] = name


def test_corpus_auto_sector_and_kappa():
    from tracemap.measure.corpus import auto_sector, band_of, cohen_kappa, EXCLUDE
    seeds = {"amazon.in": "ecommerce"}
    assert auto_sector("amazon.in", seeds) == ("ecommerce", "seed")
    assert auto_sector("jabalpur.nic.in", {}) == ("government", "suffix")
    assert auto_sector("aiimsbhopal.edu.in", {}) == ("education", "suffix")
    assert auto_sector("sbi.bank.in", {}) == ("banking", "suffix")
    assert auto_sector("gangahospital.com", {}) == ("health", "keyword")
    assert auto_sector("maha99og.shop", {}) == (None, "")          # keyword only in the ending
    assert auto_sector("rakbankonline.ae", {}) == (None, "")       # foreign ccTLD
    assert auto_sector("nimiquestionbank.in", {}) == (None, "")
    assert EXCLUDE.search("movierulz.com") and not EXCLUDE.search("hdfcbank.com")
    assert band_of(1000) == band_of(10000) == "top10k" and band_of(50000) == "top50k" and band_of(1000000) == "top1m"
    assert cohen_kappa(["a", "b", "a", "b"], ["a", "b", "a", "b"]) == 1.0
    assert abs(cohen_kappa(["a", "a", "b", "b"], ["a", "b", "a", "b"])) < 1e-9


def test_corpus_sampling_is_reproducible_and_stratified():
    from tracemap.measure.corpus import sample
    best = {f"site{i}hospital.com": (r, f"https://site{i}hospital.com")
            for i, r in enumerate([1000] * 5 + [50000] * 50 + [100000] * 50 + [500000] * 50)}
    rows1, info = sample(best, {}, per_sector=40)
    rows2, _ = sample(best, {}, per_sector=40)
    assert [r["domain"] for r in rows1] == [r["domain"] for r in rows2]
    by = info["sectors"]["health"]["by_band"]
    assert info["sectors"]["health"]["drawn"] == 40 and by["top10k"] == 5   # short band passes its quota on



def test_version_compare_and_ranges():
    from tracemap.security.libraries import affected, compare, _clean
    assert compare("1.12.4", "1.9.0") == 1 and compare("1.9.0b1", "1.9.0") == -1 and compare("3.5.0", "3.5.0") == 0
    assert compare("2.0.0-rc1", "2.0.0") == -1 and compare("1.10", "1.9.9") == 1
    assert affected("1.12.4", {"below": "3.5.0"}) and not affected("3.5.0", {"below": "3.5.0"})
    assert not affected("1.2", {"atOrAbove": "1.3", "below": "2.0"})
    assert _clean("1.7.2.min") == "1.7.2" and _clean("3.4.1-min") == "3.4.1"


def test_cvss3_and_required_literal():
    from tracemap.security.libraries import required_literal
    from tracemap.security.vulndb import cvss3_score, rating
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N") == 3.1
    assert rating(6.1) == "Medium" and rating(9.8) == "Critical"
    assert required_literal(r"/\*!? jQuery v(V)") == " jQuery v"
    assert required_literal("a|b") is None


def test_detect_library_from_banner_and_filename():
    from tracemap.security.libraries import REPO, detect, vulnerabilities
    if not REPO.exists():
        pytest.skip("run: python -m tracemap security fetch")
    d = detect("https://cdn.example/js/jquery-1.12.4.min.js", b"/*! jQuery v1.12.4 | (c) jQuery Foundation */")
    assert {(x.lib, x.version) for x in d} == {("jquery", "1.12.4")}
    assert any("CVE-2020-11022" in v["identifiers"].get("CVE", []) for v in vulnerabilities("jquery", "1.12.4"))
    assert not detect("https://cdn.example/app.js", b"console.log('hello')")


# ---- agreement with the official retire.js tool (each case was a real disagreement on the pilot)

def _libs(url, body):
    from tracemap.security.libraries import REPO, detect
    if not REPO.exists():
        pytest.skip("run: python -m tracemap security fetch")
    return {(x.lib, x.version) for x in detect(url, body)}


def test_detect_windows_line_endings():
    # irctc.co.in's jquery-ui.min.js: banners separated by \r\n; retire.js normalises line endings
    body = b"/*!\r\n * jQuery UI Autocomplete 1.13.1\r\n * http://jqueryui.com\r\n */\r\nvar x=1;"
    assert ("jquery-ui-autocomplete", "1.13.1") in _libs("https://x.in/app.js", body)


def test_detect_reads_beyond_three_megabytes():
    # uidai/netmeds/careers360 bundles are 3.2-3.9 MB with the banner near the end
    body = b"var pad='" + b"x" * 3_500_000 + b"';\n/*! jQuery v1.12.4 | (c) jQuery Foundation */"
    assert ("jquery", "1.12.4") in _libs("https://x.in/bundle.js", body)


def test_detect_every_copy_in_a_bundle():
    body = b"/*! jQuery v1.12.4 | (c) jQuery Foundation */ var a; /*! jQuery v3.7.1 | (c) OpenJS Foundation */"
    assert {("jquery", "1.12.4"), ("jquery", "3.7.1")} <= _libs("https://x.in/vendor.js", body)


def test_filename_rules_match_the_whole_name_and_skip_build_hashes():
    assert ("jquery", "3.7.1") in _libs("https://x.in/js/jquery-3.7.1.min.js", b"")
    assert not {v for l, v in _libs("https://x.in/js/old-jquery-3.7.1.min.js.bak.js", b"") if l == "jquery"}
    assert not _libs("https://x.in/js/jquery-3f2a91c0d1.js", b"")  # bundler hash, not a version


def test_variable_width_lookbehind_rule_is_kept():
    # lodash rule with (?<=[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}), which Python's re cannot compile
    from tracemap.security.libraries import REPO, load_repository
    if not REPO.exists():
        pytest.skip("run: python -m tracemap security fetch")
    lodash = next(s for s in load_repository() if s.lib == "lodash")
    assert any(r.after is not None for r in lodash.content)
    body = b'var VERSION="4.17.21",x;' + b"y" * 50 + b"__lodash_hash_undefined__"
    assert ("lodash", "4.17.21") in _libs("https://x.in/v.js", body)
    assert not {v for l, v in _libs("https://x.in/v.js", b'="4.17.21a"' + b"__lodash_hash_undefined__") if l == "lodash"}


def test_file_text_wins_over_file_name():
    # rbi.org.in serves jQuery 3.5.1 under the name jquery-1.7.2.min.js
    body = b"/*! jQuery v3.5.1 | (c) JS Foundation and other contributors | jquery.org/license */"
    assert _libs("https://m.rbi.org.in/js/libs/jquery-1.7.2.min.js", body) == {("jquery", "3.5.1")}
    from tracemap.security.libraries import detect
    as_retire = {(x.lib, x.version) for x in detect("https://m.rbi.org.in/js/libs/jquery-1.7.2.min.js", body, name_first=True)}
    assert as_retire == {("jquery", "1.7.2")}  # what the retire.js command-line tool reports
    assert _libs("https://x.in/jquery-1.12.4.min.js", b"var x;") == {("jquery", "1.12.4")}  # no text: the name is used
