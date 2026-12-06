"""Comparison with the official retire.js tool (tracemap/security/validate_retire.py), on fake retire output."""

import json
from pathlib import Path

import pytest

from tracemap.contracts import CrawlRecord, PageVisit, Script, Visit
from tracemap.security.libraries import REPO
from tracemap.security.validate_retire import _dedupe, _kappa, agreement, export, markdown, ours, parse_retire
from tracemap.storage import Store

pytestmark = pytest.mark.skipif(not Path(REPO).exists(), reason="run: python -m tracemap security fetch")

JQ = b"/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\nwindow.jQuery = 1;"
BS = b"/*!\n  * Bootstrap v5.3.3 (https://getbootstrap.com/)\n  */\nwindow.bootstrap = {};"
PLAIN = b"console.log('nothing to see');"


def _store(tmp_path):
    store = Store(tmp_path / "store")

    def scan(sid, site, files):
        scripts = [Script(url=u, sha256=store.put_blob(b), size=len(b), inline=u.startswith("inline:")) for u, b in files]
        rec = CrawlRecord(crawl_id=sid, input_url=f"https://www.{site}/", site=site, started_at=0,
                          visits=[Visit(profile="A", started_at=0, pages=[PageVisit(index=0, url=f"https://www.{site}/")], scripts=scripts)])
        store.save_doc(sid, "crawl", rec)

    scan("s1", "a.in", [("https://www.a.in/js/jquery.min.js", JQ), ("inline:https://www.a.in/#0", PLAIN),
                        ("https://cdn.x.com/bootstrap.min.js?v=1", BS), ("https://cdn.x.com/dup.js", JQ)])  # dup body: once
    scan("s2", "b.in", [("https://www.b.in/app.js", PLAIN)])
    return store


def test_export_writes_each_body_once_with_readable_names(tmp_path):
    out = tmp_path / "out"
    m = export([("a.in", "s1"), ("b.in", "s2"), ("c.in", "missing")], _store(tmp_path), out)
    assert sorted(m) == ["a.in/0000_jquery.min.js", "a.in/0001_inline.js", "a.in/0002_bootstrap.min.js", "b.in/0000_app.js"]
    assert (out / "a.in/0000_jquery.min.js").read_bytes() == JQ
    assert json.loads((out / "manifest.json").read_text())["a.in/0002_bootstrap.min.js"]["url"] == "https://cdn.x.com/bootstrap.min.js?v=1"
    assert not (out / "c.in").exists()


def _retire_doc(out, results):
    root = str(out.resolve())
    return {"version": "6.1.2", "data": [{"file": root + chr(92) + rel.replace('/', chr(92)), "results": r} for rel, r in results.items()]}


def test_parse_retire_handles_windows_paths_and_min_suffix(tmp_path):
    out = tmp_path / "out"
    doc = _retire_doc(out, {"a.in/0000_jquery.min.js": [{"component": "jquery", "version": "1.12.4.min", "detection": "filename"}]})
    assert parse_retire(doc, out) == {"a.in/0000_jquery.min.js": {("jquery", "1.12.4")}}
    assert parse_retire(doc["data"], out) == parse_retire(doc, out)  # bare list form


def test_full_agreement(tmp_path):
    out = tmp_path / "out"
    m = export([("a.in", "s1"), ("b.in", "s2")], _store(tmp_path), out)
    mine = ours(m, out)
    assert set(mine["a.in/0000_jquery.min.js"]) == {("jquery", "1.12.4")}
    assert set(mine["a.in/0002_bootstrap.min.js"]) == {("bootstrap", "5.3.3")}
    theirs = {rel: set(found) for rel, found in mine.items() if found}
    a = agreement(m, mine, theirs)
    assert a["files_identical"] == 4 and a["detections"]["only_tracemap"] == a["detections"]["only_retire"] == 0
    assert a["verdict"] == {"both_vulnerable": 1, "only_tracemap": 0, "only_retire": 0, "neither": 1, "cohen_kappa": 1.0}
    assert a["disagreements"] == []


def test_disagreements_are_listed_with_how_tracemap_found_it(tmp_path):
    out = tmp_path / "out"
    m = export([("a.in", "s1"), ("b.in", "s2")], _store(tmp_path), out)
    mine = ours(m, out)
    theirs = {"a.in/0002_bootstrap.min.js": {("bootstrap", "5.3.3")}, "b.in/0000_app.js": {("jquery", "3.7.1")}}
    a = agreement(m, mine, theirs)
    assert a["detections"] == {"both": 1, "only_tracemap": 1, "only_retire": 1, "precision_vs_retire": 0.5, "recall_vs_retire": 0.5}
    rows = {r["site"]: r for r in a["site_rows"]}
    assert rows["a.in"]["vuln_tracemap"] and not rows["a.in"]["vuln_retire"]
    assert rows["b.in"]["only_retire"] == ["jquery 3.7.1"]
    jq = next(d for d in a["disagreements"] if d["file"] == "a.in/0000_jquery.min.js")
    assert jq["only_tracemap"][0].startswith("jquery 1.12.4 (") and jq["only_retire"] == []
    assert "Cohen's kappa" in markdown(a)


def test_dedupe_and_kappa():
    assert _dedupe({("swiper", "11"), ("swiper", "11.2.10"), ("jquery", "1.1")}) == {("swiper", "11.2.10"), ("jquery", "1.1")}
    assert _kappa([True, False, True, False], [True, False, False, False]) == 0.5
    assert _kappa([], []) is None
