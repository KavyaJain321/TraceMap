"""ID-edge candidates, the hand-labelling sheets, coder agreement and the edge-confidence model.

All records are synthetic. The identifier values are made-up strings standing for the crawler's
throwaway browser profiles, as in real scans: no real person's data.
"""

from __future__ import annotations

import csv
import json
import math
import random

import pytest

from tracemap.collusion.candidates import EdgeCandidate, candidates, features
from tracemap.collusion.edge_model import (EdgeModel, auc, brier, cross_validate, fit, grouped_folds, load_model,
                                           log_loss, reliability)
from tracemap.collusion.graph import build_graph
from tracemap.collusion.ids import find_ids
from tracemap.contracts import CrawlRecord, DetectedParty, PageVisit, Request, Visit
from tracemap.measure import edge_labels as el

SITE = "https://www.shop.in/"
UID_A, UID_B = "Zx81QpL4mN2vR7tY", "Kq93LmP0xW5sJ2bN"  # per-user ID of user A / user B
APPKEY = "AppKey9X7mQ2wE"  # the same for every user (a site key)
NONCE_A, NONCE_A2, NONCE_B = "S3ssN0nce8AbQ", "Hy7Tr4Ze1Wq9P", "Mn2Bv6Cx0Lk3J"  # new on every visit

PARTIES = [DetectedParty(domain="shop.in", first_party=True),
           DetectedParty(domain="adnet.com", owner="AdNet", category="ad", is_tracker=True),
           DetectedParty(domain="adnet-cdn.net", owner="AdNet", category="functional"),
           DetectedParty(domain="broker.net", owner="Broker", category="ad", is_tracker=True)]


def _visit(profile: str, uid: str, nonce: str, pages: int = 2) -> Visit:
    reqs, n = [], 0

    def r(url: str, page: int = 0):
        nonlocal n
        n += 1
        reqs.append(Request(request_id=f"{profile}{n}", url=url, page_index=page))
    for p in range(pages):
        r(f"https://px.adnet.com/sync?uid={uid}", p)
        r(f"https://cm.broker.net/match?partner_uid={uid}", p)
    r(f"https://px.adnet.com/load?key={APPKEY}")
    r(f"https://static.adnet-cdn.net/sdk.js?api_key={APPKEY}")
    r(f"https://px.adnet.com/e?sess={nonce}")
    r(f"https://cm.broker.net/e?sid={nonce}")
    return Visit(profile=profile, started_at=0, requests=reqs,
                 pages=[PageVisit(index=i, url=SITE, final_url=SITE, http_status=200) for i in range(pages)])


def _record(full: bool = True) -> CrawlRecord:
    visits = [_visit("A", UID_A, NONCE_A)]
    if full:
        visits += [_visit("B", UID_B, NONCE_B), _visit("A2", UID_A, NONCE_A2)]
    return CrawlRecord(crawl_id="t", input_url=SITE, site="shop.in", started_at=0, visits=visits)


def _by(cands, value, a, b):
    return next(c for c in cands if c.value == value and (c.a, c.b) == (a, b))


# ------------------------------------------------------------------------------------ candidates

def test_find_ids_hides_rejected_values_unless_asked():
    rec = _record()
    assert {v.value: v.status for v in find_ids(rec)} == {UID_A: "confirmed"}
    got = {v.value: v.status for v in find_ids(rec, keep_rejected=True)}
    assert got[UID_A] == "confirmed"
    assert got[APPKEY] == "rejected_same_for_b"
    assert got[NONCE_A] == "rejected_not_stable"


def test_candidates_carry_status_owner_and_heuristic_confidence():
    cands = candidates(_record(), PARTIES, "scan1")
    uid = _by(cands, UID_A, "adnet.com", "broker.net")
    assert uid.status == "confirmed" and uid.pages == 2
    assert uid.heuristic_confidence == pytest.approx(0.9)  # 0.8 + 0.1 for several pages, as in the graph
    assert uid.owner_a == "AdNet" and uid.owner_b == "Broker" and not uid.same_entity
    assert uid.channels == ["url_param"] and uid.scan_id == "scan1"
    assert any("cm.broker.net/match" in u for u in uid.example_urls)
    key = _by(cands, APPKEY, "adnet-cdn.net", "adnet.com")
    assert key.status == "rejected_same_for_b" and key.heuristic_confidence == 0 and key.same_entity
    nonce = _by(cands, NONCE_A, "adnet.com", "broker.net")
    assert nonce.status == "rejected_not_stable"


def test_candidate_ids_are_stable_and_unique():
    a, b = candidates(_record(), PARTIES), candidates(_record(), PARTIES)
    assert [c.candidate_id for c in a] == [c.candidate_id for c in b]
    assert len({c.candidate_id for c in a}) == len(a)


def test_single_profile_scan_gives_single_profile_candidates():
    cands = candidates(_record(full=False), PARTIES)
    assert cands and {c.status for c in cands} == {"single_profile"}
    assert _by(cands, UID_A, "adnet.com", "broker.net").heuristic_confidence == pytest.approx(0.4)


def test_features():
    cands = candidates(_record(), PARTIES)
    f = features(_by(cands, UID_A, "adnet.com", "broker.net"))
    assert f["ab_confirmed"] == 1 and f["ab_rejected"] == 0 and f["ch_url"] == 1 and f["ch_stored"] == 0
    assert f["key_userish"] == 1 and f["multi_page"] == 1 and f["tracker_party"] == 1 and f["same_entity"] == 0
    assert f["log_holders"] == pytest.approx(math.log(2)) and f["entropy"] > 3
    k = features(_by(cands, APPKEY, "adnet-cdn.net", "adnet.com"))
    assert k["ab_rejected"] == 1 and k["ab_same_for_b"] == 1 and k["key_contentish"] == 1 and k["same_entity"] == 1
    n = features(_by(cands, NONCE_A, "adnet.com", "broker.net"))
    assert n["key_sessionish"] == 1 and n["ab_same_for_b"] == 0
    assert set(f) == set(k) == set(n)  # same feature names for every candidate


# ------------------------------------------------------------------------------------ sampling + sheets

def _fake(i: int, status: str, channel: str, site: str, value: str | None = None) -> EdgeCandidate:
    return EdgeCandidate(candidate_id=f"c{i:04d}", site=site, scan_id="s", a="a.com", b=f"b{i}.com",
                         value=value or f"Val{i:05d}xQ", status=status, slots_a=["a.com|q:uid"], slots_b=[f"b{i}.com|q:uid"],
                         channels=[channel], pages=1, holders=2, example_urls=[], heuristic_confidence=0.8)


def _pool() -> list[EdgeCandidate]:
    rng = random.Random(1)
    statuses = ["confirmed"] * 50 + ["unconfirmed"] * 8 + ["single_profile"] * 30 + ["rejected_same_for_b"] * 200
    return [_fake(i, s, rng.choice(["url_param", "cookie_jar"]), f"site{rng.randrange(12)}.in") for i, s in enumerate(statuses)]


def test_allocate_gives_unused_share_to_other_strata():
    al =el.allocate({"a": 5, "b": 100, "c": 100}, 60)
    assert al["a"] == 5 and sum(al.values()) == 60 and abs(al["b"] - al["c"]) <= 1
    assert el.allocate({"a": 3, "b": 4}, 100) == {"a": 3, "b": 4}  # fewer candidates than asked: take all


def test_sample_is_stratified_reproducible_and_weighted():
    pool = _pool()
    s1, s2 = el.sample(pool, n=60, seed=7), el.sample(pool, n=60, seed=7)
    assert [p["candidate"].candidate_id for p in s1] == [p["candidate"].candidate_id for p in s2]
    assert [p["candidate"].candidate_id for p in el.sample(pool, n=60, seed=8)] != [p["candidate"].candidate_id for p in s1]
    assert len(s1) == 60 and len({p["candidate"].candidate_id for p in s1}) == 60
    strata = {p["stratum"] for p in s1}
    assert {s.split("/")[0] for s in strata} == {"confirmed", "unconfirmed", "single_profile", "rejected"}
    # weight = candidates in the stratum / sampled from it
    for s in strata:
        pop = sum(el.stratum(c) == s for c in pool)
        got = [p for p in s1 if p["stratum"] == s]
        assert got[0]["weight"] == pytest.approx(pop / len(got), abs=1e-3)


def test_sample_caps_pairs_per_value_and_spreads_sites():
    many = [_fake(i, "confirmed", "url_param", "busy.in", value="SameVal99xQ") for i in range(30)]
    many += [_fake(100 + i, "confirmed", "url_param", f"s{i}.in") for i in range(10)]
    got = el.sample(many, n=20, per_value=2)
    assert sum(p["candidate"].value == "SameVal99xQ" for p in got) == 2
    assert len({p["candidate"].site for p in got}) == 11


def test_sheets_hide_tracemaps_verdict(tmp_path):
    picked = el.sample(candidates(_record(), PARTIES), n=50)
    el.write_sheets(picked, tmp_path)
    rows = {}
    for i in (1, 2):
        with (tmp_path / f"sheet_coder{i}.csv").open(encoding="utf-8-sig") as f:
            r = csv.DictReader(f)
            assert r.fieldnames == el.SHEET_COLS
            rows[i] = list(r)
    assert not {"status", "confidence", "heuristic_confidence", "stratum"} & set(rows[1][0])
    assert sorted(r["candidate_id"] for r in rows[1]) == sorted(r["candidate_id"] for r in rows[2])
    uid = next(r for r in rows[1] if r["value"] == UID_A and r["party_b"] == "broker.net")
    assert uid["where_at_a"] == "URL parameter uid" and uid["where_at_b"] == "URL parameter partner_uid"
    assert uid["how_sent"] == "in a URL parameter" and uid["label"] == ""
    hidden = [json.loads(x) for x in (tmp_path / "edge_candidates.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(hidden) == len(rows[1]) and all("features" in h and "status" in h and "weight" in h for h in hidden)


# ------------------------------------------------------------------------------------ agreement

def _write_sheet(path, labels: dict[str, tuple[str, str]]):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, el.SHEET_COLS)
        w.writeheader()
        for cid, (lab, why) in labels.items():
            w.writerow({**{c: "" for c in el.SHEET_COLS}, "candidate_id": cid, "label": lab, "reason": why})


def test_agree_kappa_adjudication_and_final_labels(tmp_path):
    c1 = {"a": ("yes", ""), "b": ("yes", ""), "c": ("no", "site_key"), "d": ("no", ""), "e": ("Y", ""), "f": ("unsure", "")}
    c2 = {"a": ("yes", ""), "b": ("no", "session"), "c": ("no", ""), "d": ("no", ""), "e": ("yes", ""), "f": ("no", "")}
    _write_sheet(tmp_path / "sheet_coder1.csv", c1)
    _write_sheet(tmp_path / "sheet_coder2.csv", c2)
    ag = el.agree(tmp_path)
    assert ag["labelled_by_both"] == 6 and ag["agree"] == 4 and ag["yes_no_pairs"] == 5
    # yes/no only: po = 4/5, pe = (3*1... ) computed by hand: coder1 yes 3 no 2, coder2 yes 2 no 3
    assert ag["kappa_yes_no"] == pytest.approx(round((0.8 - (3 * 2 + 2 * 3) / 25) / (1 - (3 * 2 + 2 * 3) / 25), 3))
    with (tmp_path / "adjudication.csv").open(encoding="utf-8-sig") as f:
        disputes = list(csv.DictReader(f))
    assert sorted(d["candidate_id"] for d in disputes) == ["b", "f"] and disputes[0]["coder2_reason"] in ("session", "")
    final = dict(csv.reader((tmp_path / "labels_final.csv").open(encoding="utf-8")))
    assert final == {"candidate_id": "label", "a": "yes", "c": "no", "d": "no", "e": "yes"}
    # the coders settle the two disputes; running agree again keeps the decisions
    for d in disputes:
        d["final_label"] = "yes" if d["candidate_id"] == "b" else "unsure"
    with (tmp_path / "adjudication.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, list(disputes[0]))
        w.writeheader()
        w.writerows(disputes)
    ag = el.agree(tmp_path)
    assert ag["open_disputes"] == 0
    final = dict(csv.reader((tmp_path / "labels_final.csv").open(encoding="utf-8")))
    assert final["b"] == "yes" and final["f"] == "unsure"


# ------------------------------------------------------------------------------------ model + metrics

def test_metrics():
    assert auc([0.9, 0.8, 0.2, 0.1], [1, 1, 0, 0]) == 1.0
    assert auc([0.1, 0.2, 0.8, 0.9], [1, 1, 0, 0]) == 0.0
    assert auc([0.5, 0.5], [1, 0]) == 0.5 and auc([0.5], [1]) is None
    assert brier([1.0, 0.0, 0.5], [1, 0, 1]) == pytest.approx(0.25 / 3)
    assert log_loss([0.5, 0.5], [1, 0]) == pytest.approx(math.log(2))
    rel = reliability([0.05, 0.15, 0.95, 1.0], [0, 0, 1, 1])
    assert [r["bin"] for r in rel] == ["0.0-0.1", "0.1-0.2", "0.9-1.0"] and rel[-1]["n"] == 2


def _synthetic(n: int = 400, seed: int = 3):
    """Labels drawn from a known logistic model: real IDs are mostly 'confirmed' and user-ish keys."""
    rng = random.Random(seed)
    rows, y, groups = [], [], []
    for i in range(n):
        f = {"ab_confirmed": float(rng.random() < 0.5), "key_userish": float(rng.random() < 0.4),
             "key_sessionish": float(rng.random() < 0.3), "entropy": rng.uniform(2.5, 4.5)}
        z = -1.0 + 2.5 * f["ab_confirmed"] + 1.5 * f["key_userish"] - 2.0 * f["key_sessionish"] + 0.5 * (f["entropy"] - 3.5)
        rows.append(f)
        y.append(int(rng.random() < 1 / (1 + math.exp(-z))))
        groups.append(f"site{i % 25}")
    return rows, y, groups


def test_fit_recovers_signs_and_is_calibrated_in_sample():
    rows, y, _ = _synthetic()
    m = fit(rows, y, l2=0.1)
    w = dict(zip(m.names, m.weights))
    assert w["ab_confirmed"] > 1.5 and w["key_userish"] > 0.7 and w["key_sessionish"] < -1.0
    p = [m.proba(r) for r in rows]
    assert sum(p) / len(p) == pytest.approx(sum(y) / len(y), abs=0.01)  # logistic regression matches the base rate
    assert brier(p, y) < brier([sum(y) / len(y)] * len(y), y)
    again = EdgeModel.from_json(json.loads(json.dumps(m.to_json())))
    assert again.proba(rows[0]) == pytest.approx(m.proba(rows[0]))


def test_stronger_l2_shrinks_weights():
    rows, y, _ = _synthetic()
    small = sum(abs(w) for w in fit(rows, y, l2=0.01).weights)
    big = sum(abs(w) for w in fit(rows, y, l2=100).weights)
    assert big < small / 3


def test_grouped_folds_keep_each_site_in_one_fold():
    groups = [f"s{i % 13}" for i in range(200)]
    folds = grouped_folds(groups, k=5)
    assert sorted(i for f in folds for i in f) == list(range(200))
    for f in folds:
        others = {groups[i] for g in folds if g is not f for i in g}
        assert not {groups[i] for i in f} & others


def test_cross_validation_beats_a_flat_baseline():
    rows, y, groups = _synthetic()
    cv = cross_validate(rows, y, groups, baseline=[0.5] * len(y), k=5, l2=1.0)
    assert cv["model"]["brier"] < cv["baseline_heuristic"]["brier"]
    assert cv["model"]["auc"] > 0.75 and cv["baseline_heuristic"]["auc"] == 0.5
    assert len(cv["predictions"]) == len(y) and cv["sites"] == 25


def test_train_end_to_end_and_graph_uses_the_model(tmp_path, monkeypatch):
    cands = candidates(_record(), PARTIES)
    # pretend 40 sites: copies of the testbed candidates with labels that follow the A/B/A2 result
    picked = []
    for s in range(40):
        for c in cands:
            picked.append({"candidate": c.model_copy(update={"candidate_id": f"{c.candidate_id}{s}", "site": f"s{s}.in"}),
                           "stratum": el.stratum(c), "weight": 1.0})
    el.write_sheets(picked, tmp_path)
    with (tmp_path / "labels_final.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["candidate_id", "label"])
        rng = random.Random(5)
        for p in picked:
            c = p["candidate"]
            real = c.status == "confirmed"
            w.writerow([c.candidate_id, "yes" if real != (rng.random() < 0.1) else "no"])  # 10% label noise
    model_path = tmp_path / "edge_model.json"
    cv = el.train(tmp_path, model_path=model_path)
    assert cv["model"]["brier"] < 0.15 and cv["model"]["auc"] > 0.7  # 10% label noise caps AUC near 0.8
    assert cv["coefficients"][0]["feature"] and "brier" in cv["baseline_heuristic"]
    assert (tmp_path / "reliability.svg").read_text(encoding="utf-8").startswith("<svg")
    assert "Logistic regression" in (tmp_path / "edge_model_report.md").read_text(encoding="utf-8")
    model = load_model(model_path)
    assert model is not None and model.meta["trained_on"] == len(picked)

    rule = build_graph(_record(), PARTIES)  # TRACEMAP_EDGE_MODEL=0 in conftest
    e = next(x for x in rule.edges if x.kind == "shared_id")
    assert e.confidence_source == "rule" and e.confidence == pytest.approx(0.9)
    learned = build_graph(_record(), PARTIES, model=model)
    e2 = next(x for x in learned.edges if x.kind == "shared_id" and (x.a, x.b) == (e.a, e.b))
    assert e2.confidence_source == "model" and 0.5 < e2.confidence < 1
    monkeypatch.setenv("TRACEMAP_EDGE_MODEL", str(model_path))
    auto = build_graph(_record(), PARTIES)
    assert {x.confidence_source for x in auto.edges if x.kind == "shared_id"} == {"model"}


def test_train_needs_both_labels(tmp_path):
    el.write_sheets(el.sample(candidates(_record(), PARTIES), n=10), tmp_path)
    ids = [json.loads(x)["candidate_id"] for x in (tmp_path / "edge_candidates.jsonl").read_text(encoding="utf-8").splitlines()]
    (tmp_path / "labels_final.csv").write_text("candidate_id,label\n" + "".join(f"{i},yes\n" for i in ids), encoding="utf-8")
    with pytest.raises(ValueError):
        el.train(tmp_path, model_path=tmp_path / "m.json")
