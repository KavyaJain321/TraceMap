"""Parallel study runner: scheduling, resume, retries, crash recovery, progress (fake scans, threads).

The real-process path (one browser per worker) is covered by the browser test at the end."""

import csv
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures.process import BrokenProcessPool

import pytest

from tracemap.measure import pilot
from tracemap.measure.pilot import FIELDS, interleave, read_rows, run_parallel

SITES = [{"url": f"https://s{i}.in/", "sector": sec, "name": f"S{i}"} for i, sec in enumerate("aaabbbcc")]


def fake_scan(fail: set[str] = frozenset(), slow: float = 0.0, seen: list | None = None, lock=threading.Lock(), live=[0], peak=[0]):
    def scan(site, mode, leak, delay, data_dir):
        with lock:
            live[0] += 1
            peak[0] = max(peak[0], live[0])
            if seen is not None:
                seen.append(site["url"])
        time.sleep(slow)
        with lock:
            live[0] -= 1
        if site["url"] in fail:
            raise RuntimeError("browser exploded")
        return {"url": site["url"], "sector": site["sector"], "name": site["name"], "scan_id": "id-" + site["url"][8:10],
                "status": "done", "blocked": False, "trackers": 3, "seconds": 2.0, "mode-ignored": mode}
    scan.peak = peak
    return scan


def _run(tmp_path, sites=SITES, workers=3, **kw):
    return run_parallel(sites, tmp_path, "full", False, 0.0, workers, data_dir=tmp_path,
                        executor_factory=lambda n: ThreadPoolExecutor(n), log=lambda m: None, **kw)


def test_interleave_round_robin_keeps_sector_order():
    order = [s["url"] for s in interleave(SITES)]
    assert order == ["https://s0.in/", "https://s3.in/", "https://s6.in/", "https://s1.in/", "https://s4.in/",
                     "https://s7.in/", "https://s2.in/", "https://s5.in/"]
    assert interleave([]) == []


def test_all_sites_scanned_once_with_at_most_n_at_a_time(tmp_path):
    fn = fake_scan(slow=0.05)
    fn.peak[0] = 0
    rows = _run(tmp_path, scan_fn=fn, workers=3)
    assert sorted(r["url"] for r in rows) == sorted(s["url"] for s in SITES)
    assert fn.peak[0] == 3  # never more than `workers` at once
    with open(tmp_path / "results.csv", encoding="utf-8") as f:
        assert next(csv.reader(f)) == FIELDS
    p = json.loads((tmp_path / "progress.json").read_text())
    assert p["done"] == 8 and p["total"] == 8 and p["note"] == "finished" and p["seconds_per_site"] == 2.0


def test_failures_become_error_rows_and_retry_replaces_them(tmp_path):
    rows = _run(tmp_path, scan_fn=fake_scan(fail={"https://s1.in/", "https://s4.in/"}))
    bad = {r["url"]: r for r in rows if r["status"] == "error"}
    assert set(bad) == {"https://s1.in/", "https://s4.in/"} and "browser exploded" in bad["https://s1.in/"]["error"]
    # resume without --retry-errors: nothing to do
    seen = []
    _run(tmp_path, scan_fn=fake_scan(seen=seen))
    assert seen == []
    # with --retry-errors only the two failed sites run again, and their new rows replace the old ones
    seen = []
    rows = _run(tmp_path, scan_fn=fake_scan(seen=seen), retry_errors=True)
    assert sorted(seen) == ["https://s1.in/", "https://s4.in/"]
    assert len(rows) == 8 and all(r["status"] == "done" for r in rows)
    with open(tmp_path / "results.csv", encoding="utf-8") as f:
        assert len(list(csv.DictReader(f))) == 8  # rewritten without the old error rows


def test_resume_skips_finished_sites(tmp_path):
    _run(tmp_path, sites=SITES[:3], scan_fn=fake_scan())
    seen = []
    rows = _run(tmp_path, scan_fn=fake_scan(seen=seen))
    assert sorted(seen) == sorted(s["url"] for s in SITES[3:]) and len(rows) == 8


def test_crashed_pool_is_restarted_and_sites_requeued(tmp_path):
    pools = []

    class CrashOnce(ThreadPoolExecutor):
        def submit(self, fn, *a, **kw):
            if len(pools) == 1 and a[0]["url"] == "https://s2.in/":
                fut = super().submit(lambda: (_ for _ in ()).throw(BrokenProcessPool("killed")))
                return fut
            return super().submit(fn, *a, **kw)

    def factory(n):
        pools.append(CrashOnce(n))
        return pools[-1]

    rows = run_parallel(SITES, tmp_path, "full", False, 0.0, 2, data_dir=tmp_path, executor_factory=factory,
                        scan_fn=fake_scan(), log=lambda m: None)
    assert len(pools) == 2  # one restart
    by = {r["url"]: r for r in rows}
    assert by["https://s2.in/"]["status"] == "error" and by["https://s2.in/"]["error"] == "worker process crashed"
    assert sum(r["status"] == "done" for r in rows) == 7


def test_read_rows_newest_wins(tmp_path):
    path = tmp_path / "results.csv"
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, restval="")
        w.writeheader()
        w.writerow({"url": "u1", "status": "error"})
        w.writerow({"url": "u2", "status": "done"})
        w.writerow({"url": "u1", "status": "done"})
    assert [(r["url"], r["status"]) for r in read_rows(path)] == [("u1", "done"), ("u2", "done")]
    assert read_rows(tmp_path / "missing.csv") == []


@pytest.mark.browser
def test_real_worker_processes_on_the_testbed(tmp_path):
    """Two real worker processes, each with its own browser, scanning two testbed sites at once."""
    from testbed.server import TestbedServer
    with TestbedServer(8767) as tb:
        sites = [{"url": tb.url("shop"), "sector": "ecommerce", "name": "shop"},
                 {"url": tb.url("clean"), "sector": "government", "name": "clean"}]
        t0 = time.time()
        rows = run_parallel(sites, tmp_path, "quick", False, 0.0, 2, data_dir=tmp_path, log=lambda m: None)
        wall = time.time() - t0
    by = {r["name"]: r for r in rows}
    assert by["shop"]["status"] == "done" and by["clean"]["status"] == "done", rows
    assert int(by["shop"]["trackers"]) > 0 and int(by["clean"]["trackers"]) == 0
    assert wall < float(by["shop"]["seconds"]) + float(by["clean"]["seconds"])  # they ran at the same time
    assert len(list((tmp_path / "scans").iterdir())) == 2


def test_stability_subset_is_balanced_and_reproducible():
    from collections import Counter

    from tracemap.measure.corpus import stability_subset
    rows = [{"url": f"https://{sec}{i}.in/", "sector": sec, "band": f"b{i % 4}"}
            for sec in ("government", "banking", "health", "ecommerce", "edtech") for i in range(60)]
    rows += [{"url": f"https://extra{i}.in/", "sector": "health", "band": "b0"} for i in range(40)]  # lopsided bands
    a = stability_subset(rows, 200)
    assert a == stability_subset(list(reversed(rows)), 200)  # same seed, same sites, whatever the input order
    assert len(a) == 200 and len({r["url"] for r in a}) == 200
    assert set(Counter(r["sector"] for r in a).values()) == {40}
    assert set(Counter(r["band"] for r in a if r["sector"] == "banking").values()) == {10}
    assert stability_subset(rows[:6], 200) == stability_subset(rows[:6], 200) and len(stability_subset(rows[:6], 200)) == 6
