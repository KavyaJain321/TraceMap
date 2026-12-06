"""Validation of the library check against the official retire.js tool (reference implementation).

    python -m tracemap security export   --run var/pilot/pilot_50   # saved scripts -> one folder per site
    retire --path <folder> --jsrepo data/raw/retire/jsrepository-v4.json --outputformat json --outputpath retire.json
    python -m tracemap security validate --run var/pilot/pilot_50 --retire-json retire.json

Both tools get exactly the same files (the script bodies saved during the scans: no website is
visited again) and the same signature file, so differences come from the implementations only.
Each file keeps the last part of its address as its name (in a numbered folder), so retire.js's file-name rules can work;
TraceMap also reads the full address (its "uri" rules), which retire.js cannot see from a file.

Agreement is reported per file and per site, with retire.js as the reference, plus Cohen's kappa
on the site-level verdict "loads at least one library version with a published CVE/advisory".
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

from ..config import REPO_ROOT
from ..contracts import CrawlRecord
from ..util.domains import etld1
from .libraries import REPO, _clean, detect, load_repository, vulnerabilities

OUT_ROOT = REPO_ROOT / "data" / "raw" / "retire_validation"
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")

Pair = tuple[str, str]  # (library, version)


def _folder(i: int) -> str:
    """0 -> "aaa", 1 -> "aab": letters only, because retire.js reads digits in a path as a version
    (its select2 rule turned "f0106/select2.js" into select2 0106)."""
    out = ""
    for _ in range(3):
        i, r = divmod(i, 26)
        out = chr(97 + r) + out
    return out


def _name(i: int, url: str, inline: bool) -> str:
    """<letters>/<original file name>: retire.js matches file names whole, so the name must stay as served."""
    if inline:
        return f"{_folder(i)}/inline.js"
    base = urlsplit(url).path.rsplit("/", 1)[-1] or "index.js"
    base = _SAFE.sub("_", base)[:80]
    if not base.endswith(".js"):
        base += ".js"  # retire.js only reads .js files
    return f"{_folder(i)}/{base}"


def export(sites: list[tuple[str, str]], store, out: Path) -> dict:
    """sites: [(site, scan_id)]. Writes out/<site>/<file> and out/manifest.json; returns the manifest."""
    out.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, dict] = {}
    for site, scan_id in sites:
        rec = store.load_doc(scan_id, "crawl", CrawlRecord)
        if rec is None:
            continue
        folder = out / _SAFE.sub("_", site)
        seen: set[str] = set()
        i = 0
        for v in rec.visits:
            for s in v.scripts:
                if s.sha256 in seen:
                    continue
                body = store.get_blob(s.sha256)
                if body is None:
                    continue
                seen.add(s.sha256)
                rel = f"{folder.name}/{_name(i, s.url, s.inline)}"
                (out / rel).parent.mkdir(parents=True, exist_ok=True)
                (out / rel).write_bytes(body)
                manifest[rel] = {"site": site, "scan_id": scan_id, "url": s.url, "sha256": s.sha256, "inline": s.inline}
                i += 1
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return manifest


def _dedupe(pairs: set[Pair]) -> set[Pair]:
    """Drop a short version when a longer one of the same library starts with it ('11' vs '11.2.10')."""
    return {(lib, v) for lib, v in pairs
            if not any(l2 == lib and v2 != v and v2.startswith(v + ".") for l2, v2 in pairs)}


def ours(manifest: dict, out: Path, repo=None, mode: str = "product") -> dict[str, dict[Pair, str]]:
    """relpath -> {(lib, version): how TraceMap found it}.

    mode "product": as in a scan (the real address the browser used + the file text, combined).
    mode "retire":  as the retire.js command-line tool works (the local file path; file text only
                    if the name/path matched nothing), to test that the rules were ported correctly.
    """
    repo = load_repository() if repo is None else repo
    res: dict[str, dict[Pair, str]] = {}
    for rel, m in manifest.items():
        found: dict[Pair, str] = {}
        where = m["url"] if mode == "product" else str((out / rel).resolve()).replace("\\", "/")
        for d in detect(where, (out / rel).read_bytes(), repo, name_first=(mode == "retire")):
            found.setdefault((d.lib, d.version), d.how)
        keep = _dedupe(set(found))
        res[rel] = {p: h for p, h in found.items() if p in keep}
    return res


def parse_retire(doc, out: Path) -> dict[str, set[Pair]]:
    """retire.js JSON output -> relpath -> {(component, version)}. Accepts the v4+ {"data": [...]} form or a bare list."""
    items = doc.get("data", []) if isinstance(doc, dict) else doc
    root = str(out.resolve()).replace("\\", "/").rstrip("/") + "/"
    res: dict[str, set[Pair]] = defaultdict(set)
    for it in items:
        f = str(it.get("file", "")).replace("\\", "/")
        rel = f[len(root):] if f.startswith(root) else f.split("/retire_validation/", 1)[-1].split("/", 1)[-1] if "/retire_validation/" in f else f
        for r in it.get("results", []):
            if r.get("component") and r.get("version"):
                res[rel].add((r["component"], _clean(str(r["version"]))))
    return {k: _dedupe(v) for k, v in res.items()}


def _has_advisory(pairs, repo) -> bool:
    for lib, ver in pairs:
        for v in vulnerabilities(lib, ver, repo):
            ids = v.get("identifiers", {})
            if ids.get("CVE") or ids.get("githubID"):
                return True
    return False


def _kappa(a: list[bool], b: list[bool]) -> float | None:
    n = len(a)
    if n == 0:
        return None
    po = sum(x == y for x, y in zip(a, b)) / n
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return 1.0 if pe == 1 else round((po - pe) / (1 - pe), 3)


def agreement(manifest: dict, mine: dict[str, dict[Pair, str]], theirs: dict[str, set[Pair]], repo=None) -> dict:
    repo = load_repository() if repo is None else repo
    tp = fp = fn = 0
    files_agree = 0
    disagreements = []
    site_ours: dict[str, set[Pair]] = defaultdict(set)
    site_theirs: dict[str, set[Pair]] = defaultdict(set)
    for rel, m in manifest.items():
        a, b = set(mine.get(rel, {})), theirs.get(rel, set())
        site_ours[m["site"]] |= a
        site_theirs[m["site"]] |= b
        tp += len(a & b)
        fp += len(a - b)
        fn += len(b - a)
        files_agree += a == b
        if a != b:
            disagreements.append({"file": rel, "url": m["url"][:200],
                                  "only_tracemap": sorted(f"{l} {v} ({mine[rel][(l, v)]})" for l, v in a - b),
                                  "only_retire": sorted(f"{l} {v}" for l, v in b - a)})
    sites = sorted(set(site_ours) | set(site_theirs) | {m["site"] for m in manifest.values()})
    site_rows = []
    for s in sites:
        a, b = _dedupe(site_ours[s]), _dedupe(site_theirs[s])
        site_rows.append({"site": s, "same": a == b, "vuln_tracemap": _has_advisory(a, repo), "vuln_retire": _has_advisory(b, repo),
                          "only_tracemap": sorted(f"{l} {v}" for l, v in a - b), "only_retire": sorted(f"{l} {v}" for l, v in b - a)})
    va, vb = [r["vuln_tracemap"] for r in site_rows], [r["vuln_retire"] for r in site_rows]
    return {
        "files": len(manifest), "files_identical": files_agree,
        "detections": {"both": tp, "only_tracemap": fp, "only_retire": fn,
                       "precision_vs_retire": round(tp / (tp + fp), 3) if tp + fp else None,
                       "recall_vs_retire": round(tp / (tp + fn), 3) if tp + fn else None},
        "sites": len(site_rows), "sites_identical": sum(r["same"] for r in site_rows),
        "verdict": {"both_vulnerable": sum(x and y for x, y in zip(va, vb)), "only_tracemap": sum(x and not y for x, y in zip(va, vb)),
                    "only_retire": sum(y and not x for x, y in zip(va, vb)), "neither": sum(not x and not y for x, y in zip(va, vb)),
                    "cohen_kappa": _kappa(va, vb)},
        "site_rows": site_rows, "disagreements": disagreements,
    }


def markdown(a: dict) -> str:
    d, v = a["detections"], a["verdict"]
    lines = [f"Files compared: {a['files']} ({a['files_identical']} with identical results)",
             f"Library versions found: both {d['both']}, only TraceMap {d['only_tracemap']}, only retire.js {d['only_retire']} "
             f"(precision {d['precision_vs_retire']}, recall {d['recall_vs_retire']}, retire.js as reference)",
             f"Sites: {a['sites']} ({a['sites_identical']} with identical library lists)",
             "",
             "| Site verdict: loads a version with a published advisory | retire.js yes | retire.js no |",
             "|---|---|---|",
             f"| **TraceMap yes** | {v['both_vulnerable']} | {v['only_tracemap']} |",
             f"| **TraceMap no** | {v['only_retire']} | {v['neither']} |",
             "", f"Cohen's kappa on the site verdict: {v['cohen_kappa']}"]
    if a["disagreements"]:
        lines += ["", "Disagreements (file: only TraceMap / only retire.js):"]
        for x in a["disagreements"][:40]:
            cause = f" [{x['cause']}]" if x.get("cause") else ""
            lines.append(f"- `{x['file']}`{cause}: {', '.join(x['only_tracemap']) or '-'} / {', '.join(x['only_retire']) or '-'}")
    return "\n".join(lines)


def run_sites(run: Path, store) -> list[tuple[str, str]]:
    import csv
    rows = csv.DictReader((run / "results.csv").open(encoding="utf-8"))
    out = []
    for r in rows:
        if r.get("status") == "done" and r.get("scan_id"):
            rec = store.load_doc(r["scan_id"], "crawl", CrawlRecord)
            if rec is not None:
                out.append((etld1(rec.input_url) or rec.site, r["scan_id"]))  # old crawls stored "bank.in" for sbi.bank.in
    return out


def main(args, store) -> None:
    run = Path(args.run)
    out = OUT_ROOT / run.name
    if args.command == "export":
        m = export(run_sites(run, store), store, out)
        print(f"{len(m)} script files from {len({x['site'] for x in m.values()})} sites -> {out}")
        print(f"next: retire --path \"{out}\" --jsrepo {REPO} --outputformat json --outputpath retire.json")
        return
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    theirs = parse_retire(json.loads(Path(args.retire_json).read_text(encoding="utf-8")), out)
    mine_r = ours(manifest, out, mode="retire")
    fidelity = agreement(manifest, mine_r, theirs)
    product = agreement(manifest, ours(manifest, out), theirs)
    for d in product["disagreements"]:
        d["cause"] = "design" if set(mine_r.get(d["file"], {})) == theirs.get(d["file"], set()) else "implementation"
    a = {"fidelity": fidelity, "product": product}
    (run / "retire_agreement.json").write_text(json.dumps(a, indent=1), encoding="utf-8")
    print("## Fidelity: TraceMap run the way the retire.js command-line tool works", end="\n\n")
    print(markdown(fidelity))
    print("\n## Product: TraceMap as used in scans (real address + file text) vs retire.js", end="\n\n")
    print(markdown(product))
    print(f"\nsaved {run / 'retire_agreement.json'}")
