"""Per-site evidence summary for the rating agents: what the case file shows, never a score."""
import csv
from pathlib import Path
from tracemap.config import settings
from tracemap.contracts import ScanResult
from tracemap.storage import Store
s = Store(settings.data_dir)
out = Path("var/rating_evidence"); out.mkdir(parents=True, exist_ok=True)
for r in csv.DictReader(open("data/labels/score/sites.csv", encoding="utf-8")):
    res = s.load_doc(r["scan_id"], "result", ScanResult)
    own = {p.domain for p in res.parties if p.first_party or p.same_owner_as_site}
    L = [f"# Case file {r['site_id']}: {res.url}", f"Scan: thorough (3 visitor profiles, landing + 4 inner pages), no cookie choice made, form test NOT run.", ""]
    sm = res.summary
    L.append(f"Counts: {sm.third_parties} other domains, {sm.trackers} tracking domains, {sm.companies} companies, {sm.tracking_cookies} tracking cookies, cookie banner: {'yes' if sm.consent_banner else 'no'}, ID exchanges between companies: {sm.shared_id_edges}.")
    L += ["", "## Findings (as shown in the case file)"]
    for f in res.findings:
        L.append(f"- [{f.severity}] {f.title}" + (f" — {f.detail[:400]}" if f.detail else ""))
    L += ["", "## Companies (other domains)"]
    for p in sorted(res.parties, key=lambda p: (-p.is_tracker, p.domain)):
        if p.domain in own: continue
        L.append(f"- {p.domain} | owner {p.owner or '?'} | {p.category} | {'TRACKER' if p.is_tracker else 'not a tracker'}{' | CNAME-cloaked' if p.cloaked else ''}")
    L += ["", "## Scripts with risky behaviour"]
    for sc in res.risky_scripts[:25]:
        L.append(f"- {sc.domain}{' (site own)' if sc.domain in own else ''}: {', '.join(sc.flags)}")
    L += ["", "## ID sharing between companies (confirmed with A/B/A2 visitors)"]
    for e in res.graph.edges:
        if e.kind == "shared_id" and not e.same_entity and e.confidence >= 0.5:
            L.append(f"- {e.a} <-> {e.b} via {e.evidence_type}")
    L += ["", "## Security"]
    for h in res.security.headers:
        L.append(f"- header check {h.check}: {h.status} {h.detail[:150]}")
    for u in res.libraries:
        if u.vulns:
            L.append(f"- library {u.library} {u.version} ({'own server' if u.first_party else ', '.join(u.domains[:2])}): " + "; ".join(f"{v.id} CVSS {v.cvss_score}{' KEV' if v.kev else ''}" for v in u.vulns[:6]))
    for i in res.security.sri:
        if i.sensitive and not i.has_integrity and i.domain not in own:
            L.append(f"- script without integrity check on a {'/'.join(i.sensitive)} page: {i.domain}")
    for d in res.security.dangling:
        L.append(f"- request to dead domain {d.domain} ({', '.join(d.resource_types)})")
    (out / f"{r['site_id']}.md").write_text("\n".join(L) + "\n", encoding="utf-8")
print("ok", len(list(out.glob('*.md'))))
