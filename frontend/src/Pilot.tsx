import { useEffect, useMemo, useState } from 'react';

interface Site { url: string; name: string; sector: string; scan_id: string; status: string; third_parties: number; trackers: number; companies: number; shared_id_edges: number; consent_banner: boolean; seconds: number; issues: Record<string, boolean>; mode: string | null }
interface SectorRow { sector: string; sites: number; completed: number; blocked: number; errors: number; median_trackers: number | null; median_third_parties: number | null; max_trackers: number | null; sites_with_id_sharing: number; banner_rate: number | null; issues: Record<string, number>; issues_checked: Record<string, number> }
interface Issue { key: string; group: 'privacy' | 'security'; label: string; help: string; needs?: string }
interface Hub { domain: string; owner: string | null; degree: number; sites_weighted_degree: number; betweenness: number }
interface GraphSummary {
  nodes: number; edges: number; same_owner_edges: number; method: string; seeds: number; q_best?: number; communities_consensus?: number;
  seed_stability_ari?: number; null_model?: { z: number; p_upper: number; q_unweighted: number; q_null_mean: number; q_null_sd: number; nulls: number } | null;
  nmi_vs_ownership_known_owner?: number | null; ari_vs_ownership_known_owner?: number | null; known_owner_nodes?: number;
  cross_owner_edge_share?: number; min_conf?: number; cross_owner_only?: boolean;
  hubs: Hub[]; communities: { size: number; owners: Record<string, number>; members: string[] }[];
  jackknife: { ranges: Record<string, [number, number] | null>; top_sites: { site: string; links_touched: number; share: number }[]; sites_with_links: number } | null;
}
interface Report {
  name: string; mode: 'quick' | 'full' | null; finished: boolean; leak_tested_sites: number; issues: Issue[]; graph: GraphSummary | null;
  progress: { done: number; total: number; workers: number; eta_seconds: number | null; updated: number } | null;
  totals: { sites: number; completed: number; blocked: number; errors: number; median_trackers: number | null; sites_with_trackers: number; sites_with_id_sharing: number; banner_rate: number | null; third_party_observations: number; unlisted_observations: number; unlisted_share: number | null; median_seconds: number | null; issues: Record<string, number>; issues_checked: Record<string, number> };
  sectors: SectorRow[]; companies: { company: string; sites: number; by_sector: Record<string, number> }[];
  unlisted: { domain: string; sites: number }[]; sites: Site[];
}
interface Run { name: string; sites: number; finished: boolean; updated: number; graph: boolean }

const SECTOR_LABEL: Record<string, string> = { government: 'Government', banking: 'Banking', health: 'Health', ecommerce: 'E-commerce', edtech: 'Education', education: 'Education' };
const pct = (x: number | null | undefined) => (x == null ? '–' : `${Math.round(x * 100)}%`);

type Tip = { x: number; y: number; text: string } | null;

/** One row per sector; one dot per completed site at its tracker count; ink tick = median. */
function DotStrip({ sites, sectors, onPick }: { sites: Site[]; sectors: SectorRow[]; onPick: (s: Site) => void }) {
  const [tip, setTip] = useState<Tip>(null);
  const done = sites.filter((s) => s.status === 'done');
  const max = Math.max(5, ...done.map((s) => s.trackers));
  const W = 760, L = 120, R = 24, ROW = 46, T = 10;
  const H = T + ROW * sectors.length + 30;
  const x = (v: number) => L + (v / max) * (W - L - R);
  const step = max > 40 ? 10 : max > 16 ? 5 : 2;
  const ticks = Array.from({ length: Math.floor(max / step) + 1 }, (_, i) => i * step);
  return (
    <div className="chart" onMouseLeave={() => setTip(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Tracking domains per site, by sector">
        {ticks.map((t) => (
          <g key={t}>
            <line x1={x(t)} x2={x(t)} y1={T} y2={H - 24} className="grid" />
            <text x={x(t)} y={H - 8} className="axis" textAnchor="middle">{t}</text>
          </g>
        ))}
        {sectors.map((sec, i) => {
          const cy = T + ROW * i + ROW / 2;
          const pts = done.filter((s) => s.sector === sec.sector).sort((a, b) => a.trackers - b.trackers);
          const seen: Record<number, number> = {};
          return (
            <g key={sec.sector}>
              <text x={0} y={cy + 4} className="row-label">{SECTOR_LABEL[sec.sector] ?? sec.sector}</text>
              {sec.median_trackers != null && (
                <line x1={x(sec.median_trackers)} x2={x(sec.median_trackers)} y1={cy - 14} y2={cy + 14} className="median" />
              )}
              {pts.map((s) => {
                const k = (seen[s.trackers] = (seen[s.trackers] ?? 0) + 1) - 1;
                const dy = (k % 2 ? 1 : -1) * Math.ceil(k / 2) * 7; // jitter identical values
                const label = `${s.name || s.url}: ${s.trackers} tracking domains`;
                return (
                  <g key={s.url} className="dot" tabIndex={0} role="button" aria-label={label}
                     onMouseEnter={() => setTip({ x: x(s.trackers) / W * 100, y: cy + dy, text: label })}
                     onFocus={() => setTip({ x: x(s.trackers) / W * 100, y: cy + dy, text: label })}
                     onClick={() => onPick(s)} onKeyDown={(e) => { if (e.key === 'Enter') onPick(s); }}>
                    <circle cx={x(s.trackers)} cy={cy + dy} r={12} className="hit-area" />
                    <circle cx={x(s.trackers)} cy={cy + dy} r={5} />
                  </g>
                );
              })}
            </g>
          );
        })}
      </svg>
      {tip && <div className="tip" style={{ left: `${tip.x}%`, top: tip.y - 8 }}>{tip.text}</div>}
      <p className="chart-note">Each dot is one site; the dark tick is the sector median. Blocked sites are left out. Click a dot to open its case file.</p>
    </div>
  );
}

function CompanyBars({ rows, total }: { rows: Report['companies']; total: number }) {
  const [tip, setTip] = useState<Tip>(null);
  const top = rows.slice(0, 12);
  const W = 760, L = 190, R = 60, ROW = 30, T = 4;
  const H = T + ROW * top.length;
  const x = (v: number) => (v / Math.max(1, total)) * (W - L - R);
  return (
    <div className="chart" onMouseLeave={() => setTip(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Companies tracking on the most sites">
        {top.map((c, i) => {
          const y = T + ROW * i;
          const w = Math.max(4, x(c.sites));
          const label = `${c.company}: on ${c.sites} of ${total} sites (${Object.entries(c.by_sector).map(([s, n]) => `${SECTOR_LABEL[s] ?? s} ${n}`).join(', ')})`;
          return (
            <g key={c.company} tabIndex={0} aria-label={label}
               onMouseEnter={() => setTip({ x: (L + w) / W * 100, y: y + 6, text: label })}
               onFocus={() => setTip({ x: (L + w) / W * 100, y: y + 6, text: label })}>
              <text x={L - 10} y={y + 17} textAnchor="end" className="row-label">{c.company.slice(0, 26)}</text>
              <rect x={L} y={y + 6} width={W - L - R} height={16} className="hit-area" />
              <path className="bar" d={`M${L},${y + 6} h${w - 4} a4,4 0 0 1 4,4 v8 a4,4 0 0 1 -4,4 h${-(w - 4)} z`} />
              <text x={L + w + 8} y={y + 18} className="value">{c.sites}</text>
            </g>
          );
        })}
      </svg>
      {tip && <div className="tip" style={{ left: `${Math.min(tip.x, 70)}%`, top: tip.y - 8 }}>{tip.text}</div>}
    </div>
  );
}


/** Heat-map bins: one hue (the tracer teal), light to dark. Five steps chosen so cell text always has
 *  >= 6:1 contrast (ink on the light three, white on the dark two); a continuous ramp cannot do that. */
const STEPS = ['#dcf0f1', '#a6d7da', '#6cb8bd', '#0d6a72', '#053f45'];
const BIN_LABEL = ['1–20%', '21–40%', '41–60%', '61–80%', '81–100%'];
const bin = (share: number) => Math.min(4, Math.max(0, Math.ceil(share * 5) - 1));

type Pick = { sector: string | null; issue: string } | null;

/** Sectors x issues; each cell = sites with the issue / completed sites. Click a cell to list those sites. */
function IssueGrid({ report, pick, onPick }: { report: Report; pick: Pick; onPick: (p: Pick) => void }) {
  const [tip, setTip] = useState<{ x: number; y: number; text: string } | null>(null);
  const cols = report.issues.filter((i) => (report.totals.issues_checked?.[i.key] ?? 1) > 0)
    .map((i) => (i.key === 'id_sharing' && report.mode !== 'full' ? { ...i, label: 'Possible ID sharing*' } : i));
  const rows: { key: string | null; label: string; n: number; counts: Record<string, number>; checked: Record<string, number> }[] = [
    ...report.sectors.map((s) => ({ key: s.sector, label: SECTOR_LABEL[s.sector] ?? s.sector, n: s.completed, counts: s.issues, checked: s.issues_checked })),
    { key: null, label: 'All sectors', n: report.totals.completed, counts: report.totals.issues, checked: report.totals.issues_checked },
  ];
  const hidden = report.issues.filter((i) => (report.totals.issues_checked?.[i.key] ?? 1) === 0);
  const groups = (['privacy', 'security'] as const).map((g) => ({ g, n: cols.filter((c) => c.group === g).length }));
  const show = (e: React.MouseEvent | React.FocusEvent, text: string) => {
    const cell = (e.currentTarget as HTMLElement).getBoundingClientRect();
    const box = (e.currentTarget as HTMLElement).closest('.issue-grid')!.getBoundingClientRect();
    const half = Math.min(150, box.width / 2); // keep the tip inside the chart (it is up to 300px wide)
    setTip({ x: Math.min(Math.max(cell.left - box.left + cell.width / 2, half), box.width - half), y: cell.top - box.top, text });
  };
  return (
    <div className="issue-grid chart" onMouseLeave={() => setTip(null)}>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th />{groups.map(({ g, n }) => <th key={g} colSpan={n} className={`grp ${g}`}>{g === 'privacy' ? 'Privacy' : 'Security'}</th>)}</tr>
            <tr>
              <th className="corner">Sector <span className="faint">(sites)</span></th>
              {cols.map((c) => <th key={c.key} scope="col" className={c.group === 'security' && c.key === cols.find((x) => x.group === 'security')?.key ? 'split' : ''}><span>{c.label}</span></th>)}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.label} className={r.key === null ? 'total' : ''}>
                <th scope="row">{r.label} <span className="faint mono">{r.n}</span></th>
                {cols.map((c) => {
                  const k = r.counts[c.key] ?? 0;
                  const n = r.checked?.[c.key] ?? r.n; // sites where this check ran
                  const share = n ? k / n : 0;
                  const on = pick && pick.issue === c.key && pick.sector === r.key;
                  const text = n === 0 ? `${r.label}: not checked on these scans (they predate this check).`
                    : `${r.label}: ${k} of ${n} sites (${Math.round(share * 100)}%)${n < r.n ? `; checked on ${n} of ${r.n}` : ''}. ${c.help}.`;
                  if (n === 0) {
                    return <td key={c.key} className={c.group === 'security' && c.key === cols.find((x) => x.group === 'security')?.key ? 'split' : ''}>
                      <span className="cell na" tabIndex={0} aria-label={text} onMouseEnter={(e) => show(e, text)} onFocus={(e) => show(e, text)}>n/a</span></td>;
                  }
                  return (
                    <td key={c.key} className={c.group === 'security' && c.key === cols.find((x) => x.group === 'security')?.key ? 'split' : ''}>
                      <button className={`cell${bin(share) >= 3 ? ' dark' : ''}${k === 0 ? ' zero' : ''}${on ? ' on' : ''}`}
                              style={k ? { background: STEPS[bin(share)] } : undefined} aria-label={text} aria-pressed={!!on}
                              disabled={k === 0}
                              onMouseEnter={(e) => show(e, text)} onFocus={(e) => show(e, text)} onBlur={() => setTip(null)}
                              onClick={() => onPick(on ? null : { sector: r.key, issue: c.key })}>
                        {k === 0 ? '0' : `${k}/${n}`}
                      </button>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {tip && <div className="tip wrap" style={{ left: tip.x, top: tip.y - 6 }}>{tip.text}</div>}
      <div className="scale" aria-hidden="true">
        <span>Share of a sector's sites:</span>
        <span className="sw zero">0</span>
        {STEPS.map((c, i) => <span key={c} className="sw" style={{ background: c, color: i >= 3 ? '#fff' : undefined }}>{BIN_LABEL[i]}</span>)}
      </div>
      <p className="chart-note">
        Each cell counts the scanned sites in that sector with the issue; darker = a larger share. Click a cell to list those sites.
        {hidden.length > 0 && ` Not checked on any site in this run, so not shown: ${hidden.map((i) => i.label.toLowerCase()).join('; ')}${hidden.some((i) => i.key === 'leak') ? ' (form tests on real sites wait for ethics approval)' : ''}.`}
        {cols.some((c) => rows.some((r) => r.n > 0 && (r.checked?.[c.key] ?? r.n) === 0)) && ' n/a = the check did not run on any of these scans (they predate it).'}
        {cols.some((c) => rows.some((r) => { const k = r.checked?.[c.key] ?? r.n; return k > 0 && k < r.n; })) && ' A denominator smaller than the sector size means the check could not run on every scan (for example the landing page did not load), so the cell counts only the sites where it ran.'}
      </p>
    </div>
  );
}

const fmtEta = (s: number) => { const m = Math.round(s / 60); return m >= 60 ? `${Math.floor(m / 60)} h ${String(m % 60).padStart(2, '0')} min` : `${m} min`; };
const f2 = (x: number | null | undefined, d = 2) => (x == null ? '–' : x.toFixed(d));
const rng = (r: [number, number] | null | undefined, d = 2) => (r ? `${r[0].toFixed(d)}–${r[1].toFixed(d)}` : '–');

function GraphPanel({ g }: { g: GraphSummary }) {
  const nm = g.null_model;
  const jk = g.jackknife;
  return (
    <>
      <div className="ledger">
        <div><b>{g.nodes}</b><span>companies' domains</span></div>
        <div><b>{g.edges}</b><span>ID links ({g.same_owner_edges} inside one company)</span></div>
        <div><b>{g.communities_consensus ?? '–'}</b><span>stable groups (seed agreement {f2(g.seed_stability_ari)})</span></div>
        <div><b>z = {f2(nm?.z, 1)}</b><span>clustering vs random rewiring</span></div>
        <div><b>{pct(g.cross_owner_edge_share)}</b><span>links between different companies</span></div>
        <div><b>{f2(g.ari_vs_ownership_known_owner)}</b><span>match with ownership (ARI, 1 = same)</span></div>
      </div>
      <p className="muted" style={{ maxWidth: '75ch' }}>
        Two domains are linked when the same visitor identifier reached both on at least one site (confidence ≥ {g.min_conf ?? 0.5}).
        Groups found by {g.method.startsWith('leiden') ? 'Leiden' : 'Louvain'} over {g.seeds} seeds (modularity Q = {f2(g.q_best)}).
        {nm && <> Without link weights Q = {f2(nm.q_unweighted)}, against {f2(nm.q_null_mean)} ± {f2(nm.q_null_sd)} for {nm.nulls} randomly rewired graphs with the same degrees.</>}{' '}
        A low ARI with many cross-company links means identifiers cross company borders rather than staying inside one company's domains.
      </p>
      {jk && jk.top_sites[0] && (
        <p className="score-note" style={{ marginTop: 4 }}>
          Robustness: {jk.top_sites[0].site} touches {Math.round(jk.top_sites[0].share * 100)}% of links. Dropping any one of the {jk.sites_with_links} sites
          keeps z between {rng(jk.ranges.z as [number, number] | null, 1)}, ARI {rng(jk.ranges.ari_vs_ownership_known_owner as [number, number] | null)} and
          the cross-company share {rng(jk.ranges.cross_owner_edge_share as [number, number] | null)}.
        </p>
      )}
      <div className="two-col">
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Hub</th><th>Company</th><th className="num">Links</th><th className="num" title="Sum over its links of the number of sites where each link was seen">Site-links</th></tr></thead>
            <tbody>{g.hubs.slice(0, 8).map((h) => (
              <tr key={h.domain}><td className="mono">{h.domain}</td><td>{h.owner ?? <span className="faint">unknown</span>}</td>
                <td className="num">{h.degree}</td><td className="num">{h.sites_weighted_degree}</td></tr>))}</tbody>
          </table>
        </div>
        <ul className="communities">
          {g.communities.slice(0, 6).map((c, i) => (
            <li key={i}>
              <b>{c.size} domains</b> <span className="faint">· {Object.keys(c.owners).filter((o) => o !== 'unknown').slice(0, 4).join(', ') || 'owners unknown'}</span>
              <div className="mono faint">{c.members.slice(0, 6).join(', ')}{c.members.length > 6 ? ', …' : ''}</div>
            </li>
          ))}
        </ul>
      </div>
    </>
  );
}

export default function Pilot({ run }: { run?: string }) {
  const [runs, setRuns] = useState<Run[] | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [showTable, setShowTable] = useState(false);
  const [pick, setPick] = useState<Pick>(null);

  useEffect(() => { fetch('/api/pilots').then((r) => r.json()).then(setRuns).catch(() => setRuns([])); }, []);
  const name = run && runs?.some((r) => r.name === run) ? run : runs?.[0]?.name;
  useEffect(() => {
    if (!name) return;
    setReport(null); setErr(null); setPick(null);
    let timer = 0;
    const load = () => fetch(`/api/pilots/${encodeURIComponent(name)}`).then((r) => r.json()).then((rep: Report) => {
      setReport(rep);
      if (!rep.finished) timer = window.setTimeout(load, 15000); // still running: refresh
    }).catch((e) => setErr(String(e)));
    load();
    return () => window.clearTimeout(timer);
  }, [name]);

  const open = (s: Site) => { window.location.hash = `#/scan/${s.scan_id}`; };
  const t = report?.totals;
  const picked = useMemo(() => (report && pick
    ? report.sites.filter((s) => s.status === 'done' && (pick.sector === null || s.sector === pick.sector) && s.issues?.[pick.issue])
    : null), [report, pick]);

  if (runs && runs.length === 0) return <div className="empty" style={{ marginTop: 40 }}>No pilot or study run yet. Run <code className="mono">python -m tracemap pilot data/corpus/pilot_50.csv</code>.</div>;
  if (err) return <div className="error-box" style={{ marginTop: 40 }}>{err}</div>;
  if (!report || !t) return <p className="muted" style={{ marginTop: 40 }}>Loading…</p>;

  const full = report.mode === 'full';
  const isPilot = report.name.startsWith('pilot');
  const perSector = Math.round(t.sites / Math.max(1, report.sectors.length));
  const issueLabel = report.issues.find((i) => i.key === pick?.issue)?.label;

  return (
    <section>
      <div className="progress-head">
        <div className="run-row">
          <p className="eyebrow">{isPilot ? 'Pilot study' : 'Study'} · {full ? 'thorough scan, profiles A/B/A2' : 'quick scan'} · passive, forms not tested</p>
          {runs && runs.length > 1 && (
            <label className="run-pick">
              <span className="sr-only">Run</span>
              <select value={report.name} onChange={(e) => { window.location.hash = `#/pilot/${e.target.value}`; }}>
                {runs.map((r) => <option key={r.name} value={r.name}>{r.name.replace(/_/g, ' ')} · {r.sites} sites{r.finished ? '' : ' · running'}</option>)}
              </select>
            </label>
          )}
        </div>
        <h1 style={{ fontSize: 'clamp(28px, 4.4vw, 48px)', marginTop: 8 }}>What Indian websites load before you click anything</h1>
        <p className="muted" style={{ maxWidth: '70ch' }}>
          {report.progress && !report.finished ? report.progress.total : t.sites} public websites{isPilot && report.finished ? `, about ${perSector} per sector,` : ''} visited as a phone user with no cookie choice made
          {full ? ', each by two separate visitors plus a return visit, landing page and up to 4 inner pages.' : ', landing page and a few inner pages.'}
          {isPilot && ' A convenience sample to test the method, not the stratified study.'}
          {!report.finished && (report.progress
            ? ` Still running: ${report.progress.done} of ${report.progress.total} sites done with ${report.progress.workers} worker${report.progress.workers === 1 ? '' : 's'}`
              + `${report.progress.eta_seconds != null ? `, about ${fmtEta(report.progress.eta_seconds)} left` : ''}; this page refreshes itself.`
            : ' The run is still going; this page refreshes itself.')}
        </p>
      </div>
      <div className="ledger">
        <div><b>{t.completed}<small className="faint"> / {t.sites}</small></b><span>sites scanned</span></div>
        <div><b>{t.sites_with_trackers}</b><span>loaded trackers</span></div>
        <div><b>{t.median_trackers ?? '–'}</b><span>median tracking domains</span></div>
        <div><b>{t.sites_with_id_sharing}</b><span>{full ? 'shared an ID between companies' : 'possible ID sharing*'}</span></div>
        <div><b>{pct(t.banner_rate)}</b><span>showed a cookie banner</span></div>
        <div><b>{t.blocked}</b><span>blocked our browser</span></div>
      </div>

      <h2 style={{ margin: '34px 0 10px' }}>Where the problems are, by sector</h2>
      <IssueGrid report={report} pick={pick} onPick={(p) => { setPick(p); }} />
      {picked && (
        <div className="picked">
          <div className="picked-head">
            <h3>{issueLabel}: {picked.length} site{picked.length === 1 ? '' : 's'}{pick?.sector ? ` in ${SECTOR_LABEL[pick.sector] ?? pick.sector}` : ''}</h3>
            <button className="btn ghost small" onClick={() => setPick(null)}>Clear</button>
          </div>
          <ul>{picked.map((s) => <li key={s.url}><a href={`#/scan/${s.scan_id}`}>{s.name || s.url}</a> <span className="faint mono">{s.url}</span></li>)}</ul>
        </div>
      )}

      <h2 style={{ margin: '34px 0 10px' }}>Tracking domains per site, by sector</h2>
      <DotStrip sites={report.sites} sectors={report.sectors} onPick={open} />

      <h2 style={{ margin: '34px 0 10px' }}>Who is present across these sites</h2>
      <CompanyBars rows={report.companies} total={t.completed} />

      {report.graph && report.graph.edges > 0 && (
        <>
          <h2 style={{ margin: '34px 0 6px' }}>Which companies receive the same visitor ID</h2>
          <GraphPanel g={report.graph} />
        </>
      )}

      <h2 style={{ margin: '34px 0 6px' }}>Third parties no global list recognises</h2>
      <p className="muted" style={{ marginTop: 0, maxWidth: '70ch' }}>
        {t.unlisted_observations} of {t.third_party_observations} third-party appearances ({pct(t.unlisted_share)}) were on none of the
        DuckDuckGo, Ghostery, Disconnect, third-party-web or filter lists, nor on the India list. Each needs checking by two people before it is labelled.
      </p>
      {report.unlisted.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Domain</th><th className="num">Sites</th></tr></thead>
            <tbody>{report.unlisted.slice(0, 15).map((u) => <tr key={u.domain}><td className="mono">{u.domain}</td><td className="num">{u.sites}</td></tr>)}</tbody>
          </table>
        </div>
      )}

      <h2 style={{ margin: '34px 0 10px' }}>By sector</h2>
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Sector</th><th className="num">Scanned</th><th className="num">Blocked</th><th className="num">Median trackers</th><th className="num">Most</th><th className="num">{full ? 'ID shared' : 'Possible ID sharing*'}</th><th className="num">Banner</th></tr></thead>
          <tbody>
            {report.sectors.map((s) => (
              <tr key={s.sector}>
                <td>{SECTOR_LABEL[s.sector] ?? s.sector}</td><td className="num">{s.completed}/{s.sites}</td><td className="num">{s.blocked}</td>
                <td className="num">{s.median_trackers ?? '–'}</td><td className="num">{s.max_trackers ?? '–'}</td>
                <td className="num">{s.sites_with_id_sharing}</td><td className="num">{pct(s.banner_rate)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <button className="btn ghost small" style={{ marginTop: 22 }} onClick={() => setShowTable(!showTable)}>
        {showTable ? 'Hide' : 'Show'} all {report.sites.length} sites
      </button>
      {showTable && (
        <div className="table-wrap" style={{ marginTop: 12 }}>
          <table className="table">
            <thead><tr><th>Site</th><th>Sector</th><th className="num">Trackers</th><th className="num">Third parties</th><th className="num">{full ? 'ID links' : 'Possible ID links*'}</th><th>Banner</th><th>Status</th></tr></thead>
            <tbody>
              {report.sites.map((s) => (
                <tr key={s.url} className="clickable" onClick={() => open(s)}>
                  <td>{s.name || s.url}<div className="faint mono">{s.url}</div></td><td>{SECTOR_LABEL[s.sector] ?? s.sector}</td>
                  <td className="num">{s.trackers}</td><td className="num">{s.third_parties}</td><td className="num">{s.shared_id_edges}</td>
                  <td>{s.consent_banner ? 'Yes' : 'No'}</td><td>{s.status === 'blocked' ? 'Blocked' : s.status === 'done' ? 'Done' : 'Error'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="score-note" style={{ marginTop: 26 }}>
        {full
          ? 'ID links count only identifiers that were the same for one visitor across visits and different for a second visitor (the A/B/A2 test). '
          : '* Quick scans use one visitor, so identifier sharing is a candidate until a thorough scan (two separate visitors) confirms it. '}
        Limits: one scan per site from one Indian connection; trackers loaded later, behind a login or server-side are not counted.
        A vulnerable library is not proof the site can be attacked. Form leak tests on real sites wait for ethics approval.
      </p>
    </section>
  );
}
