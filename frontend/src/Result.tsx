import { useState } from 'react';
import { api, CATEGORY_LABEL, Finding, LibraryUse, ScanResult, who } from './api';
import LeakReplay from './LeakReplay';
import NetworkGraph from './NetworkGraph';
import ProofDrawer, { Proof } from './ProofDrawer';
import SecurityChecksView from './SecurityChecks';

type Tab = 'findings' | 'replay' | 'network' | 'companies' | 'security';

function Verdict({ r }: { r: ScanResult }) {
  const s = r.summary;
  if (s.blocked) return <div className="stamp clear">Blocked by site<small>bot check shown — results incomplete</small></div>;
  if (s.leaks > 0) {
    return (
      <div className="stamp">
        Data left before submit
        <small>{s.leak_recipients} compan{s.leak_recipients === 1 ? 'y' : 'ies'} received your test details</small>
      </div>
    );
  }
  if (!r.leaks.tested || r.leaks.fields.length === 0) return <div className="stamp clear">Forms not tested<small>{r.leaks.tested ? 'no email/phone field found' : 'leak test switched off'}</small></div>;
  return <div className="stamp clear">No leak seen<small>test details stayed on the site</small></div>;
}

function Findings({ items, onProof }: { items: Finding[]; onProof: (f: Finding) => void }) {
  return (
    <ul className="findings">
      {items.map((f, i) => (
        <li className="finding" key={i}>
          <span className={`sev ${f.severity}`}>{f.severity === 'info' ? 'Note' : f.severity}</span>
          <div>
            <h3>{f.title}</h3>
            {f.detail && <p>{f.detail}</p>}
          </div>
          {f.request_ids.length > 0 && (
            <button className="btn ghost small" onClick={() => onProof(f)}>Show proof</button>
          )}
        </li>
      ))}
    </ul>
  );
}

function Companies({ r }: { r: ScanResult }) {
  const rows = r.parties.filter((p) => !p.first_party).sort((a, b) => Number(b.is_tracker) - Number(a.is_tracker) || b.request_count - a.request_count);
  return (
    <div className="table-wrap">
      <table className="table">
        <thead><tr><th>Domain</th><th>Company</th><th>Type</th><th>Tracker</th><th className="num">Requests</th><th>Known from</th></tr></thead>
        <tbody>
          {rows.map((p) => (
            <tr key={p.domain}>
              <td className="mono">{p.domain}</td>
              <td>{p.owner ?? <span className="faint">unknown</span>}{p.same_owner_as_site && <div className="faint" style={{ fontSize: 12 }}>same company as the site</div>}</td>
              <td>{CATEGORY_LABEL[p.category] ?? p.category}</td>
              <td>{p.is_tracker ? 'Yes' : <span className="faint">No</span>}</td>
              <td className="num">{p.request_count}</td>
              <td className="faint" style={{ fontSize: 13 }}>{p.sources.join(', ') || 'not on any list'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function fixedLabel(b?: string | null) {
  if (!b) return '–';
  if (b.includes('.999')) { const m = b.split('.')[0]; return `no ${m}.x fix (end of life)`; }
  return b;
}

function nvdLink(id: string) {
  return id.startsWith('CVE-') ? `https://nvd.nist.gov/vuln/detail/${id}` : `https://github.com/advisories/${id}`;
}

const SECURITY_CODES = new Set(['VULNERABLE_LIBRARY', 'HTTPS_MISSING', 'MIXED_CONTENT', 'COOKIE_FLAGS', 'REFERRER_LEAK', 'SECURITY_HEADERS',
  'SRI_SENSITIVE_PAGE', 'SRI_PUBLIC_CDN', 'SRI_MISMATCH', 'DANGLING_SCRIPT_DOMAIN', 'DANGLING_DOMAIN']);

function Security({ libs }: { libs: LibraryUse[] }) {
  if (libs.length === 0) return <div className="empty">No known JavaScript library versions were recognised in this site's scripts.</div>;
  const vulnerable = libs.filter((u) => u.vulns.length > 0);
  return (
    <>
      <p className="hint" style={{ maxWidth: 760 }}>
        Library versions are read from the script files the site sent to the browser (retire.js signatures). Each version is matched
        to published advisories (CVE), scored with CVSS, checked against CISA's list of vulnerabilities exploited in the wild, and given
        an EPSS chance of exploitation. A known vulnerability is not proof the site can be attacked: that depends on how the site uses the library.
        Nothing was sent to the site to test it.
      </p>
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Library</th><th>Served from</th><th className="num">Advisories</th><th>Worst</th><th>Fixed in</th></tr></thead>
          <tbody>
            {libs.map((u) => {
              const worst = Math.max(...u.vulns.map((v) => v.cvss_score ?? 0), 0);
              return (
                <tr key={u.library + u.version}>
                  <td><b>{u.library}</b> <span className="mono">{u.version}</span>{u.end_of_life && <div className="faint" style={{ fontSize: 12 }}>end of life: no more security fixes</div>}</td>
                  <td>{u.first_party ? 'site\'s own server' : u.domains.join(', ') || 'inline script'}</td>
                  <td className="num">{u.vulns.length || <span className="faint">0</span>}</td>
                  <td>{u.vulns.some((v) => v.kev) ? <span className="sev high">Exploited (KEV)</span> : worst ? `CVSS ${worst}` : <span className="faint">none known</span>}</td>
                  <td className="mono">{u.fixed_in ?? '–'}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {vulnerable.map((u) => (
        <details key={'d' + u.library + u.version} className="lib-vulns" open={vulnerable.length === 1}>
          <summary><b>{u.library} {u.version}</b>: {u.vulns.length} advisor{u.vulns.length === 1 ? 'y' : 'ies'}</summary>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Advisory</th><th>What</th><th className="num">CVSS</th><th>Exploited?</th><th className="num">EPSS</th><th>Fixed in</th></tr></thead>
              <tbody>
                {[...u.vulns].sort((a, b) => Number(b.kev) - Number(a.kev) || (b.cvss_score ?? 0) - (a.cvss_score ?? 0)).map((v) => (
                  <tr key={v.id}>
                    <td className="mono"><a href={nvdLink(v.id)} target="_blank" rel="noreferrer">{v.id}</a></td>
                    <td style={{ fontSize: 14 }}>{v.summary ?? ''}{v.cwe.length > 0 && <div className="faint" style={{ fontSize: 12 }}>{v.cwe.join(', ')}</div>}</td>
                    <td className="num" title={v.cvss_vector ?? ''}>{v.cvss_score ?? '–'}{v.cvss_rating && <div className="faint" style={{ fontSize: 12 }}>{v.cvss_rating}</div>}</td>
                    <td>{v.kev ? <span className="sev high" title={`Added to CISA KEV ${v.kev_date_added ?? ''}`}>Yes, CISA KEV</span> : <span className="faint">not on KEV</span>}</td>
                    <td className="num">{v.epss != null ? `${(v.epss * 100).toFixed(1)}%` : '–'}</td>
                    <td className="mono">{fixedLabel(v.below)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {(u.notes ?? []).length > 0 && (
            <p className="faint" style={{ fontSize: 14 }}>Also listed by retire.js without a CVE or advisory id: {(u.notes ?? []).map((n) => n.summary).join('; ')}</p>
          )}
        </details>
      ))}
    </>
  );
}

function rangeText(iv?: [number | null, number | null]): string {
  return iv && iv[0] != null && iv[1] != null ? ` (likely range ${iv[0]}–${iv[1]})` : '';
}

export default function Result({ r }: { r: ScanResult }) {
  const [tab, setTab] = useState<Tab>('findings');
  const [proof, setProof] = useState<Proof | null>(null);
  const s = r.summary;
  const leakEvents = r.leaks.leaks.filter((e) => !e.first_party);

  const openFinding = (f: Finding) => {
    const leak = leakEvents.find((e) => f.request_ids.includes(e.request_id));
    setProof({ scanId: r.scan_id, requestIds: f.request_ids, title: f.title, leak, canaries: r.leaks.canaries });
  };

  const tabs: [Tab, string, number | null][] = [
    ['findings', 'Findings', r.findings.length],
    ['replay', 'Leak replay', leakEvents.length],
    ['network', 'ID-sharing map', r.graph.edges.filter((e) => e.kind === 'shared_id').length],
    ['companies', 'Companies', s.third_parties],
    ['security', 'Security', r.findings.filter((f) => SECURITY_CODES.has(f.code)).length],
  ];

  return (
    <>
      <section className="case-head">
        <div>
          <p className="eyebrow">Case file · {new Date(r.created_at * 1000).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' })} · {r.mode === 'full' ? 'thorough' : 'quick'} scan</p>
          <h1 style={{ marginTop: 10 }}>{r.site}</h1>
          <p className="url">{r.url}</p>
          <Verdict r={r} />
          {r.status === 'done' && (
            <div className="case-actions">
              <a className="btn ghost small" href={`/api/scans/${encodeURIComponent(r.scan_id)}/evidence`} download>Download evidence (.zip)</a>
              <p className="hint">HAR of every request, screenshots, raw data and a SHA-256 manifest (BagIt), for reports and disclosure.</p>
            </div>
          )}
        </div>
        {r.screenshot_sha256 && (
          <figure className="shot" style={{ margin: 0 }}>
            <img src={api.blobUrl(r.screenshot_sha256)} alt={`What ${r.site} looked like during the scan`} />
          </figure>
        )}
      </section>
      <div className="ledger">
        <div><b>{s.third_parties}</b><span>other domains</span></div>
        <div><b>{s.trackers}</b><span>tracking domains</span></div>
        <div><b>{s.companies}</b><span>companies</span></div>
        <div className={s.leaks ? 'hot' : ''}><b>{s.leak_recipients}</b><span>received your test details</span></div>
        <div className={s.shared_id_edges && r.mode === 'full' ? 'hot' : ''}><b>{s.shared_id_edges}</b><span>{r.mode === 'full' ? 'ID exchanges between companies' : 'possible ID exchanges (unconfirmed)'}</span></div>
        <div><b>{s.consent_banner ? 'Yes' : 'No'}</b><span>cookie banner</span></div>
      </div>
      {r.risk?.validated && r.risk.score != null ? (
        <p className="score-note">
          <b>Risk score {r.risk.score}</b>{rangeText(r.risk.interval?.total)} out of 100.{' '}
          Privacy {r.risk.privacy ?? 'not computed'}{rangeText(r.risk.interval?.privacy)}, security {r.risk.security ?? 'not computed'}{rangeText(r.risk.interval?.security)}.
          {r.risk.validation_note ? ` ${r.risk.validation_note}.` : ''}
          {r.risk.missing?.length ? ` Not included: ${r.risk.missing.join(', ').replace('id_flow', 'ID sharing (quick scan)').replace('leakage', 'form test (not run)')}.` : ''}
        </p>
      ) : (
        <p className="score-note">A 0–100 risk score is not shown yet. Team members are rating sites from the evidence alone, without seeing it, and the score will appear only if their ratings agree with it.</p>
      )}

      <div className="tabs" role="tablist">
        {tabs.map(([k, label, n]) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}>
            {label}{n !== null && <span className="count">{n}</span>}
          </button>
        ))}
      </div>

      {tab === 'findings' && <Findings items={r.findings} onProof={openFinding} />}
      {tab === 'replay' && (
        <LeakReplay r={r} onPick={(e) => setProof({ scanId: r.scan_id, requestIds: [e.request_id], leak: e, canaries: r.leaks.canaries,
          title: `Sent to ${who(e.recipient_owner, e.recipient_domain)}` })} />
      )}
      {tab === 'network' && (
        <NetworkGraph r={r} onEdgeProof={(ids, title) => setProof({ scanId: r.scan_id, requestIds: ids, title, canaries: [] })} />
      )}
      {tab === 'companies' && <Companies r={r} />}
      {tab === 'security' && (
        <>
          <SecurityChecksView r={r} onProof={(ids, title) => setProof({ scanId: r.scan_id, requestIds: ids, title, canaries: [] })} />
          <Security libs={r.libraries ?? []} />
        </>
      )}

      {proof && <ProofDrawer proof={proof} onClose={() => setProof(null)} />}
    </>
  );
}
