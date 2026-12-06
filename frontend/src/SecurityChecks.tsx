import { useEffect, useState } from 'react';
import { api, HeaderCheck, ScanResult, ScanRow, ScriptDiff } from './api';

const CHECK_LABEL: Record<string, string> = {
  https: 'HTTPS', hsts: 'HSTS (always HTTPS)', csp: 'Content-Security-Policy', clickjacking: 'Clickjacking protection',
  nosniff: 'X-Content-Type-Options', referrer_policy: 'Referrer-Policy', cookies: 'Cookie flags',
  mixed_content: 'Mixed content', server_disclosure: 'Software versions', landing: 'Landing page',
};
const STATUS_CLASS: Record<HeaderCheck['status'], string> = { fail: 'medium', warn: 'low', info: 'info', pass: 'ok', 'n/a': 'info' };

type OnProof = (ids: string[], title: string) => void;

function Headers({ checks, onProof }: { checks: HeaderCheck[]; onProof: OnProof }) {
  return (
    <div className="table-wrap">
      <table className="table sec-table">
        <thead><tr><th>Check</th><th>Result</th><th>What we saw</th><th>Weakness</th></tr></thead>
        <tbody>
          {checks.map((c) => (
            <tr key={c.check}>
              <td><b>{CHECK_LABEL[c.check] ?? c.check}</b></td>
              <td><span className={`sev ${STATUS_CLASS[c.status]}`}>{c.status}</span></td>
              <td style={{ fontSize: 14 }}>
                {c.detail}
                {c.request_ids.length > 0 && c.status !== 'pass' && (
                  <> <button className="linkish" onClick={() => onProof(c.request_ids, CHECK_LABEL[c.check] ?? c.check)}>show response</button></>
                )}
              </td>
              <td className="mono faint">{[c.cwe, c.owasp?.split(' ')[0]].filter(Boolean).join(' · ') || '–'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Integrity({ r }: { r: ScanResult }) {
  const sec = r.security!;
  if (!sec.sri_recorded) return <p className="empty">This scan is older than the script-integrity check; scan the site again to see it.</p>;
  const sens = sec.sri.filter((i) => i.sensitive.length > 0);
  const shown = sens.length ? sens : sec.sri.filter((i) => i.has_integrity);
  if (shown.length === 0) {
    return <p className="faint">No login or payment page was found among the pages visited, and no third-party script carries an integrity hash.</p>;
  }
  return (
    <>
      <p className="hint" style={{ maxWidth: 760 }}>
        {sens.length
          ? `Third-party scripts on pages with a password or card field (${[...new Set(sens.map((i) => new URL(i.page_url).pathname))].join(', ')}). `
          : 'No login or payment page was found; scripts that carry an integrity hash are listed. '}
        A script without an integrity hash runs whatever its server sends today. Scripts added by other scripts cannot carry one.
      </p>
      <div className="table-wrap">
        <table className="table sec-table">
          <thead><tr><th>Script</th><th>Company domain</th><th>Integrity hash</th><th>How it is added</th></tr></thead>
          <tbody>
            {shown.map((i) => (
              <tr key={i.page_url + i.src}>
                <td className="mono" style={{ wordBreak: 'break-all' }}>{i.src}</td>
                <td>{i.domain}</td>
                <td>{!i.has_integrity ? <span className="sev medium">none</span>
                  : i.integrity_matches === false ? <span className="sev high">does not match</span>
                    : i.integrity_matches ? <span className="sev ok">checked</span> : <span className="sev info">present</span>}</td>
                <td className="faint">{i.static ? 'in the page HTML' : 'by another script'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function Dangling({ r, onProof }: { r: ScanResult; onProof: OnProof }) {
  const ds = r.security!.dangling;
  if (ds.length === 0) return <p className="faint">Every third-party domain the pages asked for answered.</p>;
  return (
    <div className="table-wrap">
      <table className="table sec-table">
        <thead><tr><th>Domain</th><th>Asked for</th><th>Registered?</th><th></th></tr></thead>
        <tbody>
          {ds.map((d) => (
            <tr key={d.domain}>
              <td><b>{d.domain}</b><div className="mono faint" style={{ fontSize: 12 }}>{d.hosts.join(', ')}</div></td>
              <td>{d.resource_types.join(', ')}</td>
              <td style={{ fontSize: 14 }}>
                {d.registered === false ? <span className="sev high">no: anyone can buy it</span>
                  : d.registered ? 'yes' : <span className="faint">not checked</span>}
                {d.rdap_status && <div className="faint" style={{ fontSize: 12 }}>{d.rdap_status}</div>}
              </td>
              <td><button className="linkish" onClick={() => onProof(d.request_ids, `Requests to ${d.domain}`)}>requests</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Changes({ r }: { r: ScanResult }) {
  const [others, setOthers] = useState<ScanRow[] | null>(null);
  const [other, setOther] = useState('');
  const [diff, setDiff] = useState<ScriptDiff | null>(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    api.listSite(r.site).then((rows) => {
      const o = rows.filter((x) => x.scan_id !== r.scan_id);
      setOthers(o);
      const older = o.find((x) => x.created_at < r.created_at);
      setOther((older ?? o[0])?.scan_id ?? '');
    }).catch(() => setOthers([]));
  }, [r.scan_id, r.site, r.created_at]);
  useEffect(() => {
    if (!other) return;
    setDiff(null); setErr('');
    api.diff(r.scan_id, other).then(setDiff).catch((e) => setErr(String(e.message ?? e)));
  }, [r.scan_id, other]);

  if (others === null) return <p className="faint">Looking for earlier scans…</p>;
  if (others.length === 0) return <p className="faint">This is the only scan of {r.site}. Scan it again later to see which scripts changed.</p>;
  const when = (t: number) => new Date(t * 1000).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' });
  return (
    <>
      <label className="hint" style={{ display: 'block' }}>
        Compare with{' '}
        <select value={other} onChange={(e) => setOther(e.target.value)}>
          {others.map((o) => <option key={o.scan_id} value={o.scan_id}>{when(o.created_at)} ({o.mode})</option>)}
        </select>
      </label>
      {err && <p className="empty">{err}</p>}
      {diff && (
        <>
          <p style={{ marginTop: 12 }}>
            {when(diff.time_a)} → {when(diff.time_b)}: <b>{diff.changes.filter((c) => c.status === 'added').length}</b> added,{' '}
            <b>{diff.changes.filter((c) => c.status === 'changed').length}</b> changed,{' '}
            <b>{diff.changes.filter((c) => c.status === 'removed').length}</b> removed, {diff.unchanged} unchanged
            <span className="faint"> on {diff.pages_compared.join(', ') || 'no common pages'}</span>
          </p>
          {diff.alerts.length > 0 && <ul className="alerts">{diff.alerts.map((a) => <li key={a}>{a}</li>)}</ul>}
          {diff.changes.length > 0 && (
            <div className="table-wrap">
              <table className="table sec-table">
                <thead><tr><th>Change</th><th>Script</th><th>Whose</th><th>Pages</th></tr></thead>
                <tbody>
                  {diff.changes.map((c) => (
                    <tr key={c.key + c.status}>
                      <td><span className={`sev ${c.status === 'added' ? 'medium' : c.status === 'changed' ? 'low' : 'info'}`}>{c.status}</span></td>
                      <td className="mono" style={{ wordBreak: 'break-all' }}>
                        {c.url_b ?? c.url_a}
                        {c.status === 'changed' && <div className="faint">{c.size_a} → {c.size_b} bytes</div>}
                      </td>
                      <td>{c.third_party ? c.domain : <span className="faint">site's own</span>}</td>
                      <td>{c.pages.join(', ')}{c.sensitive && <div className="sev high" style={{ display: 'inline-block', marginLeft: 6 }}>login/payment</div>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {diff.header_changes.length > 0 && (
            <ul className="faint" style={{ fontSize: 14 }}>
              {diff.header_changes.map((h) => <li key={h.name}><span className="mono">{h.name}</span>: {h.after == null ? 'removed' : h.before == null ? 'added' : 'changed'}</li>)}
            </ul>
          )}
          {diff.changes.length === 0 && diff.header_changes.length === 0 && <p className="faint">No script or security-header changes on the pages both scans visited.</p>}
        </>
      )}
    </>
  );
}

export default function SecurityChecksView({ r, onProof }: { r: ScanResult; onProof: OnProof }) {
  const sec = r.security;
  if (!sec || sec.headers.length === 0) {
    return <p className="empty">This scan is older than the security checks. Scan the site again to see them.</p>;
  }
  return (
    <>
      <h3 className="sec-h">Browser protections</h3>
      <p className="hint" style={{ maxWidth: 760 }}>
        Read from the landing page's response headers{sec.page_url ? ` (${sec.page_url})` : ''}. These are weaknesses (CWE), not
        vulnerabilities with a CVE, so they carry no CVSS score.
      </p>
      <Headers checks={sec.headers} onProof={onProof} />
      <h3 className="sec-h">Script integrity on login and payment pages</h3>
      <Integrity r={r} />
      <h3 className="sec-h">Dead third-party domains</h3>
      <Dangling r={r} onProof={onProof} />
      <h3 className="sec-h">Changes since an earlier scan</h3>
      <Changes r={r} />
      <h3 className="sec-h">JavaScript libraries with known vulnerabilities</h3>
    </>
  );
}
