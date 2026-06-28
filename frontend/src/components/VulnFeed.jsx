import { useState, useMemo, useCallback } from 'react';
import PanelChrome from './PanelChrome';
import { remediationFor } from '../utils/security';

function cvssColor(s) {
  if (s >= 9) return 'var(--critical)';
  if (s >= 7) return 'var(--high)';
  if (s >= 4) return 'var(--medium)';
  if (s > 0) return 'var(--info)';
  return 'var(--muted)';
}

const SEV = {
  critical: { color: 'var(--critical)', bg: 'rgba(244,63,94,0.12)', rank: 0 },
  high: { color: 'var(--high)', bg: 'rgba(251,146,60,0.12)', rank: 1 },
  medium: { color: 'var(--medium)', bg: 'rgba(250,204,21,0.1)', rank: 2 },
  low: { color: 'var(--info)', bg: 'rgba(96,165,250,0.1)', rank: 3 },
  info: { color: 'var(--muted)', bg: 'rgba(148,163,184,0.08)', rank: 4 },
};

const CAT_COLORS = {
  headers: '#60a5fa', cookies: '#f472b6', cors: '#a78bfa', injection: '#f87171',
  secrets: '#ef4444', 'sensitive-data': '#dc2626', misconfiguration: '#fb923c',
  'information-disclosure': '#fbbf24', redirect: '#34d399', api: '#818cf8',
  discovery: '#94a3b8', dependencies: '#fb923c', transport: '#22d3ee',
  integrity: '#a78bfa',
};

const SEV_FILTERS = ['critical', 'high', 'medium', 'low', 'info'];

export default function VulnFeed({ events }) {
  const [sevFilter, setSevFilter] = useState(new Set());
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState(new Set());

  const vulns = useMemo(
    () => events.filter((e) => e.type === 'vuln_found'),
    [events],
  );

  const counts = useMemo(() => {
    const c = {};
    vulns.forEach((e) => { const s = e.data?.severity; if (s) c[s] = (c[s] || 0) + 1; });
    return c;
  }, [vulns]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return vulns
      .filter((e) => sevFilter.size === 0 || sevFilter.has(e.data?.severity))
      .filter((e) => {
        if (!q) return true;
        const d = e.data || {};
        return `${d.type} ${d.url} ${d.evidence} ${d.category} ${d.owasp} ${(d.tags || []).join(' ')}`
          .toLowerCase().includes(q);
      })
      .sort((a, b) => (SEV[a.data?.severity]?.rank ?? 9) - (SEV[b.data?.severity]?.rank ?? 9));
  }, [vulns, sevFilter, query]);

  const toggleSev = (s) => {
    setSevFilter((prev) => {
      const next = new Set(prev);
      next.has(s) ? next.delete(s) : next.add(s);
      return next;
    });
  };

  const toggleExpand = (i) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      next.has(i) ? next.delete(i) : next.add(i);
      return next;
    });
  };

  const copyPoc = useCallback((e, poc) => {
    e.stopPropagation();
    navigator.clipboard?.writeText(poc).catch(() => {});
  }, []);

  return (
    <PanelChrome title="VULN FEED" badge={vulns.length || null} noPad style={{ height: '100%' }}>
      <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
        <div className="vfilter">
          {SEV_FILTERS.map((s) => (
            <button
              key={s}
              type="button"
              className={`vfilter__chip vfilter__chip--sev ${sevFilter.has(s) ? 'vfilter__chip--on' : ''}`}
              style={sevFilter.has(s) ? { background: SEV[s].color, borderColor: SEV[s].color } : { color: SEV[s].color }}
              onClick={() => toggleSev(s)}
            >
              {s.slice(0, 4).toUpperCase()} {counts[s] || 0}
            </button>
          ))}
          <input
            className="vfilter__search"
            placeholder="filtrer…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        <div style={styles.list}>
          {vulns.length === 0 && <div style={styles.empty}>Aucune vulnérabilité détectée</div>}
          {vulns.length > 0 && filtered.length === 0 && (
            <div style={styles.empty}>Aucun finding ne correspond au filtre</div>
          )}
          {filtered.map((ev, i) => {
            const d = ev.data;
            const sev = SEV[d.severity] || SEV.low;
            const catColor = CAT_COLORS[d.category] || 'var(--muted)';
            // clé stable (pas l'index) — le tri/filtre ne doit pas déplacer l'état déplié
            const k = `${d.type}|${d.url}|${d.signature || ''}|${d.param || ''}|${d.payload || ''}`;
            const open = expanded.has(k);
            const rem = open ? remediationFor(d) : null;
            return (
              <div
                key={`${k}#${i}`}
                className="vuln-card"
                style={{ ...styles.card, background: sev.bg, borderColor: sev.color + '44' }}
                onClick={() => toggleExpand(k)}
              >
                <div style={styles.cardHead}>
                  <span style={{ ...styles.badge, color: sev.color, borderColor: sev.color + '66' }}>
                    {d.severity?.toUpperCase()}
                  </span>
                  {d.cvss > 0 && (
                    <span style={{ ...styles.cvss, color: cvssColor(d.cvss), borderColor: cvssColor(d.cvss) + '66' }}>
                      {Number(d.cvss).toFixed(1)}
                    </span>
                  )}
                  {d.validated && <span style={styles.validated} title="Re-testé et reproduit">✓ VALIDÉ</span>}
                  <span style={styles.type}>{d.type}</span>
                  {d.cve && <span style={styles.cve}>{d.cve}</span>}
                </div>
                <div style={styles.meta}>
                  {d.category && (
                    <span style={{ ...styles.catBadge, color: catColor, borderColor: catColor + '55' }}>
                      {d.category}
                    </span>
                  )}
                  {d.owasp && <span style={styles.owasp}>{d.owasp}</span>}
                  {d.detector && <span style={styles.detector}>{d.detector}</span>}
                </div>
                <div style={styles.url}>{d.url}</div>
                {d.evidence && <p style={styles.evidence}>{d.evidence}</p>}
                {d.payload && <code style={styles.payload}>{d.payload}</code>}
                {d.tags?.length > 0 && (
                  <div style={styles.tags}>
                    {d.tags.slice(0, 4).map((t, ti) => <span key={`${t}-${ti}`} style={styles.tag}>{t}</span>)}
                  </div>
                )}

                {open && (
                  <div onClick={(e) => e.stopPropagation()}>
                    {(d.request || d.response || d.poc || d.cvss > 0) && (
                      <div className="vuln-card__proof">
                        {d.cvss > 0 && (
                          <div className="vuln-card__proof-row">
                            <span className="vuln-card__proof-k">CVSS</span>
                            <span style={{ color: cvssColor(d.cvss), fontWeight: 700 }}>{Number(d.cvss).toFixed(1)}</span>
                            <code className="vuln-card__vector">{d.cvss_vector}</code>
                          </div>
                        )}
                        {d.request && (
                          <div className="vuln-card__proof-row">
                            <span className="vuln-card__proof-k">REQ</span>
                            <code className="vuln-card__proof-v">{d.request}</code>
                          </div>
                        )}
                        {d.response && (
                          <div className="vuln-card__proof-row">
                            <span className="vuln-card__proof-k">RES</span>
                            <code className="vuln-card__proof-v">{d.response}</code>
                          </div>
                        )}
                        {(d.cve_refs?.length > 0 || d.references?.length > 0) && (
                          <div className="vuln-card__proof-row">
                            <span className="vuln-card__proof-k">CVE</span>
                            <span className="vuln-card__cves">
                              {(d.cve_refs || []).map((c) => (
                                <a
                                  key={c}
                                  href={`https://nvd.nist.gov/vuln/detail/${c}`}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="vuln-card__cve-link"
                                >{c}</a>
                              ))}
                            </span>
                          </div>
                        )}
                        {d.poc && (
                          <div className="vuln-card__poc">
                            <code className="vuln-card__poc-code">{d.poc}</code>
                            <button type="button" className="vuln-card__poc-copy" onClick={(e) => copyPoc(e, d.poc)}>copier</button>
                          </div>
                        )}
                      </div>
                    )}
                    {rem && (
                      <div className="vuln-card__fix">
                        <div className="vuln-card__fix-head">
                          <span className="vuln-card__fix-prio">{rem.prio}</span>
                          <span className="vuln-card__fix-title">⛨ {rem.title}</span>
                        </div>
                        {rem.note && <div className="vuln-card__fix-note">{rem.note}</div>}
                        {rem.code && <code className="vuln-card__fix-code">{rem.code}</code>}
                      </div>
                    )}
                  </div>
                )}
                {!open && <div className="vuln-card__expand">▸ preuve · CVSS · PoC · correctif</div>}
              </div>
            );
          })}
        </div>
      </div>
    </PanelChrome>
  );
}

const styles = {
  list: { flex: 1, overflow: 'auto', padding: 8 },
  empty: { padding: 20, color: 'var(--muted)', textAlign: 'center', fontSize: 11 },
  card: { padding: 10, marginBottom: 8, border: '1px solid', borderRadius: 8 },
  cardHead: { display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 },
  badge: { fontSize: 9, fontWeight: 700, padding: '2px 6px', border: '1px solid', borderRadius: 4, letterSpacing: '0.08em' },
  cvss: { fontSize: 9, fontWeight: 800, padding: '2px 6px', border: '1px solid', borderRadius: 4, fontFamily: 'var(--mono)' },
  validated: { fontSize: 8, fontWeight: 800, padding: '2px 6px', borderRadius: 4, color: '#04130f', background: 'var(--ok)', letterSpacing: '0.06em' },
  type: { fontSize: 11, fontWeight: 600 },
  cve: { marginLeft: 'auto', fontSize: 9, color: 'var(--muted)' },
  meta: { display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4, flexWrap: 'wrap' },
  catBadge: { fontSize: 8, fontWeight: 600, padding: '1px 5px', border: '1px solid', borderRadius: 3, textTransform: 'uppercase', letterSpacing: '0.06em' },
  owasp: { fontSize: 8, color: 'var(--muted)', fontFamily: 'monospace' },
  detector: { fontSize: 8, color: 'var(--muted)', fontStyle: 'italic' },
  url: { fontSize: 10, color: 'var(--muted)', marginBottom: 4, wordBreak: 'break-all' },
  evidence: { fontSize: 10, color: 'var(--text)', lineHeight: 1.4 },
  payload: { display: 'block', fontSize: 10, color: 'var(--danger)', marginTop: 4, wordBreak: 'break-all' },
  tags: { display: 'flex', gap: 4, marginTop: 6, flexWrap: 'wrap' },
  tag: { fontSize: 8, padding: '1px 4px', background: 'rgba(255,255,255,0.04)', borderRadius: 3, color: 'var(--muted)' },
};
