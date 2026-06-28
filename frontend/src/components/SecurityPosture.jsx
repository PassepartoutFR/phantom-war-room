import PanelChrome from './PanelChrome';
import { computeGrade, owaspCoverage, OWASP_TOP10 } from '../utils/security';

const SEV = [
  { key: 'critical', label: 'CRITICAL', color: 'var(--critical)' },
  { key: 'high', label: 'HIGH', color: 'var(--high)' },
  { key: 'medium', label: 'MEDIUM', color: 'var(--medium)' },
  { key: 'low', label: 'LOW', color: 'var(--info)' },
  { key: 'info', label: 'INFO', color: 'var(--muted)' },
];

const CAT_COLOR = {
  A02: 'var(--high)', A03: 'var(--critical)', A05: 'var(--medium)',
  A06: 'var(--high)', A08: 'var(--info)', A01: 'var(--warn)',
};

export default function SecurityPosture({ heatmap, vulns = [] }) {
  const counts = heatmap || {};
  const score = counts.score;
  const hasData = score != null || vulns.length > 0;
  const g = heatmap?.grade
    ? { grade: heatmap.grade, color: heatmap.grade_color || computeGrade(counts, score).color, label: heatmap.grade_label || computeGrade(counts, score).label }
    : computeGrade(counts, score);

  const pct = score == null ? 100 : Math.max(0, Math.min(100, score));
  const R = 44;
  const C = 2 * Math.PI * R;
  const dash = (pct / 100) * C;

  const max = Math.max(...SEV.map((s) => counts[s.key] || 0), 1);
  const owasp = owaspCoverage(vulns);

  return (
    <PanelChrome title="POSTURE DE SÉCURITÉ" badge={hasData ? g.grade : 'IDLE'}>
      <div className="posture">
        <div className="posture__top">
          <div className="posture__gauge">
            <svg width="100" height="100" viewBox="0 0 100 100">
              <circle cx="50" cy="50" r={R} fill="none" stroke="rgba(255,255,255,0.06)" strokeWidth="7" />
              <circle
                cx="50" cy="50" r={R} fill="none"
                stroke={g.color} strokeWidth="7" strokeLinecap="round"
                strokeDasharray={`${dash} ${C}`}
                style={{ transition: 'stroke-dasharray 0.8s ease, stroke 0.6s ease', filter: `drop-shadow(0 0 6px ${g.color})` }}
              />
            </svg>
            <div className="posture__gauge-center">
              <span className="posture__grade" style={{ color: g.color }}>{hasData ? g.grade : '—'}</span>
              <span className="posture__grade-sub">GRADE</span>
            </div>
          </div>

          <div className="posture__side">
            <div>
              <span className="posture__score-big" style={{ color: g.color }}>{score ?? '—'}</span>
              <span className="posture__score-unit">/100</span>
            </div>
            <div className="posture__risk" style={{ color: g.color }}>
              {counts.risk_level || (hasData ? 'EN COURS' : 'IDLE')}
            </div>
            <div className="posture__label">{hasData ? g.label : 'Lance un scan pour évaluer la posture'}</div>
            {hasData && (
              <div className="posture__metrics">
                <span title="CVSS le plus élevé">CVSS max <b style={{ color: g.color }}>{Number(counts.max_cvss || 0).toFixed(1)}</b></span>
                <span title="Findings re-testés et reproduits">✓ <b style={{ color: 'var(--ok)' }}>{counts.validated || 0}</b> validés</span>
              </div>
            )}
          </div>
        </div>

        <div className="posture__bars">
          {SEV.map((s) => {
            const n = counts[s.key] || 0;
            return (
              <div key={s.key} className="posture__bar-row">
                <span className="posture__bar-label" style={{ color: s.color }}>{s.label}</span>
                <div className="posture__bar-track">
                  <div className="posture__bar-fill" style={{ width: `${(n / max) * 100}%`, background: s.color }} />
                </div>
                <span className="posture__bar-count" style={{ color: n ? s.color : 'var(--muted)' }}>{n}</span>
              </div>
            );
          })}
        </div>

        <div className="owasp">
          <span className="owasp__title">COUVERTURE OWASP TOP 10</span>
          <div className="owasp__grid">
            {owasp.map((o) => {
              const hit = o.count > 0;
              const color = CAT_COLOR[o.id] || 'var(--high)';
              return (
                <div
                  key={o.id}
                  className={`owasp__cell ${hit ? 'owasp__cell--hit' : ''}`}
                  style={hit ? { '--cc': color } : undefined}
                  title={`${o.code} — ${o.name}${hit ? ` · ${o.count} finding(s)` : ' · aucun finding'}`}
                >
                  <span className="owasp__cell-id" style={hit ? { color } : undefined}>{o.id}</span>
                  <span className="owasp__cell-n">{hit ? o.count : '·'}</span>
                </div>
              );
            })}
          </div>
          <div className="owasp__legend">
            <span><i className="owasp__dot" style={{ background: 'var(--high)' }} /> finding détecté</span>
            <span><i className="owasp__dot" style={{ background: 'rgba(255,255,255,0.1)' }} /> aucun</span>
          </div>
        </div>
      </div>
    </PanelChrome>
  );
}
