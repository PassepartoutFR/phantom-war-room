import { useEffect, useState, useCallback } from 'react';
import { computeGrade } from '../utils/security';

const API = import.meta.env.DEV ? 'http://localhost:8765' : '';

export default function HistoryDrawer({ open, onClose }) {
  const [sessions, setSessions] = useState([]);
  const [reports, setReports] = useState({}); // id -> {grade, score, counts}
  const [pickA, setPickA] = useState(null);
  const [pickB, setPickB] = useState(null);
  const [cmp, setCmp] = useState(null);
  const [busy, setBusy] = useState(false);

  const loadSessions = useCallback(async () => {
    try {
      const res = await fetch(`${API}/api/sessions`);
      const data = await res.json();
      setSessions(data);
      // enrichir avec grade/score via report (léger, parallèle)
      const entries = await Promise.all(
        data.slice(0, 12).map(async (s) => {
          try {
            const r = await fetch(`${API}/api/sessions/${s.id}/report`).then((x) => x.json());
            const rs = r.risk_summary || {};
            const g = computeGrade(rs.counts || {}, rs.score);
            return [s.id, { grade: rs.grade || g.grade, color: g.color, score: rs.score, counts: rs.counts || {} }];
          } catch {
            return [s.id, null];
          }
        }),
      );
      setReports(Object.fromEntries(entries.filter(([, v]) => v)));
    } catch {
      setSessions([]);
    }
  }, []);

  useEffect(() => {
    if (open) {
      loadSessions();
      setCmp(null); setPickA(null); setPickB(null);
    }
  }, [open, loadSessions]);

  const runCompare = async () => {
    if (!pickA || !pickB || pickA === pickB) return;
    setBusy(true);
    try {
      const res = await fetch(`${API}/api/sessions/compare?a=${pickA}&b=${pickB}`);
      setCmp(await res.json());
    } catch {
      setCmp({ error: 'Comparaison impossible' });
    } finally {
      setBusy(false);
    }
  };

  if (!open) return null;

  const fmtDate = (iso) => {
    if (!iso) return '—';
    try { return new Date(iso).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' }); }
    catch { return iso; }
  };

  return (
    <div className="drawer-overlay" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()}>
        <div className="drawer__head">
          <span className="drawer__title">HISTORIQUE & DIFF</span>
          <button type="button" className="drawer__close" onClick={onClose}>✕</button>
        </div>
        <div className="drawer__body">
          <p className="drawer__hint">
            Sélectionne un scan <strong style={{ color: 'var(--info)' }}>A</strong> (ancien) et un
            scan <strong style={{ color: 'var(--accent)' }}>B</strong> (récent) pour mesurer
            l'évolution de la posture.
          </p>

          {pickA && pickB && pickA !== pickB && (
            <button type="button" className="primary" onClick={runCompare} disabled={busy} style={{ width: '100%', marginBottom: 12 }}>
              {busy ? 'Comparaison…' : 'Comparer A → B'}
            </button>
          )}

          {cmp && !cmp.error && <CompareResult cmp={cmp} />}
          {cmp?.error && <p className="drawer__hint" style={{ color: 'var(--danger)' }}>{cmp.error}</p>}

          {sessions.length === 0 && (
            <p className="drawer__hint">Aucune session enregistrée. Lance un scan d'abord.</p>
          )}

          {sessions.map((s) => {
            const r = reports[s.id];
            const grade = r?.grade || '—';
            const color = r?.color || 'var(--muted)';
            return (
              <div key={s.id} className="sess-row">
                <span className="sess-row__grade" style={{ color }}>{grade}</span>
                <div className="sess-row__main">
                  <div className="sess-row__target">{tryHost(s.target)}</div>
                  <div className="sess-row__meta">
                    {fmtDate(s.started_at)} · {s.mode} · {s.status}
                    {r?.score != null && ` · ${r.score}/100`}
                  </div>
                </div>
                <div className="sess-row__counts">
                  <span style={{ color: 'var(--critical)' }}>{r?.counts?.critical || 0}C</span>
                  <span style={{ color: 'var(--high)' }}>{r?.counts?.high || 0}H</span>
                  <span style={{ color: 'var(--muted)' }}>{s.vuln_count}v</span>
                </div>
                <button
                  type="button"
                  className={`sess-row__pick ${pickA === s.id ? 'sess-row__pick--a' : ''}`}
                  onClick={() => setPickA(s.id)}
                >A</button>
                <button
                  type="button"
                  className={`sess-row__pick ${pickB === s.id ? 'sess-row__pick--b' : ''}`}
                  onClick={() => setPickB(s.id)}
                >B</button>
              </div>
            );
          })}
        </div>
      </aside>
    </div>
  );
}

function CompareResult({ cmp }) {
  const delta = cmp.score_delta || 0;
  const verdictColor = cmp.verdict === 'amélioration' ? 'var(--ok)'
    : cmp.verdict === 'régression' ? 'var(--critical)' : 'var(--muted)';
  return (
    <div className="compare">
      <div className="compare__head">
        <span className="compare__verdict" style={{ color: verdictColor }}>
          {cmp.verdict?.toUpperCase()}
        </span>
        <span className="compare__delta" style={{ color: verdictColor, marginLeft: 'auto' }}>
          {delta > 0 ? '+' : ''}{delta} pts
        </span>
      </div>
      <div className="compare__grades" style={{ marginBottom: 10 }}>
        <span style={{ color: cmp.grade_before?.color }}>{cmp.grade_before?.grade}</span>
        <span className="compare__arrow">→</span>
        <span style={{ color: cmp.grade_after?.color }}>{cmp.grade_after?.grade}</span>
        <span style={{ fontSize: 9, color: 'var(--muted)', fontFamily: 'var(--mono)', fontWeight: 400, marginLeft: 8 }}>
          {cmp.score_before} → {cmp.score_after} /100
        </span>
      </div>
      <div className="compare__cols">
        <div className="compare__col">
          <div className="compare__col-n" style={{ color: 'var(--ok)' }}>{cmp.counts?.fixed || 0}</div>
          <div className="compare__col-l">CORRIGÉS</div>
        </div>
        <div className="compare__col">
          <div className="compare__col-n" style={{ color: 'var(--muted)' }}>{cmp.counts?.persisting || 0}</div>
          <div className="compare__col-l">PERSISTANTS</div>
        </div>
        <div className="compare__col">
          <div className="compare__col-n" style={{ color: 'var(--critical)' }}>{cmp.counts?.new || 0}</div>
          <div className="compare__col-l">NOUVEAUX</div>
        </div>
      </div>
    </div>
  );
}

function tryHost(url) {
  try { return new URL(url).host; } catch { return url || 'cible inconnue'; }
}
