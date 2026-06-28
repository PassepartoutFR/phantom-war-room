import { useEffect, useRef, useState } from 'react';

// Affiche une alerte éphémère pour chaque nouveau finding critical/high.
export default function ToastStack({ events, sessionId }) {
  const [toasts, setToasts] = useState([]);
  const seen = useRef(new Set());
  const counter = useRef(0);

  // Nouveau scan → on oublie les findings déjà notifiés, sinon une même
  // vuln réapparue dans un scan suivant ne déclencherait plus d'alerte.
  useEffect(() => {
    seen.current.clear();
    setToasts([]);
  }, [sessionId]);

  useEffect(() => {
    const fresh = [];
    events.forEach((e) => {
      if (e.type !== 'vuln_found') return;
      const d = e.data || {};
      if (d.severity !== 'critical' && d.severity !== 'high') return;
      const key = `${d.type}|${d.url}|${d.signature || ''}`;
      if (seen.current.has(key)) return;
      seen.current.add(key);
      fresh.push({ id: ++counter.current, severity: d.severity, type: d.type, url: d.url });
    });
    if (fresh.length) {
      setToasts((prev) => [...prev, ...fresh].slice(-4));
      fresh.forEach((t) => {
        setTimeout(() => {
          setToasts((prev) => prev.filter((x) => x.id !== t.id));
        }, 6000);
      });
    }
  }, [events]);

  if (!toasts.length) return null;

  return (
    <div className="toast-stack">
      {toasts.map((t) => (
        <div
          key={t.id}
          className="toast"
          style={t.severity === 'high' ? { borderColor: 'var(--high)', boxShadow: '0 8px 30px rgba(251,146,60,0.22)' } : undefined}
        >
          <span className="toast__icon">{t.severity === 'critical' ? '⛔' : '⚠️'}</span>
          <div className="toast__body">
            <div className="toast__title" style={t.severity === 'high' ? { color: 'var(--high)' } : undefined}>
              {t.severity === 'critical' ? 'CRITIQUE' : 'HAUTE'} · {t.type}
            </div>
            <div className="toast__msg">{tryPath(t.url)}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

function tryPath(url) {
  try { const u = new URL(url); return u.host + u.pathname; } catch { return url; }
}
