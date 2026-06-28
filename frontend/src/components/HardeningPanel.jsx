import { useState, useCallback } from 'react';
import PanelChrome from './PanelChrome';

const API = import.meta.env.DEV ? 'http://localhost:8765' : '';

const FLAVORS = [
  { id: 'caddy', label: 'Caddy', ext: 'Caddyfile' },
  { id: 'nginx', label: 'nginx', ext: 'nginx.conf' },
  { id: 'apache', label: 'Apache', ext: 'apache.conf' },
  { id: 'htaccess', label: '.htaccess', ext: '.htaccess' },
];

export default function HardeningPanel({ sessionId, scanning }) {
  const [flavor, setFlavor] = useState('caddy');
  const [code, setCode] = useState('');
  const [status, setStatus] = useState('');
  const [loading, setLoading] = useState(false);

  const load = useCallback(async (fl) => {
    if (!sessionId) return;
    setLoading(true);
    setStatus('');
    try {
      const res = await fetch(`${API}/api/sessions/${sessionId}/hardening?flavor=${fl}`);
      if (!res.ok) throw new Error();
      setCode(await res.text());
    } catch {
      setStatus('Génération impossible');
      setCode('');
    } finally {
      setLoading(false);
    }
  }, [sessionId]);

  const onFlavor = (fl) => {
    setFlavor(fl);
    load(fl);
  };

  const copy = async () => {
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
      setStatus('Config copiée — colle-la dans ton reverse-proxy');
    } catch {
      setStatus('Erreur copie');
    }
  };

  const download = () => {
    if (!code) return;
    const meta = FLAVORS.find((f) => f.id === flavor);
    const blob = new Blob([code], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `phantom-${flavor}.txt`;
    a.click();
    URL.revokeObjectURL(a.href);
    setStatus(`${meta.ext} téléchargé`);
  };

  return (
    <PanelChrome title="DURCISSEMENT — FIX" badge={sessionId ? 'READY' : null}>
      <div className="harden">
        <div className="harden__tabs">
          {FLAVORS.map((f) => (
            <button
              key={f.id}
              type="button"
              className={`harden__tab ${flavor === f.id ? 'harden__tab--on' : ''}`}
              onClick={() => onFlavor(f.id)}
              disabled={!sessionId || scanning}
            >
              {f.label}
            </button>
          ))}
        </div>

        <pre className={`harden__code ${!code ? 'harden__code--empty' : ''}`}>
          {loading
            ? 'Génération…'
            : code
              ? code
              : sessionId
                ? 'Choisis un format pour générer la config de durcissement (headers + blocage des chemins sensibles + correctifs applicatifs).'
                : 'Lance un scan, puis génère ici la config qui corrige tous les findings.'}
        </pre>

        <div className="harden__actions">
          <button type="button" className="primary" onClick={copy} disabled={!code} style={{ flex: 1 }}>
            Copier la config
          </button>
          <button type="button" onClick={download} disabled={!code}>↓</button>
        </div>
        {status && <p className="harden__status">{status}</p>}
      </div>
    </PanelChrome>
  );
}
