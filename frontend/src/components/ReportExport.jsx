import { useState } from 'react';

const API = import.meta.env.DEV ? 'http://localhost:8765' : '';

export default function ReportExport({ sessionId, scanning }) {
  const [status, setStatus] = useState('');
  const [loading, setLoading] = useState(false);

  if (!sessionId) return null;

  const fetchReport = async (format) => {
    const res = await fetch(`${API}/api/sessions/${sessionId}/report?format=${format}`);
    if (!res.ok) throw new Error('Rapport indisponible');
    return res.text();
  };

  const copyPrompt = async () => {
    setLoading(true);
    setStatus('');
    try {
      const text = await fetchReport('prompt');
      await navigator.clipboard.writeText(text);
      setStatus('Prompt copié — colle dans Claude/Grok/Cursor');
    } catch {
      setStatus('Erreur copie');
    } finally {
      setLoading(false);
    }
  };

  const downloadMd = async () => {
    setLoading(true);
    setStatus('');
    try {
      const text = await fetchReport('md');
      const blob = new Blob([text], { type: 'text/markdown' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `phantom-${sessionId}.md`;
      a.click();
      URL.revokeObjectURL(a.href);
      setStatus('Rapport .md téléchargé');
    } catch {
      setStatus('Erreur téléchargement');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={styles.wrap}>
      <div style={styles.label}>RAPPORT IA</div>
      <div style={styles.body}>
        <p style={styles.desc}>
          Export structuré : findings, surface, correctifs Caddy/nginx, prompt prêt pour une IA.
        </p>
        <div style={styles.actions}>
          <button
            type="button"
            className="primary"
            disabled={scanning || loading}
            onClick={copyPrompt}
            style={{ flex: 1 }}
          >
            Copier prompt IA
          </button>
          <button
            type="button"
            disabled={scanning || loading}
            onClick={downloadMd}
          >
            .md
          </button>
        </div>
        {status && <p style={styles.status}>{status}</p>}
      </div>
    </div>
  );
}

const styles = {
  wrap: { borderTop: '1px solid var(--border)' },
  label: {
    padding: '10px 14px',
    fontSize: 10,
    color: 'var(--muted)',
    letterSpacing: '0.14em',
    borderBottom: '1px solid var(--border)',
  },
  body: { padding: 14 },
  desc: { fontSize: 10, color: 'var(--muted)', lineHeight: 1.5, marginBottom: 10 },
  actions: { display: 'flex', gap: 8 },
  status: { fontSize: 10, color: 'var(--accent)', marginTop: 8 },
};