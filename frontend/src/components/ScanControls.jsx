import { useEffect, useState } from 'react';

const API = import.meta.env.DEV ? 'http://localhost:8765' : '';

export default function ScanControls({ onStart, onStop, scanning, deepEyeAvailable }) {
  const [targets, setTargets] = useState([]);
  const [selected, setSelected] = useState('phantom');
  const [targetUrl, setTargetUrl] = useState('http://127.0.0.1:8765');
  const [mode, setMode] = useState('live');

  useEffect(() => {
    fetch(`${API}/api/targets`)
      .then((r) => r.json())
      .then(setTargets)
      .catch(() => {});
  }, []);

  const onSelectTarget = (id) => {
    setSelected(id);
    const t = targets.find((x) => x.id === id);
    if (t) setTargetUrl(t.url);
  };

  return (
    <div style={styles.panel}>
      <div style={styles.title}>Contrôle — scan réel</div>

      <label style={styles.label}>Projet / cible</label>
      <select
        value={selected}
        onChange={(e) => onSelectTarget(e.target.value)}
        style={styles.select}
      >
        {targets.map((t) => (
          <option key={t.id} value={t.id}>
            {t.online ? '🟢' : '🔴'} {t.name}
          </option>
        ))}
        <option value="custom">✏️ URL personnalisée</option>
      </select>

      {selected !== 'custom' && targets.find((t) => t.id === selected) && (
        <p style={styles.desc}>
          {targets.find((t) => t.id === selected)?.description}
          {!targets.find((t) => t.id === selected)?.online && (
            <span style={styles.offline}> — hors ligne (démarre ce serveur local)</span>
          )}
        </p>
      )}

      <input
        value={targetUrl}
        onChange={(e) => { setTargetUrl(e.target.value); setSelected('custom'); }}
        placeholder="http://127.0.0.1:8765"
        required
        style={styles.input}
      />

      <select value={mode} onChange={(e) => setMode(e.target.value)} style={styles.select}>
        <option value="live">Live — HTTP réel (recommandé)</option>
        <option value="demo">Demo — simulation</option>
        {deepEyeAvailable && <option value="deep">Deep Eye — scan complet</option>}
      </select>

      <div style={styles.actions}>
        <button
          type="button"
          className="primary"
          disabled={scanning}
          onClick={() => onStart(targetUrl, mode)}
        >
          {scanning ? 'Scan en cours…' : 'Lancer scan'}
        </button>
        <button type="button" className="danger" onClick={onStop} disabled={!scanning}>
          Stop
        </button>
      </div>

      <p style={styles.hint}>
        Mode <strong>live</strong> : crawl réel, headers, chemins sensibles, injections, JWT, CVE.
        Commence par le PHANTOM self-scan (:8765), ou saisis l'URL d'une cible
        que tu es <strong>autorisé</strong> à tester.
      </p>
    </div>
  );
}

const styles = {
  panel: { padding: 14, borderBottom: '1px solid var(--border)' },
  title: {
    fontSize: 10, color: 'var(--muted)', letterSpacing: '0.14em',
    marginBottom: 10, fontWeight: 600,
  },
  label: { fontSize: 10, color: 'var(--muted)', marginBottom: 4, display: 'block' },
  form: { display: 'flex', flexDirection: 'column', gap: 8 },
  input: { width: '100%', marginBottom: 8 },
  select: { width: '100%', marginBottom: 8 },
  actions: { display: 'flex', gap: 8 },
  hint: { fontSize: 10, color: 'var(--muted)', marginTop: 8, lineHeight: 1.5 },
  desc: { fontSize: 10, color: 'var(--muted)', marginBottom: 8, lineHeight: 1.4 },
  offline: { color: 'var(--danger)' },
};