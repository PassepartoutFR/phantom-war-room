const PROVIDER_COLORS = {
  grok: '#e8e8e8',
  claude: '#d4a574',
  ollama: '#5eead4',
};

import PanelChrome from './PanelChrome';

export default function AIBrain({ events }) {
  const traces = events
    .filter((e) => e.type === 'ai_reasoning' || e.type === 'payload_generated')
    .slice(0, 25);

  return (
    <PanelChrome title="AI BRAIN — REASONING" badge={traces.length || null} style={{ height: '100%' }}>
      <div style={styles.list}>
        {traces.length === 0 && (
          <div style={styles.empty}>L'IA analysera les endpoints au lancement du scan…</div>
        )}
        {traces.map((ev, i) => {
          if (ev.type === 'ai_reasoning') {
            const d = ev.data;
            return (
              <div key={i} style={styles.trace}>
                <div style={styles.traceHead}>
                  <span style={{ color: PROVIDER_COLORS[d.provider] || 'var(--accent)' }}>
                    {d.provider?.toUpperCase()}
                  </span>
                  <span style={styles.conf}>{Math.round((d.confidence || 0) * 100)}%</span>
                  <span style={styles.vulnType}>{d.vuln_type}</span>
                </div>
                <p style={styles.reasoning}>{d.reasoning}</p>
                <div style={styles.url}>{d.url}</div>
              </div>
            );
          }
          const d = ev.data;
          return (
            <div key={i} style={{ ...styles.trace, borderLeftColor: 'var(--danger)' }}>
              <div style={styles.traceHead}>
                <span style={{ color: 'var(--danger)' }}>PAYLOAD #{d.mutation}</span>
                <span style={styles.vulnType}>{d.vuln_type}</span>
              </div>
              <code style={styles.payload}>{d.payload}</code>
              {d.param && <span style={styles.param}>param: {d.param}</span>}
            </div>
          );
        })}
      </div>
    </PanelChrome>
  );
}

const styles = {
  list: { height: '100%', overflow: 'auto' },
  empty: { padding: 20, color: 'var(--muted)', textAlign: 'center', fontSize: 11 },
  trace: {
    padding: '10px 12px',
    marginBottom: 8,
    background: 'rgba(255,255,255,0.02)',
    border: '1px solid var(--border)',
    borderLeft: '3px solid var(--accent)',
    borderRadius: 8,
  },
  traceHead: { display: 'flex', gap: 10, alignItems: 'center', marginBottom: 6, fontSize: 10 },
  conf: { color: 'var(--muted)' },
  vulnType: { marginLeft: 'auto', color: 'var(--warn)', fontSize: 9 },
  reasoning: { fontSize: 11, lineHeight: 1.55, color: 'var(--text)' },
  url: { fontSize: 9, color: 'var(--muted)', marginTop: 6 },
  payload: {
    display: 'block',
    fontSize: 11,
    color: 'var(--danger)',
    wordBreak: 'break-all',
    marginTop: 4,
  },
  param: { fontSize: 9, color: 'var(--muted)', marginTop: 4, display: 'block' },
};