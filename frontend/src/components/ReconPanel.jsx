import PanelChrome from './PanelChrome';

const KIND_ICON = {
  tech: '⚙',
  geo: '🌐',
  redirect: '↪',
  headers_ok: '✓',
  soft404: '◎',
  response: '◈',
  defense: '🛡',
  error: '✕',
};

export default function ReconPanel({ events }) {
  const findings = events.filter((e) => e.type === 'recon_finding');

  return (
    <PanelChrome title="RECON INTEL" badge={findings.length || null}>
      <div className="recon-panel">
        {findings.length === 0 && (
          <div className="recon-panel__empty">Reconnaissance en attente…</div>
        )}
        {findings.map((ev, i) => {
          const d = ev.data;
          const icon = KIND_ICON[d.kind] || '•';
          return (
            <div key={i} className={`recon-panel__item recon-panel__item--${d.kind}`}>
              <span className="recon-panel__icon">{icon}</span>
              <div className="recon-panel__body">
                <span className="recon-panel__kind">{d.kind}</span>
                <span className="recon-panel__detail">{d.detail}</span>
              </div>
            </div>
          );
        })}
      </div>
    </PanelChrome>
  );
}