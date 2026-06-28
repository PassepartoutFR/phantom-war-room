import PanelChrome from './PanelChrome';

const REL = {
  redirect: { label: 'REDIRECT', color: '#fbbf24' },
  js_reference: { label: 'JS/API', color: '#60a5fa' },
  cors_origin: { label: 'CORS', color: '#a78bfa' },
};

export default function NetworkConnections({ stats }) {
  const { connections, redirect } = stats;

  return (
    <PanelChrome title="NETWORK TOPOLOGY" badge={connections.length || null}>
      <div className="net-topo">
        {redirect && (
          <div className="net-topo__chain">
            <span className="net-topo__chain-label">REDIRECT CHAIN</span>
            <div className="net-topo__chain-flow">
              <span className="net-topo__node net-topo__node--src">
                {tryHost(redirect.requested)}
              </span>
              <span className="net-topo__arrow">→</span>
              <span className="net-topo__node net-topo__node--dst">
                {tryHost(redirect.final)}
              </span>
              <span className="net-topo__hops">{redirect.hops} hop(s)</span>
            </div>
          </div>
        )}

        {connections.length === 0 && !redirect && (
          <div className="net-topo__empty">Aucune connexion externe détectée</div>
        )}

        <div className="net-topo__list">
          {connections.map((c, i) => {
            const meta = REL[c.relation] || { label: 'EXT', color: '#fb923c' };
            return (
              <div key={`${c.host}-${i}`} className="net-topo__item">
                <span
                  className="net-topo__rel"
                  style={{ color: meta.color, borderColor: meta.color + '44' }}
                >
                  {meta.label}
                </span>
                <div className="net-topo__info">
                  <span className="net-topo__host">{c.host}</span>
                  {c.from && (
                    <span className="net-topo__from">depuis {shortPath(c.from)}</span>
                  )}
                </div>
                {c.count > 1 && <span className="net-topo__count">×{c.count}</span>}
              </div>
            );
          })}
        </div>
      </div>
    </PanelChrome>
  );
}

function tryHost(url) {
  try { return new URL(url).host; } catch { return url; }
}

function shortPath(url) {
  try { return new URL(url).pathname.slice(0, 30); } catch { return url?.slice(0, 30); }
}