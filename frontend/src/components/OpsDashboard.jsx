import PanelChrome from './PanelChrome';

export default function OpsDashboard({ stats, heatmap }) {
  const { counts, categories, sources, statusCodes, summary, durationMs } = stats;

  return (
    <PanelChrome title="OPS DASHBOARD" badge={heatmap.risk_level || 'IDLE'}>
      <div className="ops-dash">
        <div className="ops-dash__grid">
          <StatCard label="URLs" value={counts.urls} sub="découvertes" color="var(--accent)" />
          <StatCard label="HTTP" value={counts.requests} sub="requêtes" color="var(--info)" />
          <StatCard
            label="VULNS"
            value={counts.vulns}
            sub="findings"
            color={counts.vulns > 0 ? 'var(--critical)' : 'var(--muted)'}
          />
          <StatCard
            label="SCORE"
            value={heatmap.score ?? '—'}
            sub={heatmap.risk_level || '—'}
            color="var(--high)"
          />
        </div>

        {durationMs != null && (
          <div className="ops-dash__duration">
            Durée scan: <strong>{(durationMs / 1000).toFixed(1)}s</strong>
          </div>
        )}

        {Object.keys(statusCodes).length > 0 && (
          <div className="ops-dash__section">
            <span className="ops-dash__section-title">HTTP STATUS</span>
            <div className="ops-dash__chips">
              {Object.entries(statusCodes).map(([k, v]) => (
                <span key={k} className={`ops-dash__chip ops-dash__chip--${k}`}>{k}: {v}</span>
              ))}
            </div>
          </div>
        )}

        {Object.keys(sources).length > 0 && (
          <div className="ops-dash__section">
            <span className="ops-dash__section-title">DISCOVERY SOURCES</span>
            <div className="ops-dash__chips">
              {Object.entries(sources).map(([k, v]) => (
                <span key={k} className="ops-dash__chip">{k}: {v}</span>
              ))}
            </div>
          </div>
        )}

        {Object.keys(categories).length > 0 && (
          <div className="ops-dash__section">
            <span className="ops-dash__section-title">CATÉGORIES VULNS</span>
            <div className="ops-dash__chips">
              {Object.entries(categories).map(([k, v]) => (
                <span key={k} className="ops-dash__chip ops-dash__chip--cat">{k}: {v}</span>
              ))}
            </div>
          </div>
        )}

        {summary?.context && (
          <div className="ops-dash__context">
            <span className={`ops-dash__ctx-tag${summary.context.is_static ? '' : ' ops-dash__ctx-tag--dyn'}`}>
              {summary.context.is_static ? 'STATIQUE' : 'DYNAMIQUE'}
            </span>
            {summary.context.has_api_endpoints && (
              <span className="ops-dash__ctx-tag ops-dash__ctx-tag--api">API</span>
            )}
            {summary.context.has_forms && (
              <span className="ops-dash__ctx-tag ops-dash__ctx-tag--form">FORMS</span>
            )}
          </div>
        )}
      </div>
    </PanelChrome>
  );
}

function StatCard({ label, value, sub, color }) {
  return (
    <div className="ops-dash__stat">
      <div className="ops-dash__stat-val" style={{ color }}>{value}</div>
      <div className="ops-dash__stat-label">{label}</div>
      <div className="ops-dash__stat-sub">{sub}</div>
    </div>
  );
}