export default function ScanProgress({ stats, scanning, phase }) {
  const { phases, currentPhaseId, progress, counts, detectors } = stats;

  return (
    <div className="scan-progress">
      <div className="scan-progress__bar-wrap">
        <div className="scan-progress__bar-track">
          <div
            className={`scan-progress__bar-fill${scanning ? ' scan-progress__bar-fill--live' : ''}`}
            style={{ width: `${progress}%` }}
          />
        </div>
        <span className="scan-progress__pct">{Math.round(progress)}%</span>
        {scanning && <span className="scan-progress__live-dot" />}
      </div>

      <div className="scan-progress__phases">
        {phases.map((p, i) => {
          const active = p.id === currentPhaseId;
          const done = stats.phaseIndex > i || (!scanning && progress === 100);
          return (
            <div
              key={p.id}
              className={`scan-progress__phase${active ? ' scan-progress__phase--active' : ''}${done ? ' scan-progress__phase--done' : ''}`}
            >
              <span className="scan-progress__phase-icon">{done && !active ? '✓' : p.icon}</span>
              <span className="scan-progress__phase-label">{p.label}</span>
            </div>
          );
        })}
      </div>

      <div className="scan-progress__metrics">
        <Metric label="URLs" value={counts.urls} />
        <Metric label="REQ" value={counts.requests} />
        <Metric label="VULNS" value={counts.vulns} highlight={counts.vulns > 0} />
        <Metric label="EXT" value={counts.externals} />
        <Metric label="AI" value={counts.reasoning} />
        {phase && <span className="scan-progress__phase-text">{phase}</span>}
      </div>

      {detectors.length > 0 && (
        <div className="scan-progress__detectors">
          {detectors.slice(0, 8).map((d) => (
            <span key={d} className="scan-progress__detector">{d}</span>
          ))}
          {detectors.length > 8 && (
            <span className="scan-progress__detector">+{detectors.length - 8}</span>
          )}
        </div>
      )}
    </div>
  );
}

function Metric({ label, value, highlight }) {
  return (
    <div className={`scan-progress__metric${highlight ? ' scan-progress__metric--alert' : ''}`}>
      <span className="scan-progress__metric-val">{value}</span>
      <span className="scan-progress__metric-label">{label}</span>
    </div>
  );
}