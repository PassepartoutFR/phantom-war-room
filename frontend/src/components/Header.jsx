import { computeGrade } from '../utils/security';

export default function Header({
  connected, session, phase, redirectInfo, deepEyeAvailable, stats, scanning, heatmap,
  onOpenHistory, onOpenFix, soundOn, onToggleSound,
}) {
  const hasData = heatmap?.score != null || stats.counts.vulns > 0;
  const grade = heatmap?.grade
    ? { grade: heatmap.grade, color: heatmap.grade_color || computeGrade(heatmap || {}, heatmap?.score).color }
    : computeGrade(heatmap || {}, heatmap?.score);

  return (
    <header className="header">
      <div className="header__brand">
        <div className={`header__dot${connected ? ' header__dot--live' : ' header__dot--off'}`} />
        <div>
          <h1 className="header__title">PHANTOM</h1>
          <p className="header__sub">SOC WAR ROOM · WEB SECURITY OPS</p>
        </div>
      </div>

      {hasData && (
        <div className="grade-badge" style={{ '--gc': grade.color }}>
          <span className="grade-badge__letter">{grade.grade}</span>
          <span className="grade-badge__meta">
            <span className="grade-badge__label">POSTURE</span>
            <span className="grade-badge__score">{heatmap?.score ?? '—'}/100</span>
          </span>
        </div>
      )}

      <div className="header__ticker">
        <TickerItem label="URLS" value={stats.counts.urls} />
        <TickerItem label="HTTP" value={stats.counts.requests} />
        <TickerItem label="VULNS" value={stats.counts.vulns} alert={stats.counts.vulns > 0} />
        <TickerItem label="EXT" value={stats.counts.externals} />
        {stats.geo && (
          <TickerItem
            label="GEO"
            value={`${stats.geo.city || stats.geo.country || stats.geo.ip}`}
            accent
          />
        )}
      </div>

      <div className="header__meta">
        {session && (
          <Chip label="CIBLE" value={tryHost(session.target)} accent />
        )}
        {redirectInfo && (
          <Chip
            label="REDIRECT"
            value={`${redirectInfo.hops} hop → ${tryHost(redirectInfo.to)}`}
            warn
          />
        )}
        {phase && (
          <Chip label="PHASE" value={phase} accent />
        )}
        <Chip
          label="WS"
          value={connected ? 'STREAM' : 'OFF'}
          danger={!connected}
          accent={connected}
        />
        <button type="button" className="header__btn header__btn--accent" onClick={onOpenFix}>
          ⛨ DURCISSEMENT
        </button>
        <button type="button" className="header__btn" onClick={onOpenHistory}>
          ⧉ HISTORIQUE
        </button>
        <button
          type="button"
          className={`header__btn header__btn--icon${soundOn ? ' header__btn--accent' : ''}`}
          onClick={onToggleSound}
          title={soundOn ? 'Couper le son' : 'Activer le son'}
        >
          {soundOn ? '🔊' : '🔇'}
        </button>
        {scanning && <span className="header__scanning">SCAN ACTIVE</span>}
      </div>
    </header>
  );
}

function TickerItem({ label, value, alert, accent }) {
  return (
    <div className={`header__ticker-item${alert ? ' header__ticker-item--alert' : ''}`}>
      <span className="header__ticker-label">{label}</span>
      <span
        className="header__ticker-value"
        style={accent ? { color: 'var(--accent)' } : undefined}
      >
        {value}
      </span>
    </div>
  );
}

function Chip({ label, value, accent, warn, danger }) {
  let color = 'var(--text)';
  if (accent) color = 'var(--accent)';
  if (warn) color = 'var(--warn)';
  if (danger) color = 'var(--danger)';

  return (
    <div className="header__chip">
      <span className="header__chip-label">{label}</span>
      <span className="header__chip-value" style={{ color }}>{value}</span>
    </div>
  );
}

function tryHost(url) {
  try { return new URL(url).host; } catch { return url; }
}