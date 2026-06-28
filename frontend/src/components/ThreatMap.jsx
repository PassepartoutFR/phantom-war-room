import { useEffect, useMemo, useState } from 'react';
import PanelChrome from './PanelChrome';

const W = 560;
const H = 280;

function project(lat, lon) {
  return {
    x: ((lon + 180) / 360) * W,
    y: ((90 - lat) / 180) * H,
  };
}

function arcPath(x1, y1, x2, y2) {
  const mx = (x1 + x2) / 2;
  const my = Math.min(y1, y2) - 40 - Math.abs(x2 - x1) * 0.15;
  return `M ${x1} ${y1} Q ${mx} ${my} ${x2} ${y2}`;
}

const REL_COLORS = {
  redirect: '#fbbf24',
  js_reference: '#60a5fa',
  cors_origin: '#a78bfa',
  scanner: '#5eead4',
  target: '#f43f5e',
  external: '#fb923c',
};

export default function ThreatMap({ stats, scanning }) {
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!scanning) return undefined;
    const id = setInterval(() => setTick((t) => t + 1), 80);
    return () => clearInterval(id);
  }, [scanning]);

  const { nodes, geo, scanner } = stats;
  const target = nodes.find((n) => n.type === 'target');
  const externals = nodes.filter((n) => n.type === 'external');
  const scannerPt = project(scanner.lat, scanner.lon);
  const targetPt = target ? project(target.lat, target.lon) : null;

  const sweepAngle = (tick * 3) % 360;

  const gridLines = useMemo(() => {
    const lines = [];
    for (let lon = -180; lon <= 180; lon += 30) {
      const x = ((lon + 180) / 360) * W;
      lines.push({ type: 'v', x, lon });
    }
    for (let lat = -60; lat <= 60; lat += 30) {
      const y = ((90 - lat) / 180) * H;
      lines.push({ type: 'h', y, lat });
    }
    return lines;
  }, []);

  return (
    <PanelChrome
      title="THREAT MAP"
      badge={geo ? `${geo.country_code || geo.country}` : '—'}
      noPad
      style={{ flex: 1, minHeight: 0 }}
    >
      <div className="threat-map">
        <svg viewBox={`0 0 ${W} ${H}`} className="threat-map__svg">
          <defs>
            <radialGradient id="mapGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="rgba(94,234,212,0.08)" />
              <stop offset="100%" stopColor="rgba(0,0,0,0)" />
            </radialGradient>
            <filter id="glow">
              <feGaussianBlur stdDeviation="2" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          <rect width={W} height={H} fill="url(#mapGlow)" />

          {gridLines.map((g, i) =>
            g.type === 'v' ? (
              <line
                key={`v${i}`}
                x1={g.x} y1={0} x2={g.x} y2={H}
                stroke="rgba(94,234,212,0.06)"
                strokeWidth={g.lon === 0 ? 1 : 0.5}
              />
            ) : (
              <line
                key={`h${i}`}
                x1={0} y1={g.y} x2={W} y2={g.y}
                stroke="rgba(94,234,212,0.04)"
                strokeWidth={g.lat === 0 ? 1 : 0.5}
              />
            ),
          )}

          {scanning && (
            <g transform={`rotate(${sweepAngle} ${scannerPt.x} ${scannerPt.y})`}>
              <line
                x1={scannerPt.x} y1={scannerPt.y}
                x2={scannerPt.x + 90} y2={scannerPt.y}
                stroke="rgba(94,234,212,0.35)"
                strokeWidth={1}
              />
            </g>
          )}

          {targetPt && (
            <path
              d={arcPath(scannerPt.x, scannerPt.y, targetPt.x, targetPt.y)}
              fill="none"
              stroke={REL_COLORS.target}
              strokeWidth={1.5}
              strokeDasharray="6 4"
              className="threat-map__arc threat-map__arc--active"
            />
          )}

          {targetPt && externals.map((ext, i) => {
            const pt = project(ext.lat, ext.lon);
            const color = REL_COLORS[ext.relation] || REL_COLORS.external;
            return (
              <path
                key={`arc-${ext.host}-${i}`}
                d={arcPath(targetPt.x, targetPt.y, pt.x, pt.y)}
                fill="none"
                stroke={color}
                strokeWidth={1}
                strokeDasharray="3 5"
                opacity={0.7}
                className="threat-map__arc"
              />
            );
          })}

          <g filter="url(#glow)">
            <circle
              cx={scannerPt.x} cy={scannerPt.y} r={scanning ? 7 : 5}
              fill={REL_COLORS.scanner}
              className={scanning ? 'threat-map__pulse' : ''}
            />
            <text x={scannerPt.x} y={scannerPt.y - 12} className="threat-map__label" textAnchor="middle">
              SCANNER
            </text>
          </g>

          {targetPt && (
            <g filter="url(#glow)">
              <circle
                cx={targetPt.x} cy={targetPt.y} r={scanning ? 9 : 7}
                fill={REL_COLORS.target}
                className="threat-map__pulse threat-map__pulse--target"
              />
              <text x={targetPt.x} y={targetPt.y - 14} className="threat-map__label threat-map__label--target" textAnchor="middle">
                {target?.host?.slice(0, 18) || 'TARGET'}
              </text>
            </g>
          )}

          {externals.map((ext, i) => {
            const pt = project(ext.lat, ext.lon);
            const color = REL_COLORS[ext.relation] || REL_COLORS.external;
            return (
              <g key={`ext-${ext.host}-${i}`}>
                <circle cx={pt.x} cy={pt.y} r={4} fill={color} opacity={0.9} />
                <text x={pt.x} y={pt.y + 14} className="threat-map__label-sm" textAnchor="middle">
                  {(ext.host || '').slice(0, 14)}
                </text>
              </g>
            );
          })}
        </svg>

        <div className="threat-map__hud">
          {geo ? (
            <>
              <div className="threat-map__hud-row">
                <span className="threat-map__hud-key">IP</span>
                <span className="threat-map__hud-val">{geo.ip}</span>
              </div>
              <div className="threat-map__hud-row">
                <span className="threat-map__hud-key">LOC</span>
                <span className="threat-map__hud-val">
                  {geo.city}{geo.city && geo.country ? ', ' : ''}{geo.country}
                </span>
              </div>
              <div className="threat-map__hud-row">
                <span className="threat-map__hud-key">ISP</span>
                <span className="threat-map__hud-val">{geo.isp || geo.org || '—'}</span>
              </div>
              {geo.asn && (
                <div className="threat-map__hud-row">
                  <span className="threat-map__hud-key">ASN</span>
                  <span className="threat-map__hud-val threat-map__hud-val--mono">{geo.asn}</span>
                </div>
              )}
            </>
          ) : (
            <div className="threat-map__hud-empty">
              {scanning ? 'Résolution géo en cours…' : 'Lance un scan pour localiser la cible'}
            </div>
          )}
          {stats.connections.length > 0 && (
            <div className="threat-map__hud-row">
              <span className="threat-map__hud-key">LINKS</span>
              <span className="threat-map__hud-val" style={{ color: 'var(--warn)' }}>
                {stats.connections.length} système(s) externe(s)
              </span>
            </div>
          )}
        </div>
      </div>
    </PanelChrome>
  );
}