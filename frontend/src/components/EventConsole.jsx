import { useEffect, useRef } from 'react';
import PanelChrome from './PanelChrome';

const TYPE_STYLE = {
  vuln_found: { color: 'var(--critical)', prefix: 'VULN' },
  http_request: { color: 'var(--info)', prefix: 'HTTP' },
  url_discovered: { color: 'var(--accent)', prefix: 'URL ' },
  recon_finding: { color: 'var(--warn)', prefix: 'RECON' },
  geo_resolved: { color: '#34d399', prefix: 'GEO ' },
  external_connection: { color: '#a78bfa', prefix: 'NET ' },
  ai_reasoning: { color: 'var(--muted)', prefix: 'AI  ' },
  phase_changed: { color: 'var(--accent)', prefix: 'PHASE' },
  graph_edge: { color: 'var(--muted)', prefix: 'GRAPH' },
  severity_summary: { color: 'var(--high)', prefix: 'SCORE' },
  scan_error: { color: 'var(--danger)', prefix: 'ERR ' },
};

export default function EventConsole({ events }) {
  const listRef = useRef(null);
  const recent = [...events].slice(-80).reverse();

  useEffect(() => {
    if (listRef.current) listRef.current.scrollTop = 0;
  }, [events.length]);

  return (
    <PanelChrome title="EVENT CONSOLE" badge={events.length} noPad style={{ flex: 1, minHeight: 0 }}>
      <div className="event-console" ref={listRef}>
        {recent.length === 0 && (
          <div className="event-console__empty">// awaiting scan events…</div>
        )}
        {recent.map((ev, i) => {
          const style = TYPE_STYLE[ev.type] || { color: 'var(--muted)', prefix: ev.type?.slice(0, 5).toUpperCase() };
          const msg = formatEvent(ev);
          return (
            <div key={`${ev.type}-${i}`} className="event-console__line">
              <span className="event-console__type" style={{ color: style.color }}>
                [{style.prefix}]
              </span>
              <span className="event-console__msg">{msg}</span>
            </div>
          );
        })}
      </div>
    </PanelChrome>
  );
}

function formatEvent(ev) {
  const d = ev.data || {};
  switch (ev.type) {
    case 'vuln_found':
      return `[${d.severity?.toUpperCase()}] ${d.type} — ${short(d.url)}`;
    case 'http_request':
      return `${d.method} ${d.status} ${short(d.url)} ${d.duration_ms}ms`;
    case 'url_discovered':
      return `${d.path} (${d.source}) HTTP ${d.status}`;
    case 'recon_finding':
      return `${d.kind}: ${d.detail}`;
    case 'geo_resolved':
      return `${d.host} → ${d.ip} · ${d.city}, ${d.country}`;
    case 'external_connection':
      return `${d.relation}: ${d.host}`;
    case 'ai_reasoning':
      return `${d.vuln_type}: ${(d.reasoning || '').slice(0, 80)}`;
    case 'phase_changed':
      return d.label || d.phase;
    case 'severity_summary':
      return `Score ${d.score}/100 — ${d.risk_level}`;
    case 'scan_error':
      return d.message;
    default:
      return JSON.stringify(d).slice(0, 100);
  }
}

function short(url) {
  if (!url) return '';
  try {
    const u = new URL(url);
    return u.pathname + (u.search ? '?' : '');
  } catch {
    return String(url).slice(0, 50);
  }
}