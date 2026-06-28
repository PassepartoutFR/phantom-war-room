import { useEffect, useRef } from 'react';
import PanelChrome from './PanelChrome';

const STATUS_COLORS = {
  200: 'var(--accent)',
  201: 'var(--accent)',
  301: 'var(--info)',
  302: 'var(--info)',
  403: 'var(--warn)',
  404: 'var(--muted)',
  500: 'var(--danger)',
};

export default function TrafficWaterfall({ events, scanning }) {
  const listRef = useRef(null);
  const requests = events.filter((e) => e.type === 'http_request');

  useEffect(() => {
    if (scanning && listRef.current) {
      listRef.current.scrollTop = listRef.current.scrollHeight;
    }
  }, [requests.length, scanning]);

  return (
    <PanelChrome title="TRAFFIC WATERFALL" badge={requests.length} noPad>
      <div className="waterfall">
        <div className="waterfall__head">
          <span>MTH</span>
          <span>PATH</span>
          <span>STS</span>
          <span>MS</span>
          <span>SIZE</span>
        </div>
        <div className="waterfall__list" ref={listRef}>
          {requests.length === 0 && (
            <div className="waterfall__empty">En attente de requêtes…</div>
          )}
          {requests.map((ev, i) => {
            const d = ev.data;
            const statusColor = STATUS_COLORS[d.status] || (
              d.status >= 400 ? 'var(--danger)' : 'var(--muted)'
            );
            const path = (() => {
              try { return new URL(d.url).pathname + new URL(d.url).search; } catch { return d.url; }
            })();
            const isProbe = d.payload || d.param;
            return (
              <div
                key={i}
                className={`waterfall__row${isProbe ? ' waterfall__row--probe' : ''}${d.status >= 400 ? ' waterfall__row--err' : ''}`}
              >
                <span className="waterfall__method">{d.method}</span>
                <span className="waterfall__path" title={d.url}>{path}</span>
                <span className="waterfall__status" style={{ color: statusColor }}>{d.status}</span>
                <span className="waterfall__ms">{d.duration_ms}</span>
                <span className="waterfall__size">{d.size ? `${d.size}b` : '—'}</span>
                {d.param && <span className="waterfall__param">?{d.param}</span>}
                {d.payload && (
                  <span className="waterfall__payload" title={d.payload}>
                    {String(d.payload).slice(0, 40)}
                  </span>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </PanelChrome>
  );
}