import { useMemo } from 'react';

const PHASES = [
  { id: 'recon', label: 'RECON', icon: '◎' },
  { id: 'crawl', label: 'CRAWL', icon: '◇' },
  { id: 'scan', label: 'SCAN', icon: '◆' },
  { id: 'deep', label: 'DEEP', icon: '⌖' },
  { id: 'validation', label: 'VALID', icon: '✔' },
  { id: 'analysis', label: 'ANALYSIS', icon: '▣' },
];

const SCANNER_GEO = {
  label: 'PHANTOM Scanner',
  host: 'scanner',
  lat: 48.8566,
  lon: 2.3522,
  country: 'France',
  type: 'scanner',
};

export function useScanStats(events, scanning, phase) {
  return useMemo(() => {
    const urls = events.filter((e) => e.type === 'url_discovered');
    const requests = events.filter((e) => e.type === 'http_request');
    const vulns = events.filter((e) => e.type === 'vuln_found');
    const recon = events.filter((e) => e.type === 'recon_finding');
    const reasoning = events.filter((e) => e.type === 'ai_reasoning');
    const started = events.find((e) => e.type === 'scan_started');
    const finished = events.find((e) => e.type === 'scan_finished');
    const summary = [...events].reverse().find((e) => e.type === 'severity_summary');
    const geo = events.find((e) => e.type === 'geo_resolved')?.data ?? null;

    const phaseChanges = events.filter((e) => e.type === 'phase_changed');
    const currentPhaseId = phaseChanges.length
      ? phaseChanges[phaseChanges.length - 1].data.phase
      : scanning ? 'recon' : null;

    const phaseIndex = PHASES.findIndex((p) => p.id === currentPhaseId);
    let progress = 0;
    if (!scanning && finished) {
      progress = 100;
    } else if (scanning) {
      const base = phaseIndex >= 0 ? (phaseIndex / PHASES.length) * 100 : 5;
      const sub = {
        recon: Math.min(recon.length * 25, 25),
        crawl: Math.min((urls.length / 60) * 25, 25),
        scan: Math.min((requests.length / 120) * 25, 25),
        deep: Math.min(vulns.length * 2 + 6, 24),
        validation: summary ? 24 : 14,
        analysis: summary ? 25 : Math.min(vulns.length * 3, 20),
      };
      progress = Math.min(98, base + (sub[currentPhaseId] || 5));
    }

    const categories = {};
    vulns.forEach((e) => {
      const cat = e.data?.category || 'general';
      categories[cat] = (categories[cat] || 0) + 1;
    });

    const sources = {};
    urls.forEach((e) => {
      const src = e.data?.source || 'unknown';
      sources[src] = (sources[src] || 0) + 1;
    });

    const statusCodes = {};
    requests.forEach((e) => {
      const s = e.data?.status || 0;
      const bucket = s >= 500 ? '5xx' : s >= 400 ? '4xx' : s >= 300 ? '3xx' : s >= 200 ? '2xx' : 'other';
      statusCodes[bucket] = (statusCodes[bucket] || 0) + 1;
    });

    const externalMap = new Map();
    events
      .filter((e) => e.type === 'external_connection')
      .forEach((e) => {
        const d = e.data;
        const key = d.host || d.url;
        if (!externalMap.has(key)) {
          externalMap.set(key, { ...d, count: 1 });
        } else {
          externalMap.get(key).count += 1;
        }
      });

    const redirect = events.find((e) => e.type === 'redirect_resolved')?.data;
    const detectors = started?.data?.detectors || [];

    const nodes = [
      SCANNER_GEO,
      ...(geo ? [{
        label: geo.host,
        host: geo.host,
        ip: geo.ip,
        lat: geo.lat,
        lon: geo.lon,
        country: geo.country,
        city: geo.city,
        isp: geo.isp,
        org: geo.org,
        type: 'target',
        is_local: geo.is_local,
      }] : []),
      ...Array.from(externalMap.values()).map((c, i) => ({
        label: c.host || c.url,
        host: c.host,
        lat: geo?.lat ? geo.lat + Math.sin(i * 1.2) * 8 : 40 + i * 3,
        lon: geo?.lon ? geo.lon + Math.cos(i * 1.2) * 12 : -20 + i * 5,
        country: c.relation || 'external',
        type: 'external',
        relation: c.relation,
      })),
    ];

    return {
      phases: PHASES,
      currentPhaseId,
      phaseIndex,
      progress,
      counts: {
        urls: urls.length,
        requests: requests.length,
        vulns: vulns.length,
        recon: recon.length,
        reasoning: reasoning.length,
        externals: externalMap.size,
      },
      categories,
      sources,
      statusCodes,
      geo,
      scanner: SCANNER_GEO,
      connections: Array.from(externalMap.values()),
      nodes,
      redirect,
      detectors,
      durationMs: finished?.data?.duration_ms,
      summary: summary?.data,
      started: started?.data,
    };
  }, [events, scanning, phase]);
}