import { useEffect, useRef } from 'react';
import Globe from 'globe.gl';
import PanelChrome from './PanelChrome';

const COLORS = {
  scanner: '#5eead4',
  target: '#f43f5e',
  external: '#a78bfa',
};

const valid = (n) => n && Number.isFinite(n.lat) && Number.isFinite(n.lon);

export default function AttackGlobe({ stats, scanning }) {
  const containerRef = useRef(null);
  const globeRef = useRef(null);
  const lastSig = useRef('');
  const focused = useRef(false);

  // ── init once ──
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return undefined;

    let g;
    try {
      g = Globe()(el)
        .backgroundColor('rgba(0,0,0,0)')
        .showAtmosphere(true)
        .atmosphereColor('#5eead4')
        .atmosphereAltitude(0.24)
        .showGraticules(true)
        .pointLat('lat').pointLng('lng')
        .pointColor('color').pointAltitude('alt').pointRadius('r')
        .pointsMerge(false)
        .arcColor('color')
        .arcStroke(0.7)
        .arcDashLength(0.45)
        .arcDashGap(0.15)
        .arcDashAnimateTime(1400)
        .arcAltitudeAutoScale(0.45)
        .ringColor('color')
        .ringMaxRadius('maxR')
        .ringPropagationSpeed(2.4)
        .ringRepeatPeriod('period');
    } catch (e) {
      // si WebGL indisponible, on ne casse rien
      return undefined;
    }

    // globe sombre (pas de texture → 100% offline)
    try {
      const mat = g.globeMaterial();
      mat.color?.set?.('#0a1422');
      mat.emissive?.set?.('#072a2a');
      if ('emissiveIntensity' in mat) mat.emissiveIntensity = 0.35;
      if ('shininess' in mat) mat.shininess = 1;
    } catch (_) { /* noop */ }

    try {
      const c = g.controls();
      c.autoRotate = true;
      c.autoRotateSpeed = 0.55;
      c.enableZoom = false;
    } catch (_) { /* noop */ }

    const resize = () => {
      try { g.width(el.clientWidth).height(el.clientHeight); } catch (_) { /* noop */ }
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(el);

    globeRef.current = g;

    return () => {
      ro.disconnect();
      try { g.pauseAnimation?.(); } catch (_) { /* noop */ }
      // libère explicitement le contexte WebGL avant de vider le DOM (anti-leak GPU)
      try {
        const cv = el.querySelector('canvas');
        const gl = cv?.getContext('webgl2') || cv?.getContext('webgl');
        gl?.getExtension('WEBGL_lose_context')?.loseContext();
      } catch (_) { /* noop */ }
      try { g._destructor?.(); } catch (_) { /* noop */ }
      el.innerHTML = '';
      globeRef.current = null;
    };
  }, []);

  // ── data update ──
  useEffect(() => {
    const g = globeRef.current;
    if (!g) return;

    const nodes = stats?.nodes || [];
    // signature stable : on ne touche au globe QUE si les nœuds géo changent
    // (évite de re-pousser les buffers WebGL à chaque event du scan).
    const sig = nodes
      .filter(valid)
      .map((n) => `${n.type}:${n.lat.toFixed(2)},${n.lon.toFixed(2)}`)
      .join('|');
    if (sig === lastSig.current) return;
    lastSig.current = sig;
    if (!sig.includes('target:')) focused.current = false; // nouveau scan → re-focus

    const scanner = nodes.find((n) => n.type === 'scanner');
    const target = nodes.find((n) => n.type === 'target');
    const externals = nodes.filter((n) => n.type === 'external');

    const points = nodes.filter(valid).map((n) => ({
      lat: n.lat, lng: n.lon, alt: 0.012,
      r: n.type === 'target' ? 0.55 : n.type === 'scanner' ? 0.4 : 0.32,
      color: COLORS[n.type] || '#94a3b8',
    }));

    const arcs = [];
    if (valid(scanner) && valid(target)) {
      arcs.push({
        startLat: scanner.lat, startLng: scanner.lon,
        endLat: target.lat, endLng: target.lon,
        color: ['#5eead4', '#f43f5e'],
      });
    }
    if (valid(target)) {
      externals.filter(valid).forEach((e) => arcs.push({
        startLat: target.lat, startLng: target.lon,
        endLat: e.lat, endLng: e.lon,
        color: ['#f43f5e', '#a78bfa'],
      }));
    }

    const rings = [];
    if (valid(target)) {
      rings.push({ lat: target.lat, lng: target.lon, maxR: 6, period: 900, color: (t) => `rgba(244,63,94,${1 - t})` });
    }
    if (valid(scanner)) {
      rings.push({ lat: scanner.lat, lng: scanner.lon, maxR: 4, period: 1400, color: (t) => `rgba(94,234,212,${0.7 - t * 0.7})` });
    }

    try {
      g.pointsData(points).arcsData(arcs).ringsData(rings);
      // n'anime la caméra qu'une fois (quand la cible apparaît), pas à chaque update
      const focus = valid(target) ? target : valid(scanner) ? scanner : null;
      if (focus && !focused.current) {
        focused.current = true;
        g.pointOfView({ lat: focus.lat, lng: focus.lon, altitude: 2.3 }, 1200);
      }
    } catch (_) { /* noop */ }
  }, [stats]);

  const target = (stats?.nodes || []).find((n) => n.type === 'target');
  const badge = target?.country || (scanning ? 'TRACKING' : 'IDLE');

  return (
    <PanelChrome title="GLOBAL THREAT MAP" badge={badge} noPad style={{ height: '100%' }}>
      <div ref={containerRef} className="attack-globe" />
    </PanelChrome>
  );
}
