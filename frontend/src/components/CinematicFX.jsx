import { useEffect, useRef, useState } from 'react';
import { sfx } from '../utils/sound';
import { computeGrade } from '../utils/security';

export default function CinematicFX({ events = [], scanning, heatmap, sessionId }) {
  const [boot, setBoot] = useState(true);
  const [shock, setShock] = useState({ n: 0, sev: 'critical' });
  const [reveal, setReveal] = useState(null);
  const seen = useRef(new Set());
  const prevScanning = useRef(scanning);
  const prevSession = useRef(sessionId);
  const revealedSession = useRef(null);

  // séquence de boot (une fois)
  useEffect(() => {
    const t = setTimeout(() => setBoot(false), 2000);
    return () => clearTimeout(t);
  }, []);

  // nouveau scan → on oublie les findings déjà vus + son de démarrage
  useEffect(() => {
    if (sessionId && sessionId !== prevSession.current) {
      seen.current.clear();
      prevSession.current = sessionId;
    }
  }, [sessionId]);

  useEffect(() => {
    if (scanning && !prevScanning.current) {
      seen.current.clear(); // nouveau scan → réarme les ondes de choc
      sfx('start');
    }
    prevScanning.current = scanning;
  }, [scanning]);

  // findings critical/high → onde de choc + son
  useEffect(() => {
    let trig = null;
    for (const e of events) {
      if (e.type !== 'vuln_found') continue;
      const d = e.data || {};
      if (d.severity !== 'critical' && d.severity !== 'high') continue;
      const k = `${d.type}|${d.url}|${d.signature || ''}`;
      if (seen.current.has(k)) continue;
      seen.current.add(k);
      trig = d.severity === 'critical' ? 'critical' : (trig === 'critical' ? trig : 'high');
    }
    if (trig) {
      setShock((s) => ({ n: s.n + 1, sev: trig }));
      sfx(trig === 'critical' ? 'critical' : 'finding');
    }
  }, [events]);

  // fin de scan → reveal du grade : une seule fois par session, avec le
  // heatmap à jour (deps incluent heatmap → pas de closure périmée).
  useEffect(() => {
    if (scanning || !sessionId || revealedSession.current === sessionId) return undefined;
    const counts = (heatmap?.critical || 0) + (heatmap?.high || 0) + (heatmap?.medium || 0) + (heatmap?.low || 0);
    const hasData = heatmap?.score != null || counts > 0;
    if (!hasData) return undefined;
    revealedSession.current = sessionId;
    const g = heatmap?.grade
      ? { grade: heatmap.grade, color: heatmap.grade_color || computeGrade(heatmap, heatmap.score).color }
      : computeGrade(heatmap || {}, heatmap?.score);
    setReveal({ grade: g.grade, color: g.color, score: heatmap?.score ?? 0, risk: heatmap?.risk_level });
    sfx('complete');
    const t = setTimeout(() => setReveal(null), 3600);
    return () => clearTimeout(t);
  }, [scanning, heatmap, sessionId]);

  return (
    <>
      {boot && <BootOverlay />}
      {shock.n > 0 && <div key={shock.n} className={`shockwave shockwave--${shock.sev}`} aria-hidden />}
      {reveal && <GradeReveal {...reveal} />}
    </>
  );
}

function BootOverlay() {
  return (
    <div className="boot-overlay" aria-hidden>
      <div className="boot-overlay__inner">
        <div className="boot-overlay__logo">PHANTOM</div>
        <div className="boot-overlay__line">INITIALIZING WAR ROOM<span className="boot-overlay__caret" /></div>
        <div className="boot-overlay__bar"><span /></div>
      </div>
    </div>
  );
}

function GradeReveal({ grade, color, score, risk }) {
  const display = useCountUp(score, 1100);
  return (
    <div className="grade-reveal" aria-hidden>
      <div className="grade-reveal__card" style={{ '--c': color }}>
        <div className="grade-reveal__label">SCAN COMPLETE</div>
        <div className="grade-reveal__grade" style={{ color }}>{grade}</div>
        <div className="grade-reveal__score">{display}<span>/100</span></div>
        {risk && <div className="grade-reveal__risk" style={{ color }}>{risk}</div>}
      </div>
    </div>
  );
}

function useCountUp(target, duration = 1000) {
  const [val, setVal] = useState(0);
  useEffect(() => {
    const end = Number(target) || 0;
    let raf;
    const start = performance.now();
    const tick = (now) => {
      const p = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      setVal(Math.round(end * eased));
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, duration]);
  return val;
}
