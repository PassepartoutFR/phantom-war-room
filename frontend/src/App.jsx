import { useCallback, useEffect, useMemo, useState } from 'react';
import Header from './components/Header';
import ScanControls from './components/ScanControls';
import AttackGraph from './components/AttackGraph';
import TrafficWaterfall from './components/TrafficWaterfall';
import AIBrain from './components/AIBrain';
import VulnFeed from './components/VulnFeed';
import SecurityPosture from './components/SecurityPosture';
import FixDrawer from './components/FixDrawer';
import HistoryDrawer from './components/HistoryDrawer';
import ToastStack from './components/ToastStack';
import ErrorBoundary from './components/ErrorBoundary';
import KillChain from './components/KillChain';
import CinematicFX from './components/CinematicFX';
import { setSoundEnabled } from './utils/sound';
import AttackGlobe from './components/AttackGlobe';
import NetworkConnections from './components/NetworkConnections';
import ScanProgress from './components/ScanProgress';
import OpsDashboard from './components/OpsDashboard';
import EventConsole from './components/EventConsole';
import ReconPanel from './components/ReconPanel';
import { useWebSocket } from './hooks/useWebSocket';
import { useScanStats } from './hooks/useScanStats';

const API = import.meta.env.DEV ? 'http://localhost:8765' : '';

export default function App() {
  const { connected, events, lastEvent, clearEvents } = useWebSocket();
  const [scanning, setScanning] = useState(false);
  const [sessionId, setSessionId] = useState(null);
  const [deepEyeAvailable, setDeepEyeAvailable] = useState(false);
  const [phase, setPhase] = useState(null);
  const [redirectInfo, setRedirectInfo] = useState(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [fixOpen, setFixOpen] = useState(false);
  const [soundOn, setSoundOn] = useState(false);

  const toggleSound = useCallback(() => {
    setSoundOn((on) => {
      const next = !on;
      setSoundEnabled(next);
      return next;
    });
  }, []);

  useEffect(() => {
    fetch(`${API}/api/health`)
      .then((r) => r.json())
      .then((d) => setDeepEyeAvailable(d.deep_eye))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!lastEvent) return;

    if (lastEvent.type === 'scan_started') {
      setScanning(true);
      setSessionId(lastEvent.session_id);
      setPhase('INIT');
      if (lastEvent.data.redirect_chain?.length) {
        setRedirectInfo({
          from: lastEvent.data.requested_url,
          to: lastEvent.data.final_url,
          hops: lastEvent.data.redirect_chain.length,
        });
      } else {
        setRedirectInfo(null);
      }
    }
    if (lastEvent.type === 'redirect_resolved') {
      setRedirectInfo({
        from: lastEvent.data.requested,
        to: lastEvent.data.final,
        hops: lastEvent.data.hops,
      });
    }
    if (lastEvent.type === 'phase_changed') {
      setPhase(lastEvent.data.label || lastEvent.data.phase);
    }
    if (lastEvent.type === 'scan_error') {
      setScanning(false);
      setPhase('ERREUR');
    }
    if (lastEvent.type === 'scan_finished' || lastEvent.type === 'scan_stopped') {
      setScanning(false);
      setPhase('TERMINÉ');
    }
  }, [lastEvent]);

  const session = useMemo(() => {
    const started = events.find((e) => e.type === 'scan_started');
    if (!started) return null;
    return {
      target: started.data.final_url || started.data.target,
      requested: started.data.requested_url,
      mode: started.data.mode,
    };
  }, [events]);

  const sessionEvents = useMemo(() => {
    if (!sessionId) return events;
    return events.filter((e) => e.session_id === sessionId);
  }, [events, sessionId]);

  const stats = useScanStats(sessionEvents, scanning, phase);

  const heatmap = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    sessionEvents
      .filter((e) => e.type === 'vuln_found')
      .forEach((e) => {
        const sev = e.data?.severity;
        if (sev && sev in counts) counts[sev]++;
      });

    const summaryEv = [...sessionEvents].reverse().find((e) => e.type === 'severity_summary');
    const weights = { critical: 40, high: 25, medium: 12, low: 5, info: 1 };

    let score = summaryEv?.data?.score ?? null;
    if (score === null && counts.critical + counts.high + counts.medium + counts.low > 0) {
      score = Math.max(
        0,
        100 - Object.entries(counts).reduce((acc, [k, v]) => acc + v * (weights[k] || 0), 0),
      );
    }

    let risk_level = summaryEv?.data?.risk_level;
    if (!risk_level) {
      if (counts.critical) risk_level = 'CRITICAL';
      else if (counts.high) risk_level = 'HIGH';
      else if (counts.medium) risk_level = 'MEDIUM';
      else risk_level = 'LOW';
    }

    const validatedLive = sessionEvents.filter(
      (e) => e.type === 'vuln_found' && e.data?.validated,
    ).length;
    const maxCvssLive = sessionEvents.reduce(
      (m, e) => (e.type === 'vuln_found' ? Math.max(m, e.data?.cvss || 0) : m),
      0,
    );

    return {
      ...counts,
      risk_level,
      score,
      grade: summaryEv?.data?.grade,
      grade_label: summaryEv?.data?.grade_label,
      grade_color: summaryEv?.data?.grade_color,
      max_cvss: summaryEv?.data?.max_cvss ?? maxCvssLive,
      validated: summaryEv?.data?.validated ?? validatedLive,
    };
  }, [sessionEvents]);

  const vulnData = useMemo(
    () => sessionEvents.filter((e) => e.type === 'vuln_found').map((e) => e.data),
    [sessionEvents],
  );

  const startScan = useCallback(async (target, mode) => {
    clearEvents();
    setSessionId(null);
    try {
      const res = await fetch(`${API}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target, mode }),
      });
      const data = await res.json();
      if (data.session_id) setSessionId(data.session_id);
      setScanning(true);
    } catch (err) {
      console.error(err);
    }
  }, [clearEvents]);

  const stopScan = useCallback(async () => {
    if (!sessionId) return;
    await fetch(`${API}/api/scan/${sessionId}/stop`, { method: 'POST' });
    setScanning(false);
  }, [sessionId]);

  return (
    <div className="app-shell" data-risk={heatmap.risk_level || 'NONE'}>
      <div className="scanline-overlay" aria-hidden />
      <Header
        connected={connected}
        session={session}
        phase={phase}
        redirectInfo={redirectInfo}
        deepEyeAvailable={deepEyeAvailable}
        stats={stats}
        scanning={scanning}
        heatmap={heatmap}
        onOpenHistory={() => setHistoryOpen(true)}
        onOpenFix={() => setFixOpen(true)}
        soundOn={soundOn}
        onToggleSound={toggleSound}
      />

      <ScanProgress stats={stats} scanning={scanning} phase={phase} />

      <div className="war-room">
        <section className="war-room__col war-room__col--left">
          <div className="war-room__map-stack">
            <ErrorBoundary compact>
              <AttackGlobe stats={stats} scanning={scanning} />
            </ErrorBoundary>
            <NetworkConnections stats={stats} />
          </div>
          <div className="war-room__graph">
            <ErrorBoundary compact>
              <AttackGraph events={sessionEvents} stats={stats} />
            </ErrorBoundary>
          </div>
          <div className="war-room__waterfall">
            <TrafficWaterfall events={sessionEvents} scanning={scanning} />
          </div>
        </section>

        <section className="war-room__col war-room__col--center">
          <div className="war-room__ops">
            <OpsDashboard stats={stats} heatmap={heatmap} />
          </div>
          <div className="war-room__killchain">
            <ErrorBoundary compact>
              <KillChain vulns={vulnData} />
            </ErrorBoundary>
          </div>
          <div className="war-room__recon">
            <ReconPanel events={sessionEvents} />
          </div>
          <div className="war-room__events">
            <EventConsole events={sessionEvents} />
          </div>
          <div className="war-room__ai">
            <AIBrain events={sessionEvents} />
          </div>
        </section>

        <section className="war-room__col war-room__col--right">
          <ScanControls
            onStart={startScan}
            onStop={stopScan}
            scanning={scanning}
            deepEyeAvailable={deepEyeAvailable}
          />
          <SecurityPosture heatmap={heatmap} vulns={vulnData} />
          <div className="war-room__vulns">
            <VulnFeed events={sessionEvents} />
          </div>
        </section>
      </div>

      <CinematicFX
        events={sessionEvents}
        scanning={scanning}
        heatmap={heatmap}
        sessionId={sessionId}
      />
      <ToastStack events={sessionEvents} sessionId={sessionId} />
      <HistoryDrawer open={historyOpen} onClose={() => setHistoryOpen(false)} />
      <FixDrawer
        open={fixOpen}
        onClose={() => setFixOpen(false)}
        sessionId={sessionId}
        scanning={scanning}
      />
    </div>
  );
}