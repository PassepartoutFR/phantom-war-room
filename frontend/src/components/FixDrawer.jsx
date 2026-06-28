import HardeningPanel from './HardeningPanel';
import ReportExport from './ReportExport';

// Tiroir "corriger & exporter" — sort le durcissement et le rapport IA de la
// colonne principale pour désencombrer et laisser le feed de vulns respirer.
export default function FixDrawer({ open, onClose, sessionId, scanning }) {
  if (!open) return null;
  return (
    <div className="drawer-overlay" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()}>
        <div className="drawer__head">
          <span className="drawer__title">CORRIGER &amp; EXPORTER</span>
          <button type="button" className="drawer__close" onClick={onClose}>✕</button>
        </div>
        <div className="drawer__body">
          {!sessionId && (
            <p className="drawer__hint">
              Lance un scan d'abord. Tu pourras ensuite générer ici une configuration
              de durcissement prête à coller et exporter le rapport IA.
            </p>
          )}
          <div className="drawer__stack">
            <HardeningPanel sessionId={sessionId} scanning={scanning} />
            <ReportExport sessionId={sessionId} scanning={scanning} />
          </div>
        </div>
      </aside>
    </div>
  );
}
