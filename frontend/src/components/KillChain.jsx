import { useMemo, Fragment } from 'react';
import PanelChrome from './PanelChrome';
import { buildKillChain } from '../utils/killchain';

const SEV_COLOR = {
  critical: 'var(--critical)',
  high: 'var(--high)',
  medium: 'var(--medium)',
  low: 'var(--info)',
  info: 'var(--muted)',
};

export default function KillChain({ vulns = [] }) {
  const { steps, reachedImpact } = useMemo(() => buildKillChain(vulns), [vulns]);

  const badge = reachedImpact ? 'BREACH' : steps.length ? `${steps.length}/4` : null;

  return (
    <PanelChrome title="ATTACK PATH — KILL CHAIN" badge={badge}>
      {steps.length === 0 ? (
        <div className="killchain__empty">
          Aucun chemin d'attaque — lance un scan pour reconstituer la chaîne.
        </div>
      ) : (
        <>
          <div className="killchain">
            {steps.map((s, i) => {
              const color = SEV_COLOR[s.finding.severity] || 'var(--muted)';
              return (
                <Fragment key={s.stage}>
                  <div
                    className="killchain__step"
                    style={{ '--c': color, '--delay': `${i * 0.35}s` }}
                    title={`${s.finding.type} — ${s.finding.evidence || ''}`}
                  >
                    <div className="killchain__icon" style={{ color }}>{s.icon}</div>
                    <div className="killchain__stage">{s.label}</div>
                    <div className="killchain__type">{s.finding.type}</div>
                    {s.finding.cvss > 0 && (
                      <div className="killchain__cvss" style={{ color }}>CVSS {Number(s.finding.cvss).toFixed(1)}</div>
                    )}
                  </div>
                  {i < steps.length - 1 && (
                    <div className="killchain__link" style={{ '--delay': `${i * 0.35 + 0.18}s` }}>
                      <span className="killchain__pulse" />
                    </div>
                  )}
                </Fragment>
              );
            })}
          </div>
          <div className={`killchain__verdict ${reachedImpact ? 'killchain__verdict--breach' : ''}`}>
            {reachedImpact
              ? '☠ Chemin complet jusqu\'à la compromission — corrige en priorité les étapes ACCÈS/EXPLOIT pour casser la chaîne.'
              : 'Chaîne partielle — l\'attaquant n\'atteint pas l\'impact critique. Maintiens les étapes manquantes fermées.'}
          </div>
        </>
      )}
    </PanelChrome>
  );
}
