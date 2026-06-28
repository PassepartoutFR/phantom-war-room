// Construit une chaîne d'attaque (kill-chain) à partir des findings :
// classe chaque finding dans une étape du cycle d'attaque, puis assemble
// le chemin le plus plausible/sévère qu'un attaquant suivrait.

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

// Étapes ordonnées du parcours d'attaque
export const STAGES = [
  { id: 'recon', label: 'RECON', icon: '◎', desc: 'Cartographie de la surface' },
  { id: 'access', label: 'ACCÈS', icon: '⚿', desc: 'Prise de pied' },
  { id: 'exploit', label: 'EXPLOIT', icon: '⚡', desc: 'Exploitation active' },
  { id: 'impact', label: 'IMPACT', icon: '☠', desc: 'Compromission' },
];

// Range un finding dans une étape selon son type/catégorie
function stageFor(v) {
  const t = (v.type || '').toLowerCase();
  const c = (v.category || '').toLowerCase();
  const ev = (v.evidence || '').toLowerCase();

  // Impact : exécution / lecture arbitraire / bypass d'auth / exfil
  if (t.includes('template injection') || t.includes('local file inclusion')) return 'impact';
  if (t.includes('sql injection') && v.severity === 'critical') return 'impact';
  if (t.includes('jwt') && (ev.includes('alg:none') || ev.includes('secret'))) return 'impact';
  if (t.includes('ssrf')) return 'impact';
  if (v.severity === 'critical' && (c === 'secrets' || c === 'sensitive-data')) return 'impact';

  // Exploit : injections actives, redirections, csrf
  if (c === 'injection' || t.includes('xss') || t.includes('sql')) return 'exploit';
  if (c === 'csrf' || c === 'redirect' || t.includes('host header')) return 'exploit';
  if (c === 'cors') return 'exploit';

  // Accès : secrets, fichiers sensibles, cookies/jwt faibles, dépôts exposés
  if (c === 'secrets' || c === 'sensitive-data' || c === 'auth') return 'access';
  if (c === 'cookies' || t.includes('jwt')) return 'access';
  if (ev.includes('.git') || ev.includes('.env') || ev.includes('exposé')) return 'access';

  // Recon : tout le reste (headers, info disclosure, fingerprint, listing…)
  return 'recon';
}

const STAGE_NARRATIVE = {
  recon: 'Reconnaissance de la surface et collecte d’informations.',
  access: 'Récupération d’identifiants / fichiers sensibles pour entrer.',
  exploit: 'Exploitation active d’une vulnérabilité applicative.',
  impact: 'Compromission : exécution, exfiltration ou prise de contrôle.',
};

export function buildKillChain(vulns = []) {
  if (!vulns.length) return { steps: [], reachedImpact: false, score: 0 };

  // meilleur finding (le plus sévère) par étape
  const byStage = {};
  for (const v of vulns) {
    const s = stageFor(v);
    const cur = byStage[s];
    if (!cur || (SEV_RANK[v.severity] ?? 0) > (SEV_RANK[cur.severity] ?? 0)) {
      byStage[s] = v;
    }
  }

  const counts = {};
  for (const v of vulns) { const s = stageFor(v); counts[s] = (counts[s] || 0) + 1; }

  const steps = STAGES
    .filter((st) => byStage[st.id])
    .map((st) => {
      const v = byStage[st.id];
      return {
        stage: st.id,
        label: st.label,
        icon: st.icon,
        narrative: STAGE_NARRATIVE[st.id],
        count: counts[st.id] || 0,
        finding: {
          type: v.type,
          severity: v.severity,
          url: v.url,
          cvss: v.cvss,
          evidence: v.evidence,
        },
      };
    });

  const reachedImpact = !!byStage.impact;
  // "complétude" du chemin : combien d'étapes franchies × sévérité max
  const maxSev = Math.max(0, ...vulns.map((v) => SEV_RANK[v.severity] ?? 0));
  const score = Math.round((steps.length / STAGES.length) * 100 * (maxSev / 4));

  return { steps, reachedImpact, score };
}
