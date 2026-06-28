// Helpers de posture sécurité — miroir léger de la logique backend
// (hardening.py / report_generator.py) pour un rendu live sans round-trip.

export const GRADE_COLORS = {
  A: 'var(--grade-a)', B: 'var(--grade-b)', C: 'var(--grade-c)',
  D: 'var(--grade-d)', E: 'var(--grade-e)', F: 'var(--grade-f)',
};

export const GRADE_LABELS = {
  A: 'Excellente posture', B: 'Bonne posture', C: 'Posture correcte — à durcir',
  D: 'Posture faible', E: 'Posture à risque', F: 'Compromission probable',
};

export function computeGrade(counts = {}, score) {
  const crit = counts.critical || 0;
  const high = counts.high || 0;
  const med = counts.medium || 0;
  const s = score == null ? 100 : score;
  let grade;
  if (crit) grade = 'F';
  else if (high >= 2) grade = 'E';
  else if (high === 1) grade = 'D';
  else if (s >= 92 && med === 0) grade = 'A';
  else if (s >= 80) grade = 'B';
  else if (s >= 60) grade = 'C';
  else grade = 'D';
  return { grade, label: GRADE_LABELS[grade], color: GRADE_COLORS[grade] };
}

// OWASP Top 10 (2021) — id court + libellé + map des catégories internes
export const OWASP_TOP10 = [
  { id: 'A01', code: 'A01:2021', name: 'Broken Access Control', cats: ['redirect'] },
  { id: 'A02', code: 'A02:2021', name: 'Cryptographic Failures', cats: ['secrets', 'sensitive-data', 'transport'] },
  { id: 'A03', code: 'A03:2021', name: 'Injection', cats: ['injection'] },
  { id: 'A04', code: 'A04:2021', name: 'Insecure Design', cats: [] },
  { id: 'A05', code: 'A05:2021', name: 'Security Misconfiguration', cats: ['headers', 'cookies', 'cors', 'misconfiguration', 'information-disclosure', 'api', 'discovery'] },
  { id: 'A06', code: 'A06:2021', name: 'Vulnerable Components', cats: ['dependencies'] },
  { id: 'A07', code: 'A07:2021', name: 'Auth Failures', cats: [] },
  { id: 'A08', code: 'A08:2021', name: 'Data Integrity Failures', cats: ['integrity'] },
  { id: 'A09', code: 'A09:2021', name: 'Logging Failures', cats: [] },
  { id: 'A10', code: 'A10:2021', name: 'SSRF', cats: [] },
];

export function owaspCoverage(vulns = []) {
  const byCode = {};
  const byCat = {};
  vulns.forEach((v) => {
    const code = v.owasp || '';
    byCode[code] = (byCode[code] || 0) + 1;
    const cat = v.category || 'general';
    byCat[cat] = (byCat[cat] || 0) + 1;
  });
  return OWASP_TOP10.map((o) => {
    let count = byCode[o.code] || 0;
    if (!count) count = o.cats.reduce((acc, c) => acc + (byCat[c] || 0), 0);
    return { ...o, count };
  });
}

// Remédiation live — clés alignées sur report_generator.py
const REM = {
  'outdated-deps': { prio: 'P1', title: 'Mettre à jour le composant', note: 'Bumper la bibliothèque vers une version maintenue, vérifier les advisories (Snyk/GitHub).', code: null },
  'mixed-content': { prio: 'P2', title: 'Éliminer le contenu mixte', note: 'Passer les ressources en https:// (ou //).', code: 'Content-Security-Policy: upgrade-insecure-requests' },
  sri: { prio: 'P3', title: 'Ajouter SRI', note: 'integrity="sha384-…" crossorigin sur les ressources tierces.', code: null },
  'dir-listing': { prio: 'P2', title: 'Désactiver le listing', note: 'autoindex off; (nginx) / pas de browse (Caddy).', code: 'autoindex off;' },
  'cache-control': { prio: 'P3', title: 'No-store sur sensible', note: 'Réponses API/JSON non cacheables.', code: 'Cache-Control: no-store' },
  cookies: { prio: 'P1', title: 'Sécuriser les cookies', note: 'Secure; HttpOnly; SameSite=Strict (préfixe __Host-).', code: null },
  redirect: { prio: 'P1', title: 'Corriger open redirect', note: 'Valider les URLs de redirection contre une whitelist.', code: null },
  secrets: { prio: 'P0', title: 'Révoquer les secrets', note: 'Rotation immédiate des clés exposées, retirer du code.', code: null },
  injection: { prio: 'P0', title: 'Corriger l’injection', note: 'Requêtes paramétrées (SQLi) / encodage des sorties (XSS).', code: null },
  csp: { prio: 'P2', title: 'Ajouter un CSP', note: 'default-src \'self\'; object-src \'none\'; frame-ancestors \'self\'.', code: 'Content-Security-Policy: default-src \'self\'' },
  hsts: { prio: 'P1', title: 'Activer HSTS', note: 'Forcer HTTPS sur toute la stack.', code: 'Strict-Transport-Security: max-age=31536000; includeSubDomains' },
  xfo: { prio: 'P2', title: 'Anti-clickjacking', note: 'X-Frame-Options ou frame-ancestors.', code: 'X-Frame-Options: SAMEORIGIN' },
  xcto: { prio: 'P2', title: 'Anti MIME-sniffing', note: '', code: 'X-Content-Type-Options: nosniff' },
  referrer: { prio: 'P3', title: 'Référer maîtrisé', note: '', code: 'Referrer-Policy: strict-origin-when-cross-origin' },
  permissions: { prio: 'P3', title: 'Permissions-Policy', note: 'Restreindre les APIs navigateur.', code: 'Permissions-Policy: camera=(), microphone=(), geolocation=()' },
  'sensitive-path': { prio: 'P0', title: 'Bloquer le chemin', note: 'Renvoyer 404 sur les fichiers/chemins sensibles.', code: 'location ~ /\\. { return 404; }' },
  graphql: { prio: 'P2', title: 'Couper l’introspection', note: 'Désactiver __schema en production.', code: null },
};

export function remediationFor(v = {}) {
  const ev = (v.evidence || '').toLowerCase();
  const vt = (v.type || '').toLowerCase();
  const cat = v.category || '';

  if (cat === 'dependencies' || vt.includes('composant tiers')) return REM['outdated-deps'];
  if (vt.includes('mixed content') || cat === 'transport') return REM['mixed-content'];
  if (vt.includes('integrity') || cat === 'integrity') return REM.sri;
  if (vt.includes('directory listing') || ev.includes('listing')) return REM['dir-listing'];
  if (vt.includes('cacheable') || ev.includes('cache-control')) return REM['cache-control'];
  if (cat === 'cookies' || vt.includes('cookie')) return REM.cookies;
  if (cat === 'redirect' || vt.includes('open redirect')) return REM.redirect;
  if (cat === 'secrets' || vt.includes('secret')) return REM.secrets;
  if (vt.includes('graphql')) return REM.graphql;
  if (cat === 'injection' || vt.includes('xss') || vt.includes('sql')) return REM.injection;
  if (ev.includes('hsts') || ev.includes('strict-transport')) return REM.hsts;
  if (ev.includes('csp') || ev.includes('content-security')) return REM.csp;
  if (ev.includes('x-frame')) return REM.xfo;
  if (ev.includes('x-content-type')) return REM.xcto;
  if (ev.includes('referrer')) return REM.referrer;
  if (ev.includes('permissions-policy')) return REM.permissions;
  if (ev.includes('cors') || ev.includes('access-control')) return { prio: 'P2', title: 'Restreindre CORS', note: 'Limiter ACAO à des origines connues.', code: null };
  if (vt.includes('sensitive data') || cat === 'sensitive-data') return REM['sensitive-path'];
  return { prio: 'P?', title: 'Investigation manuelle', note: v.evidence || 'Analyser le finding.', code: null };
}
