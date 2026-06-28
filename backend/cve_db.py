"""Base de CVE connues — mapping (composant, version) → CVE concrètes.

Jeu curé et vérifié (NVD/GitHub advisories). Volontairement conservateur :
on ne référence que des CVE bien établies sur des composants dont PHANTOM
détecte la version de façon fiable (bibliothèques JS, Apache httpd).
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple


def _ver(v: str) -> Tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", v)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


# Chaque entrée : composant (clé minuscule), borne "< version", liste de CVE,
# sévérité, description courte, lien NVD du 1er CVE.
# Une version est concernée si _ver(version) < _ver(borne).
KNOWN_CVES: List[Dict] = [
    # ── jQuery ──
    {"product": "jquery", "lt": "3.5.0", "cves": ["CVE-2020-11022", "CVE-2020-11023"],
     "severity": "medium", "desc": "XSS via manipulation DOM (htmlPrefilter / .html())",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2020-11022"},
    {"product": "jquery", "lt": "3.4.0", "cves": ["CVE-2019-11358"],
     "severity": "medium", "desc": "Prototype pollution via $.extend(true, …)",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2019-11358"},
    {"product": "jquery", "lt": "1.9.0", "cves": ["CVE-2015-9251", "CVE-2012-6708"],
     "severity": "medium", "desc": "XSS via réponses AJAX cross-domain / sélecteur",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2015-9251"},

    # ── Bootstrap ──
    {"product": "bootstrap", "lt": "4.3.1", "cves": ["CVE-2019-8331"],
     "severity": "medium", "desc": "XSS via data-template (tooltip/popover)",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2019-8331"},
    {"product": "bootstrap", "lt": "3.4.1", "cves": ["CVE-2018-14041", "CVE-2018-14042"],
     "severity": "medium", "desc": "XSS via data-target / data-container (3.x)",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2018-14041"},

    # ── Lodash ──
    {"product": "lodash", "lt": "4.17.21", "cves": ["CVE-2021-23337", "CVE-2020-8203"],
     "severity": "high", "desc": "Injection de commande (template) + prototype pollution",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"},
    {"product": "lodash", "lt": "4.17.12", "cves": ["CVE-2019-10744"],
     "severity": "high", "desc": "Prototype pollution via defaultsDeep",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2019-10744"},

    # ── Handlebars ──
    {"product": "handlebars", "lt": "4.7.7", "cves": ["CVE-2021-23369", "CVE-2021-23383"],
     "severity": "critical", "desc": "RCE via prototype pollution (compilation de template)",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2021-23369"},

    # ── Moment.js ──
    {"product": "moment.js", "lt": "2.29.4", "cves": ["CVE-2022-31129"],
     "severity": "high", "desc": "ReDoS sur parsing de chaînes longues",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2022-31129"},
    {"product": "moment.js", "lt": "2.29.2", "cves": ["CVE-2022-24785"],
     "severity": "high", "desc": "Path traversal via chargement de locale",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2022-24785"},

    # ── AngularJS (1.x, EOL) ──
    {"product": "angularjs", "lt": "1.8.3", "cves": ["CVE-2022-25844", "CVE-2020-7676"],
     "severity": "medium", "desc": "ReDoS + XSS (SVG/textarea) — AngularJS 1.x EOL",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2022-25844"},

    # ── DOMPurify ──
    {"product": "dompurify", "lt": "2.4.0", "cves": ["CVE-2020-26870"],
     "severity": "medium", "desc": "Bypass de sanitisation (mXSS)",
     "ref": "https://nvd.nist.gov/vuln/detail/CVE-2020-26870"},
]

# CVE par version exacte (serveurs où seule une version précise est vulnérable)
EXACT_CVES: Dict[str, List[Dict]] = {
    "apache": [
        {"versions": {"2.4.49"}, "cves": ["CVE-2021-41773"], "severity": "critical",
         "desc": "Path traversal / RCE (mod_cgi) — Apache httpd 2.4.49",
         "ref": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"},
        {"versions": {"2.4.50"}, "cves": ["CVE-2021-42013"], "severity": "critical",
         "desc": "Path traversal / RCE (correctif incomplet) — Apache httpd 2.4.50",
         "ref": "https://nvd.nist.gov/vuln/detail/CVE-2021-42013"},
    ],
}


_SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def cves_for(product: str, version: str) -> List[Dict]:
    """Retourne 0 ou 1 entrée fusionnant toutes les CVE concernant (product, version)."""
    # versions invalides (aucun chiffre) → pas de match (évite (0,0,0) qui matche tout)
    if not product or not version or not re.search(r"\d", version):
        return []
    p = product.lower()
    v = _ver(version)
    matched: List[Dict] = []

    for entry in KNOWN_CVES:
        if entry["product"] == p and v < _ver(entry["lt"]):
            matched.append({**entry, "fixed_in": entry["lt"]})

    for key, entries in EXACT_CVES.items():
        if key in p:
            for entry in entries:
                if any(version.startswith(ev) for ev in entry["versions"]):
                    matched.append({**entry, "fixed_in": None})

    if not matched:
        return []

    # fusion : union des CVE, sévérité max, borne corrigée la plus haute, desc/ref de la plus large
    all_cves: List[str] = []
    for m in matched:
        for c in m["cves"]:
            if c not in all_cves:
                all_cves.append(c)
    severity = max((m["severity"] for m in matched), key=lambda s: _SEV_RANK.get(s, 0))
    fixed_versions = [m["fixed_in"] for m in matched if m.get("fixed_in")]
    fixed_in = max(fixed_versions, key=_ver) if fixed_versions else None
    primary = matched[0]  # KNOWN_CVES est ordonné de la borne la plus haute à la plus basse
    return [{
        "cves": all_cves, "severity": severity,
        "desc": primary["desc"], "ref": primary["ref"], "fixed_in": fixed_in,
    }]
