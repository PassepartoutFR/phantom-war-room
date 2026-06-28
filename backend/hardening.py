"""Générateur de configuration de durcissement + scoring de posture.

Transforme un rapport PHANTOM en config prête à coller (Caddy / nginx /
Apache / .htaccess) qui corrige *tous* les findings d'un coup, et calcule
un grade de posture A–F.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse


# ── Grade de posture ────────────────────────────────────────────

def security_grade(counts: Dict[str, int], score: float | int | None) -> Dict[str, str]:
    """Retourne {grade, label, color} à partir des compteurs de sévérité."""
    crit = counts.get("critical", 0)
    high = counts.get("high", 0)
    med = counts.get("medium", 0)
    s = score if score is not None else 100

    # E/F réservés aux findings high/critical ; un site sans high/critical
    # ne descend pas sous D quel que soit le volume de medium.
    if crit:
        grade = "F"
    elif high >= 2:
        grade = "E"
    elif high == 1:
        grade = "D"
    elif s >= 92 and med == 0:
        grade = "A"
    elif s >= 80:
        grade = "B"
    elif s >= 60:
        grade = "C"
    else:
        grade = "D"

    labels = {
        "A": "Excellente posture",
        "B": "Bonne posture",
        "C": "Posture correcte — à durcir",
        "D": "Posture faible",
        "E": "Posture à risque",
        "F": "Compromission probable",
    }
    colors = {
        "A": "#34d399", "B": "#5eead4", "C": "#facc15",
        "D": "#fb923c", "E": "#fb7185", "F": "#f43f5e",
    }
    return {"grade": grade, "label": labels[grade], "color": colors[grade]}


# ── Headers recommandés ─────────────────────────────────────────

RECOMMENDED_HEADERS: List[Tuple[str, str, str]] = [
    ("strict-transport-security", "Strict-Transport-Security",
     "max-age=31536000; includeSubDomains; preload"),
    ("content-security-policy", "Content-Security-Policy",
     "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
     "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
     "object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'"),
    ("x-frame-options", "X-Frame-Options", "SAMEORIGIN"),
    ("x-content-type-options", "X-Content-Type-Options", "nosniff"),
    ("referrer-policy", "Referrer-Policy", "strict-origin-when-cross-origin"),
    ("permissions-policy", "Permissions-Policy",
     "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy", "same-origin"),
    ("cross-origin-resource-policy", "Cross-Origin-Resource-Policy", "same-origin"),
]

# Chemins toujours bloqués côté reverse-proxy
DEFAULT_DENY_PATHS = [
    "/.env", "/.git", "/.svn", "/.htaccess", "/.htpasswd",
    "/.aws", "/.ssh", "/docker-compose.yml", "/Dockerfile",
    "/wp-config.php", "/config.php", "/.DS_Store", "/*.sql", "/*.bak",
]


def _present_header_keys(report: Dict[str, Any]) -> set[str]:
    present = set()
    for line in report.get("headers_present", []) or []:
        low = line.lower()
        for key, label, _ in RECOMMENDED_HEADERS:
            short = label.lower()
            if short in low or key in low:
                present.add(key)
    return present


def _exposed_paths(report: Dict[str, Any]) -> List[str]:
    paths: List[str] = []
    for f in report.get("findings", []):
        if f.get("category") in ("sensitive-data", "secrets") or "exposé" in (f.get("evidence", "").lower()):
            url = f.get("url", "")
            p = urlparse(url).path
            if p and p != "/" and p not in paths:
                paths.append(p)
    return paths


def _flags(report: Dict[str, Any]) -> Dict[str, bool]:
    findings = report.get("findings", [])
    txt = " ".join(f"{f.get('type','')} {f.get('evidence','')}".lower() for f in findings)
    return {
        "cors": "cors" in txt or "access-control-allow-origin" in txt,
        "cookies": any(f.get("category") == "cookies" for f in findings),
        "xss": "xss" in txt,
        "sqli": "sql injection" in txt,
        "redirect": "open redirect" in txt,
        "graphql": "graphql" in txt,
        "mixed": "mixed content" in txt or "contenu mixte" in txt,
        "sri": "sri" in txt or "integrity" in txt,
        "secrets": any(f.get("category") == "secrets" for f in findings),
        "outdated": "obsolète" in txt or "outdated" in txt or "eol" in txt,
    }


def generate_hardening(report: Dict[str, Any], flavor: str = "caddy") -> str:
    host = urlparse(report.get("meta", {}).get("target_final") or "").netloc or "votre-site"
    rs = report.get("risk_summary", {})
    grade = security_grade(rs.get("counts", {}), rs.get("score"))
    present = _present_header_keys(report)
    missing = [(k, l, v) for (k, l, v) in RECOMMENDED_HEADERS if k not in present]
    deny = list(dict.fromkeys(DEFAULT_DENY_PATHS + _exposed_paths(report)))
    flags = _flags(report)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    flavor = (flavor or "caddy").lower()
    if flavor == "nginx":
        body = _nginx(host, missing, present, deny, flags)
    elif flavor == "apache":
        body = _apache(host, missing, present, deny, flags)
    elif flavor == "htaccess":
        body = _htaccess(missing, present, deny, flags)
    else:
        flavor = "caddy"
        body = _caddy(host, missing, present, deny, flags)

    header = "\n".join([
        f"# ════════════════════════════════════════════════════════",
        f"#  PHANTOM — Configuration de durcissement ({flavor})",
        f"#  Cible : {host}",
        f"#  Posture actuelle : grade {grade['grade']} ({grade['label']})",
        f"#  Score : {rs.get('score', '—')}/100 · "
        f"{rs.get('counts', {}).get('critical', 0)} critiques · "
        f"{rs.get('counts', {}).get('high', 0)} hautes",
        f"#  Généré : {now}",
        f"#  {len(missing)} header(s) à ajouter · {len(deny)} chemin(s) à bloquer",
        f"# ════════════════════════════════════════════════════════",
        "",
    ])
    return header + body


def _app_fixes(flags: Dict[str, bool]) -> List[str]:
    out: List[str] = []
    if flags["xss"]:
        out.append("#  XSS : encoder toutes les sorties HTML, activer le CSP ci-dessus en defense-in-depth.")
    if flags["sqli"]:
        out.append("#  SQLi : requêtes paramétrées / ORM uniquement — jamais de concaténation d'input.")
    if flags["redirect"]:
        out.append("#  Open redirect : valider les URLs de redirection contre une whitelist d'origines.")
    if flags["cookies"]:
        out.append("#  Cookies : ajouter Secure; HttpOnly; SameSite=Strict (préfixe __Host- si possible).")
    if flags["cors"]:
        out.append("#  CORS : remplacer Access-Control-Allow-Origin: * par une liste d'origines connues.")
    if flags["graphql"]:
        out.append("#  GraphQL : désactiver l'introspection (__schema) en production.")
    if flags["secrets"]:
        out.append("#  Secrets : révoquer/rotater immédiatement les clés exposées, sortir du code/JS.")
    if flags["mixed"]:
        out.append("#  Contenu mixte : passer toutes les ressources en https:// (ou //).")
    if flags["sri"]:
        out.append("#  SRI : ajouter integrity=\"sha384-…\" crossorigin sur les scripts/CSS tiers.")
    if flags["outdated"]:
        out.append("#  Dépendances : mettre à jour les bibliothèques JS obsolètes/EOL.")
    return out


def _caddy(host, missing, present, deny, flags) -> str:
    lines = [f"{host} {{", "    # ── Headers de sécurité ──", "    header {"]
    for _, label, val in missing:
        lines.append(f'        {label} "{val}"')
    if present:
        lines.append("        # déjà présents : " + ", ".join(sorted(present)))
    lines.append("        -Server")
    lines.append("        -X-Powered-By")
    lines.append("    }")
    lines.append("")
    lines.append("    # ── Chemins sensibles → 404 ──")
    matcher = " ".join(f"{p}*" if not p.endswith("*") else p for p in deny)
    lines.append(f"    @sensitive path {matcher}")
    lines.append("    respond @sensitive 404")
    lines.append("")
    lines.append("    # reverse_proxy localhost:XXXX   # adapter à ton backend")
    lines.append("}")
    app = _app_fixes(flags)
    if app:
        lines.append("")
        lines.append("# ── Corrections applicatives (hors reverse-proxy) ──")
        lines.extend(app)
    return "\n".join(lines)


def _nginx(host, missing, present, deny, flags) -> str:
    lines = [
        "server {",
        "    listen 443 ssl http2;",
        f"    server_name {host};",
        "",
        "    # ── Headers de sécurité ──",
    ]
    for _, label, val in missing:
        lines.append(f'    add_header {label} "{val}" always;')
    if present:
        lines.append("    # déjà présents : " + ", ".join(sorted(present)))
    lines.append("    server_tokens off;")
    lines.append("")
    lines.append("    # ── Chemins sensibles → 404 ──")
    lines.append("    location ~ /\\.(env|git|svn|aws|ssh|htaccess|htpasswd|DS_Store) { deny all; return 404; }")
    lines.append("    location ~* \\.(sql|bak|old|log|swp)$ { deny all; return 404; }")
    for p in deny:
        # exact-match pour chaque chemin sans glob (dotfiles inclus — les dotfiles
        # courants ont aussi la règle regex ci-dessus, le doublon est inoffensif).
        if p.startswith("/") and "." in p and "*" not in p:
            lines.append(f"    location = {p} {{ deny all; return 404; }}")
    lines.append("}")
    app = _app_fixes(flags)
    if app:
        lines.append("")
        lines.append("# ── Corrections applicatives (hors nginx) ──")
        lines.extend(app)
    return "\n".join(lines)


def _apache(host, missing, present, deny, flags) -> str:
    lines = [
        f"<VirtualHost *:443>",
        f"    ServerName {host}",
        "",
        "    # ── Headers de sécurité (mod_headers) ──",
    ]
    for _, label, val in missing:
        lines.append(f'    Header always set {label} "{val}"')
    if present:
        lines.append("    # déjà présents : " + ", ".join(sorted(present)))
    lines.append("    ServerTokens Prod")
    lines.append("    ServerSignature Off")
    lines.append("")
    lines.append("    # ── Chemins sensibles → 404 ──")
    lines.append('    RedirectMatch 404 "(?i)/\\.(env|git|svn|aws|ssh|htaccess|htpasswd|DS_Store)"')
    lines.append('    RedirectMatch 404 "(?i)\\.(sql|bak|old|log|swp)$"')
    lines.append("</VirtualHost>")
    app = _app_fixes(flags)
    if app:
        lines.append("")
        lines.append("# ── Corrections applicatives (hors Apache) ──")
        lines.extend(app)
    return "\n".join(lines)


def _htaccess(missing, present, deny, flags) -> str:
    lines = ["<IfModule mod_headers.c>"]
    for _, label, val in missing:
        lines.append(f'    Header always set {label} "{val}"')
    if present:
        lines.append("    # déjà présents : " + ", ".join(sorted(present)))
    lines.append("</IfModule>")
    lines.append("")
    lines.append("# ── Chemins sensibles → 404 ──")
    lines.append('RedirectMatch 404 "(?i)/\\.(env|git|svn|aws|ssh|htaccess|htpasswd|DS_Store)"')
    lines.append('RedirectMatch 404 "(?i)\\.(sql|bak|old|log|swp)$"')
    app = _app_fixes(flags)
    if app:
        lines.append("")
        lines.append("# ── Corrections applicatives (hors .htaccess) ──")
        lines.extend(app)
    return "\n".join(lines)


# ── Comparaison de deux scans ───────────────────────────────────

def _finding_key(f: Dict[str, Any]) -> str:
    path = urlparse(f.get("url", "")).path or "/"
    return f"{f.get('type','')}|{path}|{f.get('signature','')}|{f.get('parameter') or f.get('param') or ''}"


def compare_reports(report_a: Dict[str, Any], report_b: Dict[str, Any]) -> Dict[str, Any]:
    """A = ancien scan, B = nouveau scan. Calcule fixed / new / persisting."""
    a_find = {_finding_key(f): f for f in report_a.get("findings", [])}
    b_find = {_finding_key(f): f for f in report_b.get("findings", [])}

    fixed = [a_find[k] for k in a_find if k not in b_find]
    new = [b_find[k] for k in b_find if k not in a_find]
    persisting = [b_find[k] for k in b_find if k in a_find]

    rs_a = report_a.get("risk_summary", {})
    rs_b = report_b.get("risk_summary", {})
    grade_a = security_grade(rs_a.get("counts", {}), rs_a.get("score"))
    grade_b = security_grade(rs_b.get("counts", {}), rs_b.get("score"))
    score_a = rs_a.get("score") or 0
    score_b = rs_b.get("score") or 0

    return {
        "target": report_b.get("meta", {}).get("target_final"),
        "score_before": score_a,
        "score_after": score_b,
        "score_delta": score_b - score_a,
        "grade_before": grade_a,
        "grade_after": grade_b,
        "fixed": fixed,
        "new": new,
        "persisting": persisting,
        "counts": {
            "fixed": len(fixed),
            "new": len(new),
            "persisting": len(persisting),
        },
        "verdict": (
            "amélioration" if score_b > score_a
            else "régression" if score_b < score_a
            else "stable"
        ),
    }
