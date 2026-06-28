from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

REMEDIATIONS: Dict[str, Dict[str, Any]] = {
    "content-security-policy": {
        "title": "Ajouter Content-Security-Policy",
        "priority": "P2",
        "caddy": (
            "header Content-Security-Policy "
            "\"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'\""
        ),
        "nginx": (
            "add_header Content-Security-Policy "
            "\"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "connect-src 'self'\" always;"
        ),
        "note": "Ajuster connect-src si des APIs tierces sont appelées. Sur site 100% statique sans input, priorité basse.",
    },
    "permissions-policy": {
        "title": "Ajouter Permissions-Policy",
        "priority": "P3",
        "caddy": 'header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()"',
        "nginx": 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
        "note": "Restreint les APIs navigateur non utilisées par l'application.",
    },
    "strict-transport-security": {
        "title": "Forcer HTTPS via HSTS",
        "priority": "P1",
        "caddy": "header Strict-Transport-Security \"max-age=31536000; includeSubDomains\"",
        "nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        "note": "À activer uniquement si HTTPS est stable sur toute la stack.",
    },
    "x-frame-options": {
        "title": "Anti-clickjacking",
        "priority": "P2",
        "caddy": "header X-Frame-Options SAMEORIGIN",
        "nginx": "add_header X-Frame-Options SAMEORIGIN always;",
        "note": "Ou utiliser frame-ancestors dans CSP.",
    },
    "x-content-type-options": {
        "title": "Anti MIME-sniffing",
        "priority": "P2",
        "caddy": "header X-Content-Type-Options nosniff",
        "nginx": "add_header X-Content-Type-Options nosniff always;",
        "note": "",
    },
    "referrer-policy": {
        "title": "Contrôler le Referer",
        "priority": "P3",
        "caddy": "header Referrer-Policy strict-origin-when-cross-origin",
        "nginx": "add_header Referrer-Policy strict-origin-when-cross-origin always;",
        "note": "",
    },
    "cross-origin-opener-policy": {
        "title": "Isolation COOP",
        "priority": "P3",
        "caddy": "header Cross-Origin-Opener-Policy same-origin",
        "nginx": "add_header Cross-Origin-Opener-Policy same-origin always;",
        "note": "Utile si l'app ouvre des fenêtres cross-origin.",
    },
    "cross-origin-embedder-policy": {
        "title": "Isolation COEP",
        "priority": "P4",
        "caddy": "header Cross-Origin-Embedder-Policy require-corp",
        "nginx": "add_header Cross-Origin-Embedder-Policy require-corp always;",
        "note": "Peut casser des assets tiers — tester avant prod.",
    },
    "cors-wildcard": {
        "title": "Restreindre CORS",
        "priority": "P2",
        "caddy": "# CORS au niveau reverse_proxy ou handler API — éviter Access-Control-Allow-Origin: *",
        "nginx": "# limiter à des origines connues : add_header Access-Control-Allow-Origin https://ton-domaine;",
        "note": "ACAO * sur des endpoints API publics est acceptable si données non sensibles et lecture seule.",
    },
    "sensitive-path": {
        "title": "Bloquer chemins sensibles",
        "priority": "P0",
        "caddy": "handle_path /.env { respond 404 }\nhandle_path /.git/* { respond 404 }",
        "nginx": "location ~ /\\. { deny all; return 404; }",
        "note": "PHANTOM filtre les soft-404 (même coquille HTML que la home). Vérifier la signature de contenu.",
    },
    "reflected-xss": {
        "title": "Corriger XSS réfléchi",
        "priority": "P0",
        "caddy": "# Corriger côté application : encoder les sorties HTML",
        "nginx": "# Pas de mitigation nginx seule — fix applicatif requis",
        "note": "Échapper HTML sur tous les paramètres reflétés. Activer CSP en defense-in-depth.",
    },
    "sql-injection": {
        "title": "Corriger injection SQL",
        "priority": "P0",
        "caddy": "# Fix applicatif : requêtes paramétrées / ORM",
        "nginx": "# WAF optionnel en complément, pas en remplacement",
        "note": "Ne jamais concaténer l'input utilisateur dans du SQL.",
    },
    "insecure-cookie": {
        "title": "Sécuriser les cookies de session",
        "priority": "P1",
        "caddy": "# Configurer côté app : Secure; HttpOnly; SameSite=Strict",
        "nginx": "# Idem — flags cookie au niveau application",
        "note": "Tous les cookies de session doivent avoir Secure (HTTPS), HttpOnly et SameSite.",
    },
    "open-redirect": {
        "title": "Corriger open redirect",
        "priority": "P1",
        "caddy": "# Valider les URLs de redirection contre une whitelist",
        "nginx": "# Fix applicatif requis",
        "note": "Ne jamais rediriger vers des URLs externes non validées.",
    },
    "secret-exposure": {
        "title": "Révoquer et retirer les secrets exposés",
        "priority": "P0",
        "caddy": "# Retirer les secrets du code/JS et révoquer les clés",
        "nginx": "# Bloquer l'accès aux fichiers sensibles",
        "note": "Rotation immédiate des clés API/tokens détectés.",
    },
    "lfi-ssti": {
        "title": "Corriger inclusion template/fichier",
        "priority": "P0",
        "caddy": "# Fix applicatif : whitelist des fichiers, pas de concat user input",
        "nginx": "# WAF en complément",
        "note": "LFI/SSTI = exécution/lecture arbitraire — correction urgente.",
    },
    "graphql-introspection": {
        "title": "Désactiver introspection GraphQL en prod",
        "priority": "P2",
        "caddy": "# Désactiver __schema en production",
        "nginx": "# Idem côté serveur GraphQL",
        "note": "L'introspection expose tout le schéma API aux attaquants.",
    },
    "outdated-deps": {
        "title": "Mettre à jour les composants tiers obsolètes",
        "priority": "P1",
        "caddy": "# Mise à jour applicative — pas de fix reverse-proxy",
        "nginx": "# Idem — bumper les versions de bibliothèques JS",
        "note": "Mettre à jour jQuery/Bootstrap/Angular/Lodash etc. vers une version maintenue. Vérifier les advisories (Snyk, GitHub).",
    },
    "mixed-content": {
        "title": "Éliminer le contenu mixte",
        "priority": "P2",
        "caddy": "header Content-Security-Policy \"upgrade-insecure-requests\"",
        "nginx": "# add_header Content-Security-Policy \"upgrade-insecure-requests\" always;",
        "note": "Passer toutes les ressources en https:// (ou //). upgrade-insecure-requests en filet de sécurité.",
    },
    "sri": {
        "title": "Ajouter Sub-Resource Integrity sur les ressources tierces",
        "priority": "P3",
        "caddy": "# integrity=\"sha384-…\" crossorigin=\"anonymous\" sur <script>/<link> tiers",
        "nginx": "# Fix côté HTML — ajouter l'attribut integrity",
        "note": "Protège contre la compromission d'un CDN tiers (supply-chain).",
    },
    "dir-listing": {
        "title": "Désactiver le directory listing",
        "priority": "P2",
        "caddy": "# file_server { } sans browse — ne pas activer le listing",
        "nginx": "autoindex off;",
        "note": "Désactiver l'indexation automatique des répertoires.",
    },
    "cache-control": {
        "title": "Empêcher la mise en cache des réponses sensibles",
        "priority": "P3",
        "caddy": "header /api/* Cache-Control \"no-store\"",
        "nginx": "location /api/ { add_header Cache-Control \"no-store\" always; }",
        "note": "Les réponses API/JSON authentifiées ne doivent pas être cachées.",
    },
    "jwt": {
        "title": "Renforcer la validation des JWT",
        "priority": "P0",
        "caddy": "# Fix applicatif : rejeter alg:none, vérifier la signature",
        "nginx": "# Idem — validation côté application/auth",
        "note": "Rejeter alg:none, utiliser un secret HMAC ≥256 bits (ou RS256), vérifier exp/aud/iss côté serveur.",
    },
    "ssrf": {
        "title": "Corriger la SSRF",
        "priority": "P0",
        "caddy": "# Bloquer l'accès sortant vers 169.254.169.254 / IP internes",
        "nginx": "# Idem au niveau réseau/egress",
        "note": "Whitelist d'hôtes autorisés, blocage des IP privées/métadonnées (169.254.169.254), pas de fetch d'URL fournie par l'utilisateur.",
    },
    "csrf": {
        "title": "Ajouter une protection CSRF",
        "priority": "P1",
        "caddy": "# Fix applicatif : jeton anti-CSRF par formulaire",
        "nginx": "# Cookies en SameSite=Strict/Lax au niveau application",
        "note": "Jeton anti-CSRF synchronisé sur chaque formulaire d'état + cookies SameSite.",
    },
    "host-header": {
        "title": "Valider l'en-tête Host",
        "priority": "P2",
        "caddy": "# Caddy valide déjà le Host via le bloc de site — ne pas refléter X-Forwarded-Host",
        "nginx": "if ($host !~* ^(ton-domaine\\.com)$) { return 444; }",
        "note": "Whitelist stricte des domaines servis, ne jamais réfléchir Host/X-Forwarded-Host sans validation.",
    },
    "wordpress": {
        "title": "Durcir WordPress",
        "priority": "P2",
        "caddy": "@wpsensitive path /xmlrpc.php /wp-json/wp/v2/users*\n  respond @wpsensitive 403",
        "nginx": "location = /xmlrpc.php { deny all; }\nlocation ~ ^/wp-json/wp/v2/users { deny all; }",
        "note": "Désactiver xmlrpc.php, restreindre l'énumération d'utilisateurs via REST, masquer la version.",
    },
}


def _ev(events: List[Dict], event_type: str) -> List[Dict]:
    return [e for e in events if e.get("type") == event_type]


def _first(events: List[Dict], event_type: str) -> Optional[Dict]:
    hits = _ev(events, event_type)
    return hits[0] if hits else None


def _match_remediation(evidence: str, vuln_type: str, category: str = "") -> Dict[str, Any]:
    ev = evidence.lower()
    vt = vuln_type.lower()
    cat = category.lower()

    if "jwt" in vt or cat == "auth":
        return REMEDIATIONS["jwt"]
    if "ssrf" in vt or cat == "ssrf":
        return REMEDIATIONS["ssrf"]
    if "csrf" in vt or cat == "csrf":
        return REMEDIATIONS["csrf"]
    if "host header" in vt:
        return REMEDIATIONS["host-header"]
    if "wordpress" in vt or "xmlrpc" in ev or "wordpress" in ev:
        return REMEDIATIONS["wordpress"]
    if cat == "dependencies" or "composant tiers" in vt or "composant vulnérable" in vt or "obsolète" in ev:
        return REMEDIATIONS["outdated-deps"]
    if "mixed content" in vt or cat == "transport":
        return REMEDIATIONS["mixed-content"]
    if "sub-resource integrity" in vt or cat == "integrity":
        return REMEDIATIONS["sri"]
    if "directory listing" in vt or "listing de répertoire" in ev:
        return REMEDIATIONS["dir-listing"]
    if "cacheable" in vt or "cache-control" in ev:
        return REMEDIATIONS["cache-control"]
    if cat == "cookies" or "cookie" in vt:
        return REMEDIATIONS["insecure-cookie"]
    if cat == "redirect" or "open redirect" in vt:
        return REMEDIATIONS["open-redirect"]
    if cat == "secrets" or "secret" in vt:
        return REMEDIATIONS["secret-exposure"]
    if "lfi" in vt or "template injection" in vt or cat == "injection" and ("lfi" in ev or "ssti" in ev):
        return REMEDIATIONS["lfi-ssti"]
    if "graphql" in vt or cat == "api":
        return REMEDIATIONS["graphql-introspection"]

    if "csp" in ev or "content-security-policy" in ev:
        return REMEDIATIONS["content-security-policy"]
    if "permissions-policy" in ev:
        return REMEDIATIONS["permissions-policy"]
    if "hsts" in ev or "strict-transport" in ev:
        return REMEDIATIONS["strict-transport-security"]
    if "x-frame-options" in ev:
        return REMEDIATIONS["x-frame-options"]
    if "x-content-type-options" in ev:
        return REMEDIATIONS["x-content-type-options"]
    if "referrer-policy" in ev:
        return REMEDIATIONS["referrer-policy"]
    if "coop" in ev:
        return REMEDIATIONS["cross-origin-opener-policy"]
    if "coep" in ev:
        return REMEDIATIONS["cross-origin-embedder-policy"]
    if "cors" in ev or "access-control-allow-origin" in ev:
        return REMEDIATIONS["cors-wildcard"]
    if vuln_type == "Sensitive Data Exposure":
        return REMEDIATIONS["sensitive-path"]
    if "xss" in vuln_type.lower():
        return REMEDIATIONS["reflected-xss"]
    if "sql" in vuln_type.lower():
        return REMEDIATIONS["sql-injection"]
    return {
        "title": "Investigation manuelle",
        "priority": "P?",
        "caddy": "# Analyser le finding et corriger côté infra ou application",
        "nginx": "# Idem — adapter à la stack",
        "note": evidence,
    }


def generate_report(events: List[Dict]) -> Dict[str, Any]:
    if not events:
        return {"error": "Aucun événement pour cette session"}

    started = _first(events, "scan_started")
    finished = _first(events, "scan_finished")
    summary_ev = _first(events, "severity_summary")
    redirect_ev = _first(events, "redirect_resolved")

    meta = {
        "generator": "PHANTOM War Room",
        "version": "2.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "session_id": events[0].get("session_id"),
        "target_requested": started["data"].get("requested_url") if started else None,
        "target_final": (
            started["data"].get("final_url") or started["data"].get("target")
            if started else None
        ),
        "mode": started["data"].get("mode") if started else "unknown",
        "duration_ms": finished["data"].get("duration_ms") if finished else None,
        "redirect": redirect_ev["data"] if redirect_ev else None,
    }

    context = summary_ev["data"].get("context", {}) if summary_ev else {}

    urls = []
    for e in _ev(events, "url_discovered"):
        d = e["data"]
        urls.append({
            "url": d.get("url"),
            "path": d.get("path"),
            "status": d.get("status"),
            "source": d.get("source", "unknown"),
            "is_api": "/api/" in (d.get("path") or ""),
        })

    headers_ok = [
        e["data"]["detail"]
        for e in _ev(events, "recon_finding")
        if e["data"].get("kind") == "headers_ok"
    ]

    vulns = []
    for e in _ev(events, "vuln_found"):
        d = e["data"]
        fix = _match_remediation(
            d.get("evidence", ""), d.get("type", ""), d.get("category", ""),
        )
        vulns.append({
            "type": d.get("type"),
            "severity": d.get("severity"),
            "url": d.get("url"),
            "parameter": d.get("param"),
            "evidence": d.get("evidence"),
            "cve": d.get("cve"),
            "cve_refs": d.get("cve_refs", []),
            "references": d.get("references", []),
            "payload": d.get("payload"),
            "category": d.get("category", "general"),
            "owasp": d.get("owasp", ""),
            "detector": d.get("detector", ""),
            "signature": d.get("signature", ""),
            "tags": d.get("tags", []),
            "method": d.get("method", "GET"),
            "request": d.get("request", ""),
            "response": d.get("response", ""),
            "poc": d.get("poc", ""),
            "cvss": d.get("cvss", 0),
            "cvss_vector": d.get("cvss_vector", ""),
            "confidence": d.get("confidence", 0.6),
            "validated": d.get("validated", False),
            "remediation": fix,
        })

    by_severity: Dict[str, List] = {}
    for v in vulns:
        by_severity.setdefault(v["severity"], []).append(v)

    executive = _first(events, "ai_reasoning")
    exec_text = ""
    for e in reversed(_ev(events, "ai_reasoning")):
        if e["data"].get("vuln_type") == "Executive Summary":
            exec_text = e["data"].get("reasoning", "")
            break

    counts = {
        k: summary_ev["data"].get(k, 0)
        for k in ("critical", "high", "medium", "low", "info")
    } if summary_ev else {}
    score_val = summary_ev["data"].get("score") if summary_ev else None

    from hardening import security_grade
    grade = security_grade(counts, score_val)

    summary = {
        "score": score_val,
        "risk_level": summary_ev["data"].get("risk_level") if summary_ev else None,
        "grade": grade["grade"],
        "grade_label": grade["label"],
        "max_cvss": summary_ev["data"].get("max_cvss") if summary_ev else None,
        "validated": summary_ev["data"].get("validated") if summary_ev else None,
        "counts": counts,
        "urls_scanned": summary_ev["data"].get("urls_scanned") if summary_ev else len(urls),
        "context": context,
    }

    priorities = _build_action_plan(vulns, context)

    return {
        "meta": meta,
        "executive_summary": exec_text or _default_executive(summary, vulns, context),
        "attack_surface": {
            "total_urls": len(urls),
            "api_endpoints": [u for u in urls if u["is_api"]],
            "pages": [u for u in urls if not u["is_api"]],
            "discovery_sources": _count_sources(urls),
        },
        "headers_present": headers_ok,
        "findings": vulns,
        "findings_by_severity": by_severity,
        "risk_summary": summary,
        "action_plan": priorities,
        "llm_instructions": _llm_instructions(meta, context),
    }


def _count_sources(urls: List[Dict]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for u in urls:
        src = u.get("source", "unknown")
        counts[src] = counts.get(src, 0) + 1
    return counts


def _default_executive(summary: Dict, vulns: List, context: Dict) -> str:
    n = len(vulns)
    risk = summary.get("risk_level", "UNKNOWN")
    ctx = "site statique" if context.get("is_static") else "application dynamique"
    return f"{n} finding(s) sur surface {ctx}. Niveau de risque: {risk}."


def _build_action_plan(vulns: List[Dict], context: Dict) -> List[Dict]:
    seen: set[str] = set()
    plan: List[Dict] = []
    order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4, "P?": 5}

    for v in sorted(vulns, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["severity"], 9)):
        fix = v["remediation"]
        key = fix["title"]
        if key in seen:
            continue
        seen.add(key)
        plan.append({
            "priority": fix["priority"],
            "action": fix["title"],
            "caddy_snippet": fix.get("caddy"),
            "nginx_snippet": fix.get("nginx"),
            "note": fix.get("note"),
            "related_findings": [x["evidence"] for x in vulns if x["remediation"]["title"] == key],
        })

    plan.sort(key=lambda x: order.get(x["priority"], 9))
    return plan


def _llm_instructions(meta: Dict, context: Dict) -> str:
    host = urlparse(meta.get("target_final") or "").netloc or "la cible"
    return (
        f"Tu reçois un rapport de scan sécurité PHANTOM sur {host}. "
        "Analyse les findings, confirme les vrais positifs, identifie les faux positifs "
        "(ex: fallback SPA sur chemins sensibles), et propose un plan de correction "
        "priorisé adapté à la stack (Caddy/nginx/app). "
        "Tiens compte du contexte : "
        f"{'site statique sans input utilisateur' if context.get('is_static') else 'application avec surface dynamique'}. "
        "Pour chaque finding, donne : diagnostic, risque réel, snippet de fix, et ordre d'application."
    )


def generate_markdown(report: Dict[str, Any]) -> str:
    if "error" in report:
        return f"# Erreur\n\n{report['error']}"

    m = report["meta"]
    lines = [
        "# PHANTOM — Rapport sécurité (IA-ready)",
        "",
        f"> Généré le {m['generated_at']} · Session `{m['session_id']}` · Mode **{m['mode']}**",
        "",
        "## Métadonnées scan",
        "",
        f"- **URL demandée** : `{m.get('target_requested') or '—'}`",
        f"- **URL analysée (finale)** : `{m.get('target_final')}`",
    ]

    if m.get("redirect"):
        r = m["redirect"]
        lines.append(f"- **Redirection** : `{r.get('requested')}` → `{r.get('final')}` ({r.get('hops')} hop(s))")
        lines.append(f"- **Note** : {r.get('message', '')}")

    rs = report["risk_summary"]
    ctx = rs.get("context", {})
    lines.extend([
        f"- **Durée** : {m.get('duration_ms', '—')} ms",
        f"- **Posture** : Grade **{rs.get('grade', '—')}** ({rs.get('grade_label', '')})",
        f"- **Score** : {rs.get('score')}/100 — **{rs.get('risk_level')}**",
        f"- **Contexte** : {'statique (pas de formulaires/query)' if ctx.get('is_static') else 'dynamique'}",
        f"  - APIs détectées : {'oui' if ctx.get('has_api_endpoints') else 'non'}",
        "",
        "## Résumé exécutif",
        "",
        report["executive_summary"],
        "",
    ])

    if report.get("headers_present"):
        lines.extend(["## Headers déjà corrects", ""])
        for h in report["headers_present"]:
            lines.append(f"- {h}")
        lines.append("")

    surf = report["attack_surface"]
    lines.extend([
        "## Surface d'attaque découverte",
        "",
        f"**{surf['total_urls']}** URLs — sources : {surf['discovery_sources']}",
        "",
    ])

    if surf["api_endpoints"]:
        lines.append("### Endpoints API")
        for u in surf["api_endpoints"]:
            lines.append(f"- `{u['path']}` (HTTP {u.get('status')}, source: {u.get('source')})")
        lines.append("")

    if surf["pages"]:
        lines.append("### Pages / assets")
        for u in surf["pages"][:20]:
            lines.append(f"- `{u['path']}` [{u.get('source')}]")
        if len(surf["pages"]) > 20:
            lines.append(f"- … et {len(surf['pages']) - 20} autres")
        lines.append("")

    lines.extend(["## Findings", ""])

    if not report["findings"]:
        lines.append("*Aucun finding.*")
    else:
        for v in report["findings"]:
            meta_parts = []
            if v.get("category"):
                meta_parts.append(f"cat: {v['category']}")
            if v.get("owasp"):
                meta_parts.append(v["owasp"])
            if v.get("detector"):
                meta_parts.append(f"det: {v['detector']}")
            meta_line = f" ({', '.join(meta_parts)})" if meta_parts else ""
            cvss = v.get("cvss") or 0
            badge = "✅ VALIDÉ" if v.get("validated") else f"conf. {int(v.get('confidence', 0.6) * 100)}%"
            lines.extend([
                f"### [{v['severity'].upper()}] {v['type']}{meta_line}",
                "",
                f"- **CVSS** : {cvss}/10 `{v.get('cvss_vector', '')}` — {badge}",
                f"- **URL** : `{v['url']}`",
                f"- **Preuve** : {v['evidence']}",
            ])
            if v.get("request"):
                lines.append(f"- **Requête** : `{v['request']}`")
            if v.get("response"):
                lines.append(f"- **Réponse** : {v['response']}")
            if v.get("cve_refs"):
                refs = ", ".join(v["cve_refs"])
                lines.append(f"- **CVE** : {refs}")
            elif v.get("cve"):
                lines.append(f"- **Référence** : {v['cve']}")
            if v.get("poc"):
                lines.extend(["- **PoC** :", "```bash", v["poc"], "```"])
            lines.append("")

    lines.extend(["## Plan d'action recommandé", ""])

    for i, action in enumerate(report["action_plan"], 1):
        lines.extend([
            f"### {i}. [{action['priority']}] {action['action']}",
            "",
            f"{action.get('note', '')}",
            "",
            "**Caddy :**",
            "```",
            action.get("caddy_snippet", ""),
            "```",
            "",
            "**Nginx :**",
            "```",
            action.get("nginx_snippet", ""),
            "```",
            "",
        ])

    lines.extend([
        "## Instructions pour l'IA",
        "",
        report["llm_instructions"],
        "",
        "---",
        "",
        "*Colle ce rapport à Claude/Grok/Cursor et demande : « Valide ces findings et génère les correctifs pour ma stack. »*",
    ])

    return "\n".join(lines)


def generate_llm_prompt(report: Dict[str, Any]) -> str:
    if "error" in report:
        return report["error"]

    md = generate_markdown(report)
    host = urlparse(report["meta"].get("target_final") or "").netloc

    return f"""# Rôle
Tu es un expert sécurité web. Analyse ce rapport PHANTOM et produis un plan de correction concret.

# Consignes
1. Confirme ou infirme chaque finding (vrai positif / faux positif / incomplet)
2. Calibre la sévérité selon le contexte réel du site
3. Pour chaque vrai positif : snippet de fix (Caddy prioritaire si site statique)
4. Ne propose pas de correctifs pour les headers déjà présents
5. Signale toute surface ratée par le scan (endpoints manquants, etc.)

# Cible
{host}

# Rapport

{md}

# Format de réponse attendu
## Verdict global
## Findings validés (tableau)
## Faux positifs écartés
## Correctifs priorisés (P0 → P4) avec snippets
## Checklist post-fix
"""