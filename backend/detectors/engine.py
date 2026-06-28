"""Moteur de détection modulaire PHANTOM — orchestrateur multi-détecteurs."""

from __future__ import annotations

import asyncio
import re
import secrets
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import aiohttp

from .advanced import run_advanced
from .deep import run_deep
from .wordpress import run_wordpress
from .base import Finding, ScanContext
from .signatures import classify_sensitive_content, header_severity, matches_baseline
from .templates import DetectionTemplate, NUCLEI_TEMPLATES
from .wordlists import (
    GRAPHQL_INTROSPECTION,
    INJECTABLE_PARAMS,
    LFI_PROBES,
    REDIRECT_PARAMS,
    SECRET_PATTERNS,
    SECURITY_HEADERS,
    SENSITIVE_PATHS,
    SQL_ERRORS,
    SQLI_PROBES,
    SSTI_PROBES,
    XSS_PROBES,
)

FetchFn = Callable
EmitFn = Callable


class DetectionEngine:
    """Orchestre tous les modules de détection sur une surface crawlée."""

    def __init__(
        self,
        fetch: FetchFn,
        emit: EmitFn,
        emit_vuln: Callable,
    ) -> None:
        self._fetch = fetch
        self._emit = emit
        self._emit_vuln = emit_vuln

    async def run(
        self,
        sid: str,
        session: aiohttp.ClientSession,
        base: str,
        urls: Set[str],
        meta: Dict[str, Dict],
        bodies: Dict[str, str],
        context: Dict[str, Any],
        running: Callable[[], bool],
    ) -> List[Dict]:
        canonical = min(urls) if urls else base
        baselines = await self._build_baselines(session, base, bodies.get(canonical, ""))

        if baselines.get("soft404_detected"):
            await self._emit(sid, "recon_finding", {
                "kind": "soft404",
                "detail": (
                    "Soft-404 détecté — findings sensibles validés par "
                    "signature de contenu uniquement."
                ),
            })

        ctx = ScanContext(
            session_id=sid,
            base=base,
            canonical_url=canonical,
            urls=urls,
            meta=meta,
            bodies=bodies,
            context=context,
            baselines=baselines,
            running=running,
        )

        findings: List[Finding] = []
        seen: Set[str] = set()

        def add(f: Finding) -> None:
            key = f"{f.type}|{f.url}|{f.param}|{f.signature}|{f.evidence[:60]}"
            if key not in seen:
                seen.add(key)
                findings.append(f)

        # Phase 1 — headers & cookies sur URL canonique
        await self._detect_headers(ctx, session, add)
        await self._detect_cookies(ctx, session, add)
        await self._detect_http_methods(ctx, session, add)
        await self._detect_server_info(ctx, session, add)

        # Phase 2 — analyse des URLs crawlées
        for url in urls:
            if not running():
                break
            await self._detect_cors(ctx, session, url, add)
            await self._detect_secrets_in_body(ctx, url, add)
            await self._detect_injections(ctx, session, url, add)
            await self._detect_open_redirect(ctx, session, url, add)
            await self._detect_forms(ctx, url)

        # Phase 3 — paths sensibles + templates Nuclei
        await self._detect_sensitive_paths(ctx, session, add)
        await self._detect_templates(ctx, session, add)

        # Phase 4 — probes actives (GraphQL, robots)
        await self._detect_graphql(ctx, session, add)
        await self._detect_robots(ctx, session, add)

        # Phase 5 — détecteurs avancés (composants tiers, contenu mixte,
        # SRI, directory listing, cache/cookies, fingerprint défenses).
        # Isolé : un échec ici ne doit pas faire perdre les findings standard.
        if running():
            try:
                await run_advanced(self, ctx, session, add)
            except Exception as e:
                await self._emit(sid, "recon_finding", {
                    "kind": "error",
                    "detail": f"Détecteurs avancés interrompus: {e}",
                })

        # Phase 6 — détection approfondie (SQLi aveugle, DOM-XSS, JWT, SSRF,
        # CSRF, Host header) + énumération WordPress + mapping CVE connues.
        if running():
            try:
                await run_deep(self, ctx, session, add)
            except Exception as e:
                await self._emit(sid, "recon_finding", {
                    "kind": "error", "detail": f"Analyse approfondie interrompue: {e}",
                })
        if running():
            try:
                await run_wordpress(self, ctx, session, add)
            except Exception:
                pass
        try:
            await self._detect_known_cves(ctx, session, add)
        except Exception:
            pass

        # Phase 7 — validation active (re-test des findings réflectifs)
        if running() and findings:
            await self._validate_findings(ctx, session, findings)

        # Enrichissement final : CVSS v3.1 + PoC + requête par défaut
        from cvss import cvss_for
        vulns: List[Dict] = []
        for f in findings:
            if not f.cvss:
                f.cvss, f.cvss_vector = cvss_for(f.type, f.severity)
            if not f.request:
                f.request = f"{f.method} {f.url}"
            if not f.poc:
                f.poc = f"curl -i -sk '{f.url}'"
            v = f.to_dict()
            vulns.append(v)
            await self._emit_vuln(sid, v)

        return vulns

    # ── Baselines ──────────────────────────────────────────────

    async def _build_baselines(
        self, session: aiohttp.ClientSession, base: str, home_body: str
    ) -> Dict:
        token = secrets.token_hex(8)
        bogus_url = urljoin(base, f"/PHANTOM-BASELINE-{token}")
        resp, bogus_body, _ = await self._fetch(session, bogus_url)

        from .signatures import body_fingerprint

        home_hash = body_fingerprint(home_body) if home_body else ""
        bogus_hash = body_fingerprint(bogus_body) if bogus_body else ""
        soft404 = bool(
            bogus_hash and home_hash and bogus_hash == home_hash
            and resp and resp.status in (200, 201)
        )
        return {
            "home_hash": home_hash,
            "home_len": len(home_body),
            "bogus_hash": bogus_hash,
            "bogus_len": len(bogus_body),
            "soft404_detected": soft404,
        }

    # ── Fingerprint → CVE connues ──────────────────────────────

    async def _detect_known_cves(
        self, ctx: ScanContext, session: aiohttp.ClientSession, add: Callable
    ) -> None:
        from fingerprint import fingerprint
        from cve_db import cves_for

        resp, home_body, _ = await self._fetch(session, ctx.canonical_url)
        headers = dict(resp.headers) if resp else {}
        cookies = resp.headers.getall("Set-Cookie", []) if resp else []

        techs = fingerprint(headers, cookies, home_body or "")
        # libs JS dans les autres corps (fichiers .js, pages) — tous les corps crawlés
        seen_tech = {f"{t['product']}:{t['version']}" for t in techs}
        for body in ctx.bodies.values():
            for t in fingerprint({}, [], body or ""):
                key = f"{t['product']}:{t['version']}"
                if key not in seen_tech:
                    seen_tech.add(key)
                    techs.append(t)

        if techs:
            stack = ", ".join(
                f"{t['name']}{' ' + t['version'] if t['version'] else ''}" for t in techs[:8]
            )
            await self._emit(ctx.session_id, "recon_finding", {
                "kind": "tech", "detail": f"Stack identifiée: {stack}",
            })
            await self._emit(ctx.session_id, "fingerprint", {"technologies": techs})

        emitted: set = set()
        for t in techs:
            for match in cves_for(t["product"], t.get("version", "")):
                key = (t["product"], tuple(match["cves"]))
                if key in emitted:
                    continue
                emitted.add(key)
                add(Finding(
                    type=f"Composant vulnérable — {t['name']} {t['version']}".strip(),
                    severity=match["severity"],
                    url=ctx.canonical_url,
                    method="GET",
                    request=f"GET {ctx.canonical_url}  (version via {t['source']})",
                    response=f"{t['name']} {t['version']} — {', '.join(match['cves'])}",
                    evidence=f"{t['name']} {t['version']}: {match['desc']}"
                             + (f" (corrigé en {match['fixed_in']})" if match.get("fixed_in") else ""),
                    cve=match["cves"][0],
                    cve_refs=match["cves"],
                    references=[match["ref"]],
                    category="dependencies",
                    owasp="A06:2021",
                    detector="cve-match",
                    signature=t["product"],
                    confidence=0.8,
                    tags=["cve", "dependencies", t["product"]],
                ))

    # ── Validation active ──────────────────────────────────────

    async def _validate_findings(
        self, ctx: ScanContext, session: aiohttp.ClientSession, findings: List[Finding]
    ) -> None:
        from .wordlists import SQL_ERRORS

        await self._emit(ctx.session_id, "phase_changed", {
            "phase": "validation", "label": "Validation active (anti-faux-positif)",
        })

        confirmable = [
            f for f in findings
            if not f.validated and f.url and f.category in ("injection", "redirect")
        ]
        confirmed = 0
        for f in confirmable[:8]:
            if not ctx.running():
                break
            t = f.type.lower()
            try:
                if "reflected xss" in t and f.payload:
                    _, body, _ = await self._fetch(session, f.url)
                    f.validated = f.payload in body
                elif t == "sql injection" and f.payload:
                    _, body, _ = await self._fetch(session, f.url)
                    f.validated = any(e in body.lower() for e in SQL_ERRORS)
                elif "local file inclusion" in t:
                    _, body, _ = await self._fetch(session, f.url)
                    f.validated = "root:" in body or "[extensions]" in body.lower()
                elif "template injection" in t:
                    _, body, _ = await self._fetch(session, f.url)
                    f.validated = "49" in body and f.payload not in body
                elif "open redirect" in t:
                    resp, _, _ = await self._fetch(session, f.url, allow_redirects=False)
                    f.validated = bool(resp) and "evil.phantom" in resp.headers.get("Location", "")
                else:
                    continue
            except Exception:
                continue
            if f.validated:
                f.confidence = max(f.confidence, 0.92)
                confirmed += 1
            else:
                f.confidence = min(f.confidence, 0.5)

        await self._emit(ctx.session_id, "validation_done", {
            "tested": len(confirmable[:8]), "confirmed": confirmed,
        })

    # ── Headers ────────────────────────────────────────────────

    async def _detect_headers(
        self, ctx: ScanContext, session: aiohttp.ClientSession, add: Callable
    ) -> None:
        resp, _, _ = await self._fetch(session, ctx.canonical_url)
        if not resp:
            return

        header_keys = {k.lower() for k in resp.headers}
        for header, title, owasp in SECURITY_HEADERS:
            if header in header_keys:
                continue
            severity = header_severity(header, ctx.context)
            if severity == "info":
                continue
            note = title
            if ctx.context.get("is_static") and header in (
                "content-security-policy", "permissions-policy"
            ):
                note += " — site statique, surface XSS réduite"
            add(Finding(
                type="Security Misconfiguration",
                severity=severity,
                url=ctx.canonical_url,
                evidence=f"{title} — {note}",
                cve="CWE-16",
                category="headers",
                owasp=owasp,
                detector="header-check",
                signature=header,
                tags=["owasp-headers"],
            ))

    # ── Cookies ────────────────────────────────────────────────

    async def _detect_cookies(
        self, ctx: ScanContext, session: aiohttp.ClientSession, add: Callable
    ) -> None:
        resp, _, _ = await self._fetch(session, ctx.canonical_url)
        if not resp:
            return

        is_https = ctx.context.get("is_https", False)
        raw_cookies = resp.headers.getall("Set-Cookie", [])
        if not raw_cookies:
            return

        for raw in raw_cookies:
            name = raw.split("=", 1)[0].strip()
            lower = raw.lower()
            issues: List[str] = []

            if is_https and "secure" not in lower:
                issues.append("Secure absent")
            if "httponly" not in lower:
                issues.append("HttpOnly absent")
            if "samesite" not in lower:
                issues.append("SameSite absent")

            if not issues:
                continue

            add(Finding(
                type="Insecure Cookie",
                severity="medium" if "HttpOnly absent" in issues else "low",
                url=ctx.canonical_url,
                evidence=f"Cookie `{name}`: {', '.join(issues)}",
                cve="CWE-614",
                category="cookies",
                owasp="A05:2021",
                detector="cookie-audit",
                signature=name,
                tags=["session", "cookies"],
            ))

    # ── HTTP Methods ───────────────────────────────────────────

    async def _detect_http_methods(
        self, ctx: ScanContext, session: aiohttp.ClientSession, add: Callable
    ) -> None:
        if not ctx.running():
            return

        for method in ("TRACE", "OPTIONS"):
            resp, body, elapsed = await self._fetch(session, ctx.canonical_url, method=method)
            if not resp:
                continue

            await self._emit(ctx.session_id, "http_request", {
                "method": method, "url": ctx.canonical_url,
                "status": resp.status, "duration_ms": int(elapsed),
            })

            if method == "TRACE" and resp.status == 200:
                if "TRACE" in body.upper() or method.lower() in body.lower():
                    add(Finding(
                        type="HTTP Method Tampering",
                        severity="medium",
                        url=ctx.canonical_url,
                        evidence="Méthode TRACE activée — risque XST (Cross-Site Tracing)",
                        cve="CWE-16",
                        category="misconfiguration",
                        owasp="A05:2021",
                        detector="http-trace",
                        tags=["trace", "xst"],
                    ))

            if method == "OPTIONS":
                allow = resp.headers.get("Allow", "")
                if allow and any(m in allow.upper() for m in ("PUT", "DELETE", "TRACE")):
                    add(Finding(
                        type="HTTP Method Tampering",
                        severity="low",
                        url=ctx.canonical_url,
                        evidence=f"Méthodes dangereuses autorisées: Allow: {allow}",
                        cve="CWE-16",
                        category="misconfiguration",
                        owasp="A05:2021",
                        detector="http-options",
                        tags=["methods"],
                    ))

    # ── Server info ────────────────────────────────────────────

    async def _detect_server_info(
        self, ctx: ScanContext, session: aiohttp.ClientSession, add: Callable
    ) -> None:
        resp, _, _ = await self._fetch(session, ctx.canonical_url)
        if not resp:
            return

        server = resp.headers.get("Server", "")
        if server and any(c.isdigit() for c in server):
            add(Finding(
                type="Information Disclosure",
                severity="low",
                url=ctx.canonical_url,
                evidence=f"Version serveur exposée: {server}",
                cve="CWE-200",
                category="information-disclosure",
                owasp="A05:2021",
                detector="server-banner",
                tags=["banner"],
            ))

        powered = resp.headers.get("X-Powered-By", "")
        if powered:
            add(Finding(
                type="Information Disclosure",
                severity="low",
                url=ctx.canonical_url,
                evidence=f"X-Powered-By exposé: {powered}",
                cve="CWE-200",
                category="information-disclosure",
                owasp="A05:2021",
                detector="powered-by",
                tags=["banner"],
            ))

    # ── CORS ───────────────────────────────────────────────────

    async def _detect_cors(
        self, ctx: ScanContext, session: aiohttp.ClientSession, url: str, add: Callable
    ) -> None:
        resp, _, _ = await self._fetch(session, url)
        if not resp:
            return

        acao = resp.headers.get("Access-Control-Allow-Origin", "")
        if not acao:
            return

        ct = resp.headers.get("Content-Type", "").lower()
        path = urlparse(url).path

        if path.endswith((".js", ".css", ".map", ".ico", ".png", ".jpg", ".svg", ".woff", ".woff2")):
            return
        if "text/html" in ct:
            return

        is_api = "/api/" in path
        is_json = "application/json" in ct
        if not (is_api or is_json):
            return

        allow_creds = resp.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"

        if acao == "*":
            if allow_creds:
                severity, evidence = "high", (
                    "ACAO: * avec Allow-Credentials:true — exfiltration authentifiée possible"
                )
            else:
                severity, evidence = "low", (
                    "ACAO: * sur API/JSON — impact limité sans credentials"
                )
        else:
            severity, evidence = "medium", f"CORS permissif: Access-Control-Allow-Origin: {acao}"

        add(Finding(
            type="CORS Misconfiguration",
            severity=severity,
            url=str(resp.url),
            evidence=evidence,
            cve="CWE-942",
            category="cors",
            owasp="A05:2021",
            detector="cors-check",
            tags=["cors"],
        ))

        if acao != "*" and "://" in acao:
            acao_host = urlparse(acao).hostname
            if acao_host:
                await self._emit(ctx.session_id, "external_connection", {
                    "host": acao_host,
                    "url": acao,
                    "relation": "cors_origin",
                    "from": url,
                })

    # ── Secret scanning ────────────────────────────────────────

    async def _detect_secrets_in_body(
        self, ctx: ScanContext, url: str, add: Callable
    ) -> None:
        body = ctx.bodies.get(url, "")
        if not body or len(body) < 20:
            return

        for pattern, label, severity in SECRET_PATTERNS:
            if re.search(pattern, body):
                add(Finding(
                    type="Secret Exposure",
                    severity=severity,
                    url=url,
                    evidence=f"{label} détecté dans la réponse",
                    cve="CWE-798",
                    category="secrets",
                    owasp="A02:2021",
                    detector="secret-scanner",
                    signature=label,
                    tags=["trufflehog", "secrets"],
                ))
                break

    # ── Injections ─────────────────────────────────────────────

    async def _detect_injections(
        self, ctx: ScanContext, session: aiohttp.ClientSession, url: str, add: Callable
    ) -> None:
        parsed = urlparse(url)
        params = list(parse_qs(parsed.query).keys()) if parsed.query else []

        if not params and ctx.context.get("has_forms"):
            params = INJECTABLE_PARAMS[:3]

        for param in params[:5]:
            if not ctx.running():
                break
            await self._probe_xss(ctx, session, url, parsed, param, add)
            await self._probe_sqli(ctx, session, url, parsed, param, add)
            await self._probe_lfi(ctx, session, url, parsed, param, add)
            await self._probe_ssti(ctx, session, url, parsed, param, add)

    async def _probe_xss(
        self, ctx: ScanContext, session, url: str, parsed, param: str, add: Callable
    ) -> None:
        for probe in XSS_PROBES[:2]:
            probe_url = (
                f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                f"?{urlencode({param: probe})}"
            )
            resp, body, elapsed = await self._fetch(session, probe_url)
            await self._emit(ctx.session_id, "http_request", {
                "method": "GET", "url": probe_url,
                "status": resp.status if resp else 0,
                "duration_ms": int(elapsed),
                "payload": probe, "param": param,
            })
            if resp and probe in body:
                add(Finding(
                    type="Reflected XSS",
                    severity="high",
                    url=probe_url,
                    param=param,
                    payload=probe,
                    evidence="Probe XSS reflétée sans encodage",
                    cve="CWE-79",
                    category="injection",
                    owasp="A03:2021",
                    detector="xss-probe",
                    tags=["xss"],
                ))
                return

    async def _probe_sqli(
        self, ctx: ScanContext, session, url: str, parsed, param: str, add: Callable
    ) -> None:
        for probe in SQLI_PROBES[:2]:
            probe_url = (
                f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                f"?{urlencode({param: probe})}"
            )
            resp, body, elapsed = await self._fetch(session, probe_url)
            await self._emit(ctx.session_id, "http_request", {
                "method": "GET", "url": probe_url,
                "status": resp.status if resp else 0,
                "duration_ms": int(elapsed),
                "payload": probe, "param": param,
            })
            lower = body.lower()
            if resp and any(err in lower for err in SQL_ERRORS):
                add(Finding(
                    type="SQL Injection",
                    severity="high",
                    url=probe_url,
                    param=param,
                    payload=probe,
                    evidence="Erreur SQL exposée dans la réponse",
                    cve="CWE-89",
                    category="injection",
                    owasp="A03:2021",
                    detector="sqli-probe",
                    tags=["sqli"],
                ))
                return

    async def _probe_lfi(
        self, ctx: ScanContext, session, url: str, parsed, param: str, add: Callable
    ) -> None:
        lfi_params = {"file", "path", "page", "include", "doc", "template", "folder"}
        if param.lower() not in lfi_params and not any(
            p in parsed.path.lower() for p in ("file", "path", "page")
        ):
            return

        for probe in LFI_PROBES[:2]:
            probe_url = (
                f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                f"?{urlencode({param: probe})}"
            )
            resp, body, elapsed = await self._fetch(session, probe_url)
            await self._emit(ctx.session_id, "http_request", {
                "method": "GET", "url": probe_url,
                "status": resp.status if resp else 0,
                "duration_ms": int(elapsed),
                "payload": probe, "param": param,
            })
            if resp and ("root:" in body or "[extensions]" in body.lower()):
                add(Finding(
                    type="Local File Inclusion",
                    severity="critical",
                    url=probe_url,
                    param=param,
                    payload=probe,
                    evidence="Contenu système lu via paramètre (LFI)",
                    cve="CWE-22",
                    category="injection",
                    owasp="A03:2021",
                    detector="lfi-probe",
                    tags=["lfi"],
                ))
                return

    async def _probe_ssti(
        self, ctx: ScanContext, session, url: str, parsed, param: str, add: Callable
    ) -> None:
        for probe in SSTI_PROBES:
            probe_url = (
                f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                f"?{urlencode({param: probe})}"
            )
            resp, body, elapsed = await self._fetch(session, probe_url)
            await self._emit(ctx.session_id, "http_request", {
                "method": "GET", "url": probe_url,
                "status": resp.status if resp else 0,
                "duration_ms": int(elapsed),
                "payload": probe, "param": param,
            })
            if resp and "49" in body and probe not in body:
                add(Finding(
                    type="Server-Side Template Injection",
                    severity="critical",
                    url=probe_url,
                    param=param,
                    payload=probe,
                    evidence="Expression template évaluée (7*7=49 détecté)",
                    cve="CWE-94",
                    category="injection",
                    owasp="A03:2021",
                    detector="ssti-probe",
                    tags=["ssti"],
                ))
                return

    # ── Open Redirect ──────────────────────────────────────────

    async def _detect_open_redirect(
        self, ctx: ScanContext, session: aiohttp.ClientSession, url: str, add: Callable
    ) -> None:
        parsed = urlparse(url)
        base_path = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        evil = "https://evil.phantom.test/redirect"

        for param in REDIRECT_PARAMS[:4]:
            if not ctx.running():
                break
            probe_url = f"{base_path}?{urlencode({param: evil})}"
            resp, _, elapsed = await self._fetch(
                session, probe_url, allow_redirects=False,
            )
            await self._emit(ctx.session_id, "http_request", {
                "method": "GET", "url": probe_url,
                "status": resp.status if resp else 0,
                "duration_ms": int(elapsed),
                "payload": evil, "param": param,
            })
            if not resp:
                continue
            location = resp.headers.get("Location", "")
            if evil in location or "evil.phantom" in location:
                add(Finding(
                    type="Open Redirect",
                    severity="medium",
                    url=probe_url,
                    param=param,
                    payload=evil,
                    evidence=f"Redirection ouverte vers domaine externe: {location[:120]}",
                    cve="CWE-601",
                    category="redirect",
                    owasp="A01:2021",
                    detector="open-redirect",
                    tags=["redirect"],
                ))

    # ── Forms ──────────────────────────────────────────────────

    async def _detect_forms(self, ctx: ScanContext, url: str) -> None:
        for form_fields in ctx.meta.get(url, {}).get("forms", []):
            if not form_fields:
                continue
            await self._emit(ctx.session_id, "ai_reasoning", {
                "provider": "phantom", "url": url, "vuln_type": "Form Analysis",
                "reasoning": (
                    f"Formulaire ({', '.join(form_fields[:4])}) — "
                    "vérifier CSRF, validation et encodage sorties."
                ),
                "confidence": 0.6,
            })

    # ── Sensitive paths ────────────────────────────────────────

    async def _detect_sensitive_paths(
        self, ctx: ScanContext, session: aiohttp.ClientSession, add: Callable
    ) -> None:
        for path in SENSITIVE_PATHS:
            if not ctx.running():
                break
            probe = urljoin(ctx.base, path)
            if probe in ctx.urls:
                continue

            resp, body, elapsed = await self._fetch(session, probe)
            status = resp.status if resp else 0
            content_type = resp.headers.get("Content-Type", "") if resp else ""

            await self._emit(ctx.session_id, "http_request", {
                "method": "GET", "url": probe, "status": status,
                "duration_ms": int(elapsed), "payload": path,
            })

            if not resp or status not in (200, 201):
                continue

            baseline_match = matches_baseline(body, ctx.baselines)
            if baseline_match:
                await self._emit(ctx.session_id, "ai_reasoning", {
                    "provider": "phantom", "url": probe,
                    "vuln_type": "Soft-404 filtered",
                    "reasoning": f"{path} ignoré — corps identique à {baseline_match}",
                    "confidence": 0.92,
                })
                continue

            classified = classify_sensitive_content(body, content_type)
            if not classified:
                continue

            add(Finding(
                type="Sensitive Data Exposure",
                severity=classified["severity"],
                url=probe,
                payload=path,
                evidence=f"{classified['evidence']} [{classified['signature']}]",
                cve="CWE-200",
                category="sensitive-data",
                owasp="A02:2021",
                detector="content-signature",
                signature=classified["signature"],
                tags=["exposure", classified["signature"]],
            ))

            await self._emit(ctx.session_id, "url_discovered", {
                "url": probe, "path": path, "methods": ["GET"],
                "parent": ctx.base, "status": status, "size": len(body),
                "source": "content_signature",
            })

            await asyncio.sleep(0.03)

    # ── Nuclei templates ───────────────────────────────────────

    async def _detect_templates(
        self, ctx: ScanContext, session: aiohttp.ClientSession, add: Callable
    ) -> None:
        for tmpl in NUCLEI_TEMPLATES:
            if not ctx.running():
                break

            probe = urljoin(ctx.base, tmpl.path)
            if probe in ctx.urls:
                continue

            resp, body, elapsed = await self._fetch(session, probe, method=tmpl.method)
            status = resp.status if resp else 0

            await self._emit(ctx.session_id, "http_request", {
                "method": tmpl.method, "url": probe, "status": status,
                "duration_ms": int(elapsed), "payload": tmpl.path,
            })

            if not resp or status not in tmpl.status:
                continue

            if matches_baseline(body, ctx.baselines):
                continue

            if not self._template_matches(tmpl, body):
                continue

            sev = tmpl.severity
            if tmpl.id == "security-txt" or tmpl.id == "robots-txt":
                sev = "info"

            add(Finding(
                type=tmpl.name,
                severity=sev,
                url=probe,
                payload=tmpl.path,
                evidence=tmpl.evidence,
                cve="CWE-200",
                category=tmpl.category,
                owasp=tmpl.owasp,
                detector=f"nuclei:{tmpl.id}",
                signature=tmpl.id,
                tags=tmpl.tags,
            ))

            await self._emit(ctx.session_id, "url_discovered", {
                "url": probe, "path": tmpl.path, "methods": [tmpl.method],
                "parent": ctx.base, "status": status, "size": len(body),
                "source": "nuclei_template",
            })

            await asyncio.sleep(0.03)

    def _template_matches(self, tmpl: DetectionTemplate, body: str) -> bool:
        if not body or not tmpl.matchers:
            return False
        if tmpl.matcher_type == "regex":
            return any(re.search(m, body, re.I) for m in tmpl.matchers)
        lower = body.lower()
        return all(m.lower() in lower for m in tmpl.matchers[:2]) or any(
            m.lower() in lower for m in tmpl.matchers
        )

    # ── GraphQL introspection ──────────────────────────────────

    async def _detect_graphql(
        self, ctx: ScanContext, session: aiohttp.ClientSession, add: Callable
    ) -> None:
        if not ctx.running():
            return

        endpoints = [urljoin(ctx.base, p) for p in ("/graphql", "/api/graphql", "/graphiql")]
        for ep in endpoints:
            resp, body, elapsed = await self._fetch(
                session, ep,
                method="POST",
                json={"query": "{ __schema { types { name } } }"},
                headers={"Content-Type": "application/json"},
            )
            await self._emit(ctx.session_id, "http_request", {
                "method": "POST", "url": ep,
                "status": resp.status if resp else 0,
                "duration_ms": int(elapsed),
                "payload": GRAPHQL_INTROSPECTION[:60],
            })
            if resp and resp.status in (200, 201) and '"__schema"' in body and '"types"' in body:
                add(Finding(
                    type="GraphQL Introspection",
                    severity="medium",
                    url=ep,
                    evidence="Introspection GraphQL activée — schéma API exposé",
                    cve="CWE-200",
                    category="api",
                    owasp="A05:2021",
                    detector="graphql-introspection",
                    signature="graphql_introspection",
                    tags=["graphql", "api"],
                ))
                return

    # ── robots.txt ─────────────────────────────────────────────

    async def _detect_robots(
        self, ctx: ScanContext, session: aiohttp.ClientSession, add: Callable
    ) -> None:
        if not ctx.running():
            return

        robots_url = urljoin(ctx.base, "/robots.txt")
        resp, body, elapsed = await self._fetch(session, robots_url)
        await self._emit(ctx.session_id, "http_request", {
            "method": "GET", "url": robots_url,
            "status": resp.status if resp else 0,
            "duration_ms": int(elapsed),
        })

        if not resp or resp.status != 200:
            return

        disallowed = re.findall(r"Disallow:\s*(/\S+)", body, re.I)
        sensitive = [p for p in disallowed if any(
            s in p.lower() for s in ("admin", "api", "backup", "config", "private", "secret", ".env")
        )]

        if sensitive:
            add(Finding(
                type="Recon — robots.txt",
                severity="info",
                url=robots_url,
                evidence=f"Chemins sensibles dans robots.txt: {', '.join(sensitive[:5])}",
                cve="CWE-200",
                category="discovery",
                owasp="A05:2021",
                detector="robots-parser",
                tags=["recon", "robots"],
            ))