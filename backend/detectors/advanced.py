"""Détecteurs avancés PHANTOM — composants tiers, contenu mixte, SRI,
directory listing, cache sensible, préfixes cookies, fingerprint WAF/CDN.

Conçus comme des fonctions autonomes branchées par le moteur après les
phases standard. Réutilisent au maximum les corps déjà crawlés (0 requête
supplémentaire) sauf pour les probes actives (listing, cache).
"""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from .base import Finding, ScanContext


# ── Fingerprints de bibliothèques JS (version → recommandation) ──
# Conservateur : on signale "obsolète/EOL" + version mini recommandée,
# CWE-1104 (composant tiers non maintenu). Pas de CVE inventé.

def _ver(v: str) -> Tuple[int, ...]:
    # Toujours renvoyer un 3-uplet pour des comparaisons lexicographiques fiables
    # ((3, 5) >= (3, 5, 0) serait False sinon → faux positif).
    nums = [int(p) for p in re.findall(r"\d+", v)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


JS_LIBRARIES = [
    # (nom, regex version, version mini sûre, sévérité si < mini, note)
    ("jQuery", re.compile(r"jquery[^0-9]{0,12}?v?(\d+\.\d+\.\d+)", re.I), (3, 5, 0),
     "high", "XSS connues < 3.5.0 (htmlPrefilter)"),
    ("jQuery UI", re.compile(r"jquery[ ._-]ui[^0-9]{0,12}?v?(\d+\.\d+\.\d+)", re.I), (1, 13, 2),
     "medium", "XSS dans plusieurs widgets < 1.13.2"),
    ("Bootstrap", re.compile(r"bootstrap[^0-9]{0,12}?v?(\d+\.\d+\.\d+)", re.I), (4, 3, 1),
     "medium", "XSS via data-attributes < 4.3.1 / 3.x EOL"),
    ("AngularJS", re.compile(r"angular(?:js)?[^0-9]{0,12}?v?(1\.\d+\.\d+)", re.I), (1, 99, 0),
     "high", "AngularJS 1.x en fin de vie (plus de correctifs sécurité)"),
    ("Lodash", re.compile(r"lodash[^0-9]{0,12}?v?(\d+\.\d+\.\d+)", re.I), (4, 17, 21),
     "medium", "Prototype pollution < 4.17.21"),
    ("Handlebars", re.compile(r"handlebars[^0-9]{0,12}?v?(\d+\.\d+\.\d+)", re.I), (4, 7, 7),
     "high", "RCE / prototype pollution < 4.7.7"),
    ("Moment.js", re.compile(r"moment[^0-9]{0,12}?v?(\d+\.\d+\.\d+)", re.I), (99, 0, 0),
     "low", "Moment.js en maintenance/legacy — migrer vers une alternative"),
    ("Vue", re.compile(r"vue[^0-9]{0,8}?v?(2\.\d+\.\d+)", re.I), (3, 0, 0),
     "low", "Vue 2.x en fin de support (depuis déc. 2023)"),
    ("DOMPurify", re.compile(r"dompurify[^0-9]{0,12}?(\d+\.\d+\.\d+)", re.I), (3, 0, 0),
     "medium", "Bypass de sanitisation corrigés dans les versions récentes"),
]


async def run_advanced(engine, ctx: ScanContext, session, add: Callable) -> None:
    """Point d'entrée appelé par DetectionEngine.run()."""
    await _detect_outdated_js(ctx, add)
    await _detect_mixed_content(ctx, add)
    await _detect_missing_sri(ctx, add)
    if ctx.running():
        await _detect_directory_listing(engine, ctx, session, add)
    if ctx.running():
        await _detect_cache_and_cookies(engine, ctx, session, add)
    if ctx.running():
        await _fingerprint_defenses(engine, ctx, session)


# ── Composants tiers obsolètes ──────────────────────────────────

async def _detect_outdated_js(ctx: ScanContext, add: Callable) -> None:
    seen: set[str] = set()
    for url, body in ctx.bodies.items():
        if not body or len(body) < 30:
            continue
        sample = body[:400_000]
        for name, rx, safe_min, severity, note in JS_LIBRARIES:
            m = rx.search(sample)
            if not m:
                continue
            version = m.group(1)
            if _ver(version) >= safe_min:
                continue
            key = f"{name}:{version}"
            if key in seen:
                continue
            seen.add(key)
            add(Finding(
                type="Composant tiers vulnérable",
                severity=severity,
                url=url,
                evidence=f"{name} {version} détecté — {note}",
                cve="CWE-1104",
                category="dependencies",
                owasp="A06:2021",
                detector="js-lib-fingerprint",
                signature=name.lower().replace(" ", "-"),
                tags=["dependencies", "outdated", name.lower().replace(" ", "")],
            ))


# ── Contenu mixte (HTTPS chargeant du HTTP) ─────────────────────

MIXED_RE = re.compile(r"""<(?:script|img|iframe|link|source|audio|video)[^>]+(?:src|href)\s*=\s*["'](http://[^"']+)["']""", re.I)
_IGNORE_HTTP = ("http://www.w3.org", "http://schemas.", "http://localhost", "http://127.0.0.1", "http://ns.")


async def _detect_mixed_content(ctx: ScanContext, add: Callable) -> None:
    for url, body in ctx.bodies.items():
        if urlparse(url).scheme != "https" or not body:
            continue
        hits = []
        for res in MIXED_RE.findall(body[:300_000]):
            if any(res.startswith(p) for p in _IGNORE_HTTP):
                continue
            hits.append(res)
        if hits:
            add(Finding(
                type="Mixed Content",
                severity="medium",
                url=url,
                evidence=f"Page HTTPS chargeant {len(hits)} ressource(s) HTTP — ex: {hits[0][:90]}",
                cve="CWE-311",
                category="transport",
                owasp="A02:2021",
                detector="mixed-content",
                signature="mixed_content",
                tags=["mixed-content", "tls"],
            ))


# ── SRI manquant sur scripts/CSS tiers ──────────────────────────

SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>", re.I)
LINK_TAG_RE = re.compile(r"<link\b[^>]*>", re.I)
SRC_RE = re.compile(r"""\bsrc\s*=\s*["']([^"']+)["']""", re.I)
HREF_RE = re.compile(r"""\bhref\s*=\s*["']([^"']+)["']""", re.I)
REL_STYLESHEET_RE = re.compile(r"""\brel\s*=\s*["']?stylesheet""", re.I)


async def _detect_missing_sri(ctx: ScanContext, add: Callable) -> None:
    base_host = urlparse(ctx.base).netloc
    for url, body in ctx.bodies.items():
        if not body or "<script" not in body.lower() and "<link" not in body.lower():
            continue
        offenders: List[str] = []
        for tag in SCRIPT_TAG_RE.findall(body[:300_000]):
            src_m = SRC_RE.search(tag)
            if not src_m:
                continue
            src = src_m.group(1)
            sp = urlparse(urljoin(url, src))
            if sp.netloc and sp.netloc != base_host and "integrity" not in tag.lower():
                offenders.append(src)
        for tag in LINK_TAG_RE.findall(body[:300_000]):
            if not REL_STYLESHEET_RE.search(tag):
                continue
            href_m = HREF_RE.search(tag)
            if not href_m:
                continue
            hp = urlparse(urljoin(url, href_m.group(1)))
            if hp.netloc and hp.netloc != base_host and "integrity" not in tag.lower():
                offenders.append(href_m.group(1))
        if offenders:
            add(Finding(
                type="Sub-Resource Integrity manquant",
                severity="low",
                url=url,
                evidence=f"{len(offenders)} ressource(s) tierce(s) sans integrity= — ex: {offenders[0][:90]}",
                cve="CWE-353",
                category="integrity",
                owasp="A08:2021",
                detector="sri-check",
                signature="missing_sri",
                tags=["sri", "supply-chain"],
            ))
            break  # un finding agrégé suffit


# ── Directory listing actif ─────────────────────────────────────

LISTING_DIRS = ["/uploads/", "/files/", "/assets/", "/images/", "/img/",
                "/static/", "/js/", "/css/", "/backup/", "/data/", "/media/"]
LISTING_RE = re.compile(r"index\s+of\s|directory listing for", re.I)


async def _detect_directory_listing(engine, ctx: ScanContext, session, add: Callable) -> None:
    seen = False
    for d in LISTING_DIRS:
        if not ctx.running() or seen:
            break
        probe = urljoin(ctx.base, d)
        if probe in ctx.urls:
            continue
        resp, body, elapsed = await engine._fetch(session, probe)
        status = resp.status if resp else 0
        await engine._emit(ctx.session_id, "http_request", {
            "method": "GET", "url": probe, "status": status,
            "duration_ms": int(elapsed), "payload": d,
        })
        if not resp or status not in (200, 201):
            continue
        if LISTING_RE.search(body[:5000]) and "parent directory" in body.lower():
            seen = True
            add(Finding(
                type="Directory Listing",
                severity="medium",
                url=probe,
                evidence=f"Listing de répertoire activé sur {d} — arborescence exposée",
                cve="CWE-548",
                category="misconfiguration",
                owasp="A05:2021",
                detector="dir-listing",
                signature="dir_listing",
                tags=["listing", "exposure"],
            ))


# ── Cache-Control sensible + préfixes cookies ───────────────────

async def _detect_cache_and_cookies(engine, ctx: ScanContext, session, add: Callable) -> None:
    # Cache-Control sur endpoints API/JSON
    api_urls = [u for u in ctx.urls if "/api/" in urlparse(u).path][:3]
    for u in api_urls:
        if not ctx.running():
            break
        resp, _, _ = await engine._fetch(session, u)
        if not resp:
            continue
        cc = resp.headers.get("Cache-Control", "").lower()
        ct = resp.headers.get("Content-Type", "").lower()
        if "application/json" in ct and not any(x in cc for x in ("no-store", "no-cache", "private")):
            add(Finding(
                type="Réponse sensible cacheable",
                severity="low",
                url=str(resp.url),
                evidence=f"Endpoint JSON sans Cache-Control no-store/private (Cache-Control: {cc or 'absent'})",
                cve="CWE-525",
                category="headers",
                owasp="A05:2021",
                detector="cache-control",
                signature="cacheable_sensitive",
                tags=["cache", "api"],
            ))

    # Préfixes de cookies sur HTTPS
    if ctx.context.get("is_https"):
        resp, _, _ = await engine._fetch(session, ctx.canonical_url)
        if resp:
            for raw in resp.headers.getall("Set-Cookie", []):
                name = raw.split("=", 1)[0].strip()
                if name.startswith(("__Host-", "__Secure-")):
                    continue
                low = name.lower()
                if any(s in low for s in ("sess", "auth", "token", "sid", "login")):
                    add(Finding(
                        type="Cookie sans préfixe sécurisé",
                        severity="low",
                        url=ctx.canonical_url,
                        evidence=f"Cookie de session `{name}` sans préfixe __Host-/__Secure-",
                        cve="CWE-614",
                        category="cookies",
                        owasp="A05:2021",
                        detector="cookie-prefix",
                        signature=name,
                        tags=["cookies", "session"],
                    ))


# ── Fingerprint WAF / CDN (informationnel, pas un finding) ──────

DEFENSE_SIGNATURES = [
    ("Cloudflare", lambda h: "cf-ray" in h or "cloudflare" in h.get("server", "").lower()),
    ("Akamai", lambda h: "akamai" in h.get("server", "").lower() or "x-akamai-transformed" in h),
    ("Sucuri", lambda h: "x-sucuri-id" in h or "sucuri" in h.get("server", "").lower()),
    ("AWS CloudFront", lambda h: "cloudfront" in h.get("via", "").lower() or "x-amz-cf-id" in h),
    ("Fastly", lambda h: "fastly" in h.get("x-served-by", "").lower() or "fastly" in h.get("via", "").lower()),
    ("Imperva/Incapsula", lambda h: "x-iinfo" in h or "incap_ses" in str(h)),
    ("Vercel", lambda h: "vercel" in h.get("server", "").lower() or "x-vercel-id" in h),
    ("Netlify", lambda h: "netlify" in h.get("server", "").lower()),
]


async def _fingerprint_defenses(engine, ctx: ScanContext, session) -> None:
    resp, _, _ = await engine._fetch(session, ctx.canonical_url)
    if not resp:
        return
    hdrs = {k.lower(): v for k, v in resp.headers.items()}
    detected: List[str] = []
    for name, test in DEFENSE_SIGNATURES:
        try:
            if test(hdrs):
                detected.append(name)
        except Exception:
            continue
    if detected:
        await engine._emit(ctx.session_id, "recon_finding", {
            "kind": "defense",
            "detail": f"Protection en place: {', '.join(detected)} (WAF/CDN détecté)",
        })
        await engine._emit(ctx.session_id, "defense_detected", {
            "providers": detected,
        })
