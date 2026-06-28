"""Énumération WordPress — détection + utilisateurs, xmlrpc, version, REST.

Déclenché seulement si une signature WordPress est présente (évite le bruit
sur les sites non-WP).
"""

from __future__ import annotations

import json
import re
from typing import Callable, List
from urllib.parse import urljoin, urlparse

from .base import Finding, ScanContext

WP_SIGNATURES = ("wp-content", "wp-includes", "wp-json", "/wp-login.php")
WP_GENERATOR_RE = re.compile(r"""generator["'][^>]+content=["']WordPress\s*([\d.]+)""", re.I)


def _is_wordpress(ctx: ScanContext) -> bool:
    for body in ctx.bodies.values():
        low = (body or "")[:100_000].lower()
        if any(sig in low for sig in WP_SIGNATURES):
            return True
    return False


async def run_wordpress(engine, ctx: ScanContext, session, add: Callable) -> None:
    if not _is_wordpress(ctx):
        return

    await engine._emit(ctx.session_id, "recon_finding", {
        "kind": "tech", "detail": "WordPress détecté — énumération ciblée",
    })

    # version (meta generator)
    version = ""
    for body in ctx.bodies.values():
        m = WP_GENERATOR_RE.search(body or "")
        if m:
            version = m.group(1)
            break
    if version:
        add(Finding(
            type="Information Disclosure",
            severity="low",
            url=ctx.base,
            method="GET",
            request=f"GET {ctx.base}",
            response=f"<meta name=generator content='WordPress {version}'>",
            evidence=f"Version WordPress exposée: {version} — facilite le ciblage de CVE",
            cve="CWE-200", category="information-disclosure", owasp="A05:2021",
            detector="wp-version", signature="wp_generator",
            confidence=0.9, tags=["wordpress", "version"],
        ))

    # énumération utilisateurs via REST API
    if ctx.running():
        users_url = urljoin(ctx.base, "/wp-json/wp/v2/users")
        resp, body, elapsed = await engine._fetch(session, users_url)
        await engine._emit(ctx.session_id, "http_request", {
            "method": "GET", "url": users_url, "status": resp.status if resp else 0,
            "duration_ms": int(elapsed),
        })
        if resp and resp.status == 200 and body.strip().startswith("["):
            try:
                users = json.loads(body)
                names = [u.get("slug") or u.get("name") for u in users if isinstance(u, dict)]
                names = [n for n in names if n][:10]
            except Exception:
                names = []
            if names:
                add(Finding(
                    type="Énumération d'utilisateurs",
                    severity="medium",
                    url=users_url,
                    method="GET",
                    request=f"GET {users_url}",
                    response=f"Utilisateurs exposés: {', '.join(names)}",
                    poc=f"curl -s '{users_url}'",
                    evidence=f"REST API WordPress expose {len(names)} utilisateur(s): {', '.join(names[:5])} — surface de brute-force",
                    cve="CWE-200", category="information-disclosure", owasp="A01:2021",
                    detector="wp-user-enum", signature="wp_rest_users",
                    confidence=0.95, validated=True,
                    tags=["wordpress", "users", "enumeration"],
                ))

    # xmlrpc.php
    if ctx.running():
        xmlrpc = urljoin(ctx.base, "/xmlrpc.php")
        resp, body, elapsed = await engine._fetch(session, xmlrpc)
        await engine._emit(ctx.session_id, "http_request", {
            "method": "GET", "url": xmlrpc, "status": resp.status if resp else 0,
            "duration_ms": int(elapsed),
        })
        if resp and resp.status in (200, 405) and "xml-rpc" in body.lower():
            add(Finding(
                type="Security Misconfiguration",
                severity="medium",
                url=xmlrpc,
                method="GET",
                request=f"GET {xmlrpc}",
                response=body[:120],
                poc=f"curl -i -s '{xmlrpc}'",
                evidence="xmlrpc.php actif — amplification de brute-force (system.multicall) et pingback SSRF",
                cve="CWE-693", category="misconfiguration", owasp="A05:2021",
                detector="wp-xmlrpc", signature="xmlrpc",
                confidence=0.85, validated=True,
                tags=["wordpress", "xmlrpc"],
            ))
