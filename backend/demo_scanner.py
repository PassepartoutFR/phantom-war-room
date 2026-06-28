from __future__ import annotations

import asyncio
import random
from typing import Awaitable, Callable, Dict, List
from urllib.parse import urljoin, urlparse

from events import EventBus, ScanEvent, new_session_id

Emit = Callable[[ScanEvent], Awaitable[None]]


DEMO_GRAPH = {
    "/": {"parent": None, "methods": ["GET"]},
    "/api": {"parent": "/", "methods": ["GET"]},
    "/api/users": {"parent": "/api", "methods": ["GET", "POST"]},
    "/api/auth/login": {"parent": "/api", "methods": ["POST"]},
    "/admin": {"parent": "/", "methods": ["GET"]},
    "/admin/dashboard": {"parent": "/admin", "methods": ["GET"]},
    "/upload": {"parent": "/", "methods": ["GET", "POST"]},
    "/search": {"parent": "/", "methods": ["GET"]},
    "/static/js/app.js": {"parent": "/", "methods": ["GET"]},
    "/.env": {"parent": "/", "methods": ["GET"]},
    "/backup.sql": {"parent": "/", "methods": ["GET"]},
}

VULNS = [
    {
        "type": "SQL Injection",
        "severity": "critical",
        "url_path": "/api/users",
        "param": "id",
        "payload": "1' OR '1'='1' --",
        "evidence": "MySQL syntax error near 'OR'",
        "cve": "CWE-89",
    },
    {
        "type": "Reflected XSS",
        "severity": "high",
        "url_path": "/search",
        "param": "q",
        "payload": "<script>alert(document.domain)</script>",
        "evidence": "Payload reflected unescaped in HTML body",
        "cve": "CWE-79",
    },
    {
        "type": "Unrestricted File Upload",
        "severity": "critical",
        "url_path": "/upload",
        "param": "file",
        "payload": "shell.php",
        "evidence": "Server accepted .php with image/jpeg content-type",
        "cve": "CWE-434",
    },
    {
        "type": "Sensitive Data Exposure",
        "severity": "high",
        "url_path": "/.env",
        "param": None,
        "payload": "GET /.env",
        "evidence": "DB_PASSWORD and API keys exposed",
        "cve": "CWE-200",
    },
    {
        "type": "Broken Authentication",
        "severity": "high",
        "url_path": "/api/auth/login",
        "param": "password",
        "payload": "admin'--",
        "evidence": "Bypassed password check via SQLi in login form",
        "cve": "CWE-287",
    },
    {
        "type": "IDOR",
        "severity": "medium",
        "url_path": "/api/users",
        "param": "user_id",
        "payload": "1042",
        "evidence": "Accessed another user's profile without authorization",
        "cve": "CWE-639",
    },
    {
        "type": "Security Misconfiguration",
        "severity": "medium",
        "url_path": "/admin",
        "param": None,
        "payload": "GET /admin",
        "evidence": "Admin panel accessible without authentication",
        "cve": "CWE-16",
    },
    {
        "type": "Path Traversal",
        "severity": "high",
        "url_path": "/static/js/app.js",
        "param": "file",
        "payload": "../../../etc/passwd",
        "evidence": "root:x:0:0:root:/root:/bin/bash",
        "cve": "CWE-22",
    },
]

AI_TRACES = [
    "Framework Django détecté via header X-Powered-By et cookie csrftoken — priorité SQLi sur paramètres numériques.",
    "Endpoint /search sans encodage HTML — mutation XSS #2 avec event handler pour contourner filtre basique.",
    "Upload accepte magic bytes JPEG sur extension .php — payload polyglot recommandé.",
    "Fichier .env exposé en prod — pas de WAF actif sur chemins sensibles, escalade immédiate.",
    "JWT absent sur /api/users — test IDOR sur user_id incrémental.",
    "Panel /admin sans rate-limit — brute force faisable mais bypass auth plus rapide via SQLi login.",
    "Réponse 500 sur UNION SELECT — base MySQL 8.x confirmée, extraction schema possible.",
    "CORS permissif sur /api/* — exfiltration cross-origin si XSS combiné.",
]


class DemoScanner:
    def __init__(self, bus: EventBus) -> None:
        self.bus = bus
        self._running: Dict[str, bool] = {}

    async def emit(self, session_id: str, event_type: str, data: Dict) -> None:
        await self.bus.publish(ScanEvent(type=event_type, session_id=session_id, data=data))

    async def start(self, target: str, session_id: str | None = None) -> str:
        sid = session_id or new_session_id()
        self._running[sid] = True

        parsed = urlparse(target if "://" in target else f"https://{target}")
        base = f"{parsed.scheme}://{parsed.netloc}"

        await self.emit(sid, "scan_started", {
            "target": base,
            "mode": "demo",
            "phases": ["recon", "crawl", "scan", "analysis"],
        })

        try:
            await self._phase_recon(sid, base)
            if not self._running.get(sid):
                return sid
            await self._phase_crawl(sid, base)
            if not self._running.get(sid):
                return sid
            await self._phase_scan(sid, base)
            if not self._running.get(sid):
                return sid
            await self._phase_analysis(sid, base)
        finally:
            self._running.pop(sid, None)
            await self.emit(sid, "scan_finished", {
                "target": base,
                "duration_ms": random.randint(18000, 42000),
            })

        return sid

    async def stop(self, session_id: str) -> bool:
        if session_id in self._running:
            self._running[session_id] = False
            await self.emit(session_id, "scan_stopped", {})
            return True
        return False

    async def _phase_recon(self, sid: str, base: str) -> None:
        await self.emit(sid, "phase_changed", {"phase": "recon", "label": "Reconnaissance OSINT"})
        checks = [
            ("dns", f"A record → {urlparse(base).netloc}"),
            ("whois", "Registrar: Privacy Protected — CDN Cloudflare détecté"),
            ("tech", "Stack: nginx/1.24 + Django 4.2 + PostgreSQL (headers)"),
            ("subdomain", "api, admin, staging trouvés via cert transparency"),
        ]
        for kind, detail in checks:
            if not self._running.get(sid):
                return
            await self.emit(sid, "recon_finding", {"kind": kind, "detail": detail})
            await asyncio.sleep(random.uniform(0.4, 0.9))

    async def _phase_crawl(self, sid: str, base: str) -> None:
        await self.emit(sid, "phase_changed", {"phase": "crawl", "label": "Crawl surface d'attaque"})
        paths = list(DEMO_GRAPH.keys())
        random.shuffle(paths)

        for path in paths:
            if not self._running.get(sid):
                return
            url = urljoin(base, path)
            meta = DEMO_GRAPH[path]
            parent = meta["parent"]
            parent_url = urljoin(base, parent) if parent else None

            await self.emit(sid, "url_discovered", {
                "url": url,
                "path": path,
                "methods": meta["methods"],
                "parent": parent_url,
                "status": random.choice([200, 200, 200, 301, 403, 500]),
                "size": random.randint(400, 48000),
            })

            if parent_url:
                await self.emit(sid, "graph_edge", {
                    "source": parent_url,
                    "target": url,
                    "relation": "links_to",
                })

            await self.emit(sid, "http_request", {
                "method": "GET",
                "url": url,
                "status": 200,
                "duration_ms": random.randint(45, 380),
                "size": random.randint(400, 48000),
            })
            await asyncio.sleep(random.uniform(0.15, 0.45))

    async def _phase_scan(self, sid: str, base: str) -> None:
        await self.emit(sid, "phase_changed", {"phase": "scan", "label": "Scan vulnérabilités"})
        vulns = VULNS.copy()
        random.shuffle(vulns)

        for vuln in vulns:
            if not self._running.get(sid):
                return
            url = urljoin(base, vuln["url_path"])
            trace = random.choice(AI_TRACES)

            await self.emit(sid, "ai_reasoning", {
                "provider": random.choice(["grok", "claude", "ollama"]),
                "url": url,
                "vuln_type": vuln["type"],
                "reasoning": trace,
                "confidence": round(random.uniform(0.72, 0.98), 2),
            })
            await asyncio.sleep(random.uniform(0.3, 0.7))

            await self.emit(sid, "payload_generated", {
                "url": url,
                "vuln_type": vuln["type"],
                "param": vuln["param"],
                "payload": vuln["payload"],
                "mutation": random.randint(1, 5),
            })

            await self.emit(sid, "http_request", {
                "method": "GET" if vuln["param"] else "POST",
                "url": url,
                "status": random.choice([200, 500, 403]),
                "duration_ms": random.randint(80, 620),
                "payload": vuln["payload"],
                "param": vuln["param"],
            })
            await asyncio.sleep(random.uniform(0.2, 0.5))

            await self.emit(sid, "vuln_found", {
                "type": vuln["type"],
                "severity": vuln["severity"],
                "url": url,
                "param": vuln["param"],
                "payload": vuln["payload"],
                "evidence": vuln["evidence"],
                "cve": vuln["cve"],
            })

            await self.emit(sid, "graph_edge", {
                "source": url,
                "target": f"vuln:{vuln['type'].lower().replace(' ', '_')}",
                "relation": "vulnerable",
                "severity": vuln["severity"],
            })

    async def _phase_analysis(self, sid: str, base: str) -> None:
        await self.emit(sid, "phase_changed", {"phase": "analysis", "label": "Analyse & scoring"})
        summary = {
            "critical": sum(1 for v in VULNS if v["severity"] == "critical"),
            "high": sum(1 for v in VULNS if v["severity"] == "high"),
            "medium": sum(1 for v in VULNS if v["severity"] == "medium"),
            "low": 0,
            "score": random.randint(28, 45),
            "risk_level": "CRITICAL",
        }
        await self.emit(sid, "severity_summary", summary)
        await asyncio.sleep(0.5)
        await self.emit(sid, "ai_reasoning", {
            "provider": "grok",
            "url": base,
            "vuln_type": "Executive Summary",
            "reasoning": (
                f"Surface critique: {summary['critical']} failles critiques dont SQLi et upload RCE. "
                "Chaîne d'exploitation probable: SQLi login → accès admin → upload webshell. "
                "Priorité P0: patcher /api/users et désactiver upload .php."
            ),
            "confidence": 0.94,
        })