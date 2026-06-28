from __future__ import annotations

import asyncio
import re
import time
from html.parser import HTMLParser
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urldefrag

import aiohttp

from detectors import DetectionEngine
from events import EventBus, ScanEvent, new_session_id
from geoip import resolve_geo

JS_ENDPOINT_PATTERNS = [
    re.compile(r"""fetch\s*\(\s*['"`]([^'"`]+)['"`]""", re.I),
    re.compile(r"""axios\.[a-z]+\s*\(\s*['"`]([^'"`]+)['"`]""", re.I),
    re.compile(r"""\.open\s*\(\s*['"](?:GET|POST|PUT|DELETE)['"]\s*,\s*['"]([^'"]+)['"]""", re.I),
    re.compile(r"""['"`](/api/[a-zA-Z0-9_./?-]+)['"`]"""),
    re.compile(r"""url\s*:\s*['"`]([^'"`]+)['"`]""", re.I),
    re.compile(r"""['"`](https?://[^'"`]+/api/[^'"`]+)['"`]""", re.I),
]

SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
JS_FILE_REF_RE = re.compile(r"""['"](/[a-zA-Z0-9_./-]+\.js)['"]""")

SEVERITY_WEIGHTS = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 1}

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("content-security-policy", "CSP"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
    ("cross-origin-opener-policy", "COOP"),
    ("cross-origin-embedder-policy", "COEP"),
]


class LinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: List[str] = []
        self.script_srcs: List[str] = []
        self.forms: List[List[str]] = []
        self._current_form: Optional[List[str]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr = dict(attrs)
        if tag == "a" and attr.get("href"):
            self.links.append(attr["href"])
        if tag == "script" and attr.get("src"):
            self.script_srcs.append(attr["src"])
        if tag == "form":
            self._current_form = []
        if tag == "input" and self._current_form is not None and attr.get("name"):
            self._current_form.append(attr["name"])

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current_form is not None:
            if self._current_form:
                self.forms.append(self._current_form)
            self._current_form = None


class LiveScanner:
    """Scanner HTTP réel — crawl HTML+JS + moteur de détection modulaire."""

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus
        self._running: Dict[str, bool] = {}
        self._engine = DetectionEngine(
            fetch=self._fetch,
            emit=self.emit,
            emit_vuln=self._emit_vuln,
        )

    async def emit(self, session_id: str, event_type: str, data: Dict) -> None:
        await self.bus.publish(ScanEvent(type=event_type, session_id=session_id, data=data))

    async def start(
        self,
        target: str,
        session_id: str | None = None,
        depth: int = 2,
        max_urls: int = 60,
    ) -> str:
        sid = session_id or new_session_id()
        self._running[sid] = True

        start_url = target if "://" in target else f"http://{target}"
        t0 = time.monotonic()
        vulns: List[Dict] = []

        try:
            timeout = aiohttp.ClientTimeout(total=15, connect=6)
            headers = {"User-Agent": "PHANTOM-LiveScanner/2.0"}

            async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
                final_url, redirect_chain = await self._resolve_redirects(sid, session, start_url)
                parsed = urlparse(final_url)
                base = f"{parsed.scheme}://{parsed.netloc}"

                await self.emit(sid, "scan_started", {
                    "target": base,
                    "requested_url": start_url,
                    "final_url": final_url,
                    "redirect_chain": redirect_chain,
                    "mode": "live",
                    "phases": ["recon", "crawl", "scan", "deep", "validation", "analysis"],
                    "detectors": [
                        "headers", "cookies", "cors", "http-methods",
                        "xss", "sqli", "lfi", "ssti", "open-redirect",
                        "secret-scanner", "sensitive-paths", "nuclei-templates",
                        "graphql", "robots", "outdated-deps", "mixed-content",
                        "sri", "dir-listing", "cache-control", "waf-fingerprint",
                        "blind-sqli", "dom-xss", "jwt", "ssrf", "csrf",
                        "host-header", "cve-match", "wp-enum",
                    ],
                })

                await self._phase_recon(sid, session, base, start_url, final_url, redirect_chain)

                if not self._running.get(sid):
                    return sid

                await self.emit(sid, "phase_changed", {"phase": "crawl", "label": "Crawl HTML + JS"})
                urls, url_meta, bodies = await self._crawl(
                    sid, session, base, final_url, depth, max_urls
                )

                if not self._running.get(sid):
                    return sid

                context = self._assess_context(urls, url_meta, bodies)

                await self.emit(sid, "phase_changed", {
                    "phase": "scan",
                    "label": "Moteur de détection (15 modules)",
                })
                vulns = await self._engine.run(
                    sid, session, base, urls, url_meta, bodies, context,
                    running=lambda: bool(self._running.get(sid)),
                )

                if not self._running.get(sid):
                    return sid

                await self._phase_analysis(sid, vulns, len(urls), context)

        except aiohttp.ClientConnectorError as e:
            await self.emit(sid, "scan_error", {
                "message": f"Impossible de joindre la cible — le serveur tourne ? ({e})",
            })
        except asyncio.TimeoutError:
            await self.emit(sid, "scan_error", {"message": "Timeout — cible trop lente ou injoignable."})
        except Exception as e:
            await self.emit(sid, "scan_error", {"message": str(e)})
        finally:
            self._running.pop(sid, None)
            elapsed = int((time.monotonic() - t0) * 1000)
            await self.emit(sid, "scan_finished", {"target": start_url, "duration_ms": elapsed})

        return sid

    async def stop(self, session_id: str) -> bool:
        if session_id in self._running:
            self._running[session_id] = False
            await self.emit(session_id, "scan_stopped", {})
            return True
        return False

    async def _resolve_redirects(
        self, sid: str, session: aiohttp.ClientSession, start_url: str
    ) -> Tuple[str, List[Dict]]:
        chain: List[Dict] = []
        try:
            async with session.get(start_url, allow_redirects=True) as resp:
                for hop in resp.history:
                    chain.append({
                        "from": str(hop.url),
                        "to": str(hop.headers.get("Location", "")),
                        "status": hop.status,
                    })
                final = str(resp.url)
                if chain:
                    await self.emit(sid, "redirect_resolved", {
                        "requested": start_url,
                        "final": final,
                        "hops": len(chain),
                        "chain": chain,
                        "message": f"Redirigé {start_url} → {final} ({len(chain)} saut(s)) — scan sur l'origine finale",
                    })
                    prev_host = urlparse(start_url).hostname
                    for hop in chain:
                        hop_host = urlparse(hop.get("to", "")).hostname
                        if hop_host and hop_host != prev_host:
                            await self.emit(sid, "external_connection", {
                                "host": hop_host,
                                "url": hop.get("to", ""),
                                "relation": "redirect",
                                "from": hop.get("from", ""),
                                "status": hop.get("status"),
                            })
                            prev_host = hop_host
                return final, chain
        except Exception:
            return start_url, chain

    async def _fetch(
        self, session: aiohttp.ClientSession, url: str, method: str = "GET", **kwargs
    ) -> Tuple[Optional[aiohttp.ClientResponse], str, float]:
        t0 = time.monotonic()
        try:
            async with session.request(method, url, **kwargs) as resp:
                body = await resp.text(errors="replace")
                return resp, body, (time.monotonic() - t0) * 1000
        except Exception:
            return None, "", (time.monotonic() - t0) * 1000

    def _extract_js_endpoints(self, body: str, page_url: str, base_netloc: str) -> List[Tuple[str, str]]:
        found: List[Tuple[str, str]] = []
        seen: Set[str] = set()

        for pattern in JS_ENDPOINT_PATTERNS:
            for match in pattern.findall(body):
                ep = match.strip()
                if not ep or ep.startswith(("data:", "javascript:", "mailto:", "#")):
                    continue
                # ignore les template-literals non résolus extraits du JS minifié
                # (ex: `${API}/api/...`) — faux endpoints qui polluent le scan
                if "${" in ep or "}" in ep:
                    continue
                abs_url = urljoin(page_url, ep)
                parsed = urlparse(abs_url)
                if parsed.netloc and parsed.netloc != base_netloc:
                    if not ep.startswith("/"):
                        continue
                    abs_url = urljoin(f"https://{base_netloc}", ep)
                clean, _ = urldefrag(abs_url)
                if clean not in seen:
                    seen.add(clean)
                    found.append((clean, "js_fetch"))

        return found

    def _extract_external_refs(
        self, body: str, page_url: str, base_netloc: str
    ) -> List[Dict]:
        refs: List[Dict] = []
        seen: Set[str] = set()
        for pattern in JS_ENDPOINT_PATTERNS:
            for match in pattern.findall(body):
                ep = match.strip()
                if not ep or ep.startswith(("data:", "javascript:", "mailto:", "#", "/")):
                    continue
                abs_url = urljoin(page_url, ep)
                parsed = urlparse(abs_url)
                if not parsed.netloc or parsed.netloc == base_netloc:
                    continue
                if parsed.netloc in seen:
                    continue
                seen.add(parsed.netloc)
                refs.append({
                    "host": parsed.netloc,
                    "url": abs_url,
                    "relation": "js_reference",
                    "from": page_url,
                })
        return refs

    def _assess_context(
        self, urls: Set[str], meta: Dict[str, Dict], bodies: Dict[str, str]
    ) -> Dict:
        has_forms = any(m.get("forms") for m in meta.values())
        has_query = any(
            urlparse(u).query and not urlparse(u).path.startswith("/api/")
            for u in urls
        )
        has_api = any("/api/" in urlparse(u).path for u in urls)
        has_user_input = has_forms or has_query
        is_static = not has_user_input
        is_https = all(urlparse(u).scheme == "https" for u in urls if urls)

        return {
            "is_static": is_static,
            "is_https": is_https,
            "has_forms": has_forms,
            "has_query_params": has_query,
            "has_api_endpoints": has_api,
            "url_count": len(urls),
        }

    async def _phase_recon(
        self, sid: str, session: aiohttp.ClientSession,
        base: str, start_url: str, final_url: str, redirect_chain: List[Dict],
    ) -> None:
        await self.emit(sid, "phase_changed", {"phase": "recon", "label": "Reconnaissance réelle"})

        if redirect_chain:
            await self.emit(sid, "recon_finding", {
                "kind": "redirect",
                "detail": f"{start_url} → {final_url} ({len(redirect_chain)} redirection(s))",
            })

        resp, body, elapsed = await self._fetch(session, final_url)
        if not resp:
            await self.emit(sid, "recon_finding", {"kind": "error", "detail": f"Cible injoignable: {final_url}"})
            return

        server = resp.headers.get("Server", "inconnu")
        tech = f"HTTP {resp.status} · Server: {server} · Origine finale: {final_url}"
        await self.emit(sid, "recon_finding", {"kind": "tech", "detail": tech})
        await self.emit(sid, "recon_finding", {
            "kind": "response",
            "detail": f"Page d'accueil: {len(body)} octets en {elapsed:.0f}ms",
        })

        present = [label for h, label in SECURITY_HEADERS if h in {k.lower() for k in resp.headers}]
        if present:
            await self.emit(sid, "recon_finding", {
                "kind": "headers_ok",
                "detail": f"Headers présents: {', '.join(present)}",
            })

        await self.emit(sid, "http_request", {
            "method": "GET", "url": final_url, "status": resp.status,
            "duration_ms": int(elapsed), "size": len(body),
        })

        geo = await resolve_geo(final_url)
        if geo and not geo.get("error"):
            await self.emit(sid, "geo_resolved", geo)
            await self.emit(sid, "recon_finding", {
                "kind": "geo",
                "detail": (
                    f"{geo.get('host')} → {geo.get('ip')} · "
                    f"{geo.get('city', '')}, {geo.get('country', '')} · "
                    f"{geo.get('isp', '')}"
                ),
            })

    async def _crawl(
        self,
        sid: str,
        session: aiohttp.ClientSession,
        base: str,
        start_url: str,
        depth: int,
        max_urls: int,
    ) -> Tuple[Set[str], Dict[str, Dict], Dict[str, str]]:
        parsed_base = urlparse(base)
        visited: Set[str] = set()
        js_fetched: Set[str] = set()
        external_seen: Set[str] = set()
        JS_SOURCES = {"js_file", "js_import", "js_fetch"}
        max_js_hops = 12
        queue: List[Tuple[str, int, str, int]] = [(start_url, 0, "entry", 0)]
        meta: Dict[str, Dict] = {}
        bodies: Dict[str, str] = {}

        while queue and len(visited) < max_urls:
            if not self._running.get(sid):
                break

            url, html_depth, source, js_hops = queue.pop(0)
            clean, _ = urldefrag(url)
            if clean in visited:
                continue
            if source in JS_SOURCES and js_hops > max_js_hops:
                continue
            if source not in JS_SOURCES and html_depth > depth:
                continue

            parsed = urlparse(clean)
            if parsed.netloc and parsed.netloc != parsed_base.netloc:
                continue

            visited.add(clean)
            resp, body, elapsed = await self._fetch(session, clean)
            status = resp.status if resp else 0
            path = parsed.path or "/"
            bodies[clean] = body

            parent = urljoin(base, "/") if path != "/" else None

            page_meta: Dict = {
                "path": path, "status": status, "size": len(body),
                "forms": [], "source": source,
            }

            if resp and "text/html" in resp.headers.get("Content-Type", ""):
                extractor = LinkExtractor()
                try:
                    extractor.feed(body[:300_000])
                except Exception:
                    pass
                page_meta["forms"] = extractor.forms

                for link in extractor.links:
                    abs_link = urljoin(clean, link)
                    abs_clean, _ = urldefrag(abs_link)
                    lp = urlparse(abs_clean)
                    if lp.netloc == parsed_base.netloc and abs_clean not in visited:
                        queue.append((abs_clean, html_depth + 1, "html_link", js_hops))

                for src in extractor.script_srcs:
                    js_url = urljoin(clean, src)
                    js_clean, _ = urldefrag(js_url)
                    jp = urlparse(js_clean)
                    if jp.netloc == parsed_base.netloc and js_clean not in js_fetched:
                        js_fetched.add(js_clean)
                        queue.append((js_clean, html_depth, "js_file", js_hops + 1))

                for ep_url, ep_src in self._extract_js_endpoints(body, clean, parsed_base.netloc):
                    if ep_url not in visited:
                        queue.append((ep_url, html_depth, ep_src, js_hops + 1))

            is_js = resp and (
                "javascript" in resp.headers.get("Content-Type", "")
                or clean.endswith(".js")
            )
            if is_js:
                for ep_url, ep_src in self._extract_js_endpoints(body, clean, parsed_base.netloc):
                    if ep_url not in visited:
                        queue.append((ep_url, html_depth, ep_src, js_hops + 1))
                for js_ref in JS_FILE_REF_RE.findall(body):
                    js_url = urljoin(base, js_ref)
                    js_clean, _ = urldefrag(js_url)
                    if js_clean not in js_fetched and js_clean not in visited:
                        js_fetched.add(js_clean)
                        queue.append((js_clean, html_depth, "js_import", js_hops + 1))

            meta[clean] = page_meta

            for ext in self._extract_external_refs(body, clean, parsed_base.netloc):
                if ext["host"] not in external_seen:
                    external_seen.add(ext["host"])
                    await self.emit(sid, "external_connection", ext)

            methods = ["GET"]
            if "/api/" in path:
                methods = ["GET", "OPTIONS"]

            await self.emit(sid, "url_discovered", {
                "url": clean, "path": path, "methods": methods,
                "parent": parent, "status": status, "size": len(body),
                "source": source,
            })

            if parent and parent in visited:
                await self.emit(sid, "graph_edge", {
                    "source": parent, "target": clean, "relation": "links_to",
                })
            elif source in ("js_fetch", "js_file") and start_url in visited:
                await self.emit(sid, "graph_edge", {
                    "source": start_url, "target": clean,
                    "relation": "api_call" if "/api/" in path else "js_discovered",
                })

            await self.emit(sid, "http_request", {
                "method": "GET", "url": clean, "status": status,
                "duration_ms": int(elapsed), "size": len(body),
            })

            await asyncio.sleep(0.04)

        return visited, meta, bodies

    async def _emit_vuln(self, sid: str, vuln: Dict) -> None:
        await self.emit(sid, "ai_reasoning", {
            "provider": "phantom", "url": vuln["url"], "vuln_type": vuln["type"],
            "reasoning": vuln["evidence"],
            "confidence": 0.85 if vuln["severity"] in ("critical", "high") else 0.65,
        })
        await self.emit(sid, "vuln_found", vuln)
        if vuln["severity"] in ("critical", "high", "medium"):
            await self.emit(sid, "graph_edge", {
                "source": vuln["url"],
                "target": f"vuln:{vuln['type'].lower().replace(' ', '_')}",
                "relation": "vulnerable", "severity": vuln["severity"],
            })

    async def _phase_analysis(self, sid: str, vulns: List[Dict], url_count: int, context: Dict) -> None:
        await self.emit(sid, "phase_changed", {"phase": "analysis", "label": "Analyse & scoring"})
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        categories: Dict[str, int] = {}
        for v in vulns:
            sev = v.get("severity", "info")
            if sev in summary:
                summary[sev] += 1
            cat = v.get("category", "general")
            categories[cat] = categories.get(cat, 0) + 1

        score = max(0, 100 - sum(summary[k] * SEVERITY_WEIGHTS[k] for k in summary))
        max_cvss = max((v.get("cvss", 0) or 0 for v in vulns), default=0.0)
        validated_count = sum(1 for v in vulns if v.get("validated"))
        risk = "LOW"
        if summary["critical"]:
            risk = "CRITICAL"
        elif summary["high"]:
            risk = "HIGH"
        elif summary["medium"]:
            risk = "MEDIUM"

        ctx_note = "site statique" if context.get("is_static") else "app dynamique"

        from hardening import security_grade
        grade = security_grade(summary, score)

        await self.emit(sid, "severity_summary", {
            **summary, "score": score, "risk_level": risk,
            "grade": grade["grade"], "grade_label": grade["label"],
            "grade_color": grade["color"],
            "max_cvss": round(max_cvss, 1),
            "validated": validated_count,
            "urls_scanned": url_count,
            "context": context,
            "categories": categories,
        })
        await self.emit(sid, "ai_reasoning", {
            "provider": "phantom", "url": "", "vuln_type": "Executive Summary",
            "reasoning": (
                f"Scan live (moteur v2): {url_count} URLs ({ctx_note}"
                f"{', APIs détectées' if context.get('has_api_endpoints') else ''}). "
                f"{len(vulns)} findings ({categories}), score {score}/100 — {risk}."
            ),
            "confidence": 0.9,
        })