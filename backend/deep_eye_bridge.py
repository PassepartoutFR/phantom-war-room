from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urljoin, urlparse

from events import EventBus, ScanEvent, new_session_id

DEEP_EYE_PATH = Path(__file__).resolve().parents[2] / "deep-eye"


class InstrumentedScanner:
    """Wraps Deep Eye ScannerEngine and streams events to PHANTOM."""

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus
        self._running: Dict[str, bool] = {}
        self._available = self._check_availability()

    @property
    def available(self) -> bool:
        return self._available

    def _check_availability(self) -> bool:
        if not DEEP_EYE_PATH.exists():
            return False
        try:
            if str(DEEP_EYE_PATH) not in sys.path:
                sys.path.insert(0, str(DEEP_EYE_PATH))
            from core.scanner_engine import ScannerEngine  # noqa: F401
            return True
        except Exception:
            return False

    async def emit(self, session_id: str, event_type: str, data: Dict) -> None:
        await self.bus.publish(ScanEvent(type=event_type, session_id=session_id, data=data))

    async def start(self, target: str, session_id: str | None = None, quick: bool = True) -> str:
        if not self._available:
            raise RuntimeError("Deep Eye non disponible — utilisez le mode demo")

        sid = session_id or new_session_id()
        self._running[sid] = True

        parsed = urlparse(target if "://" in target else f"https://{target}")
        base = f"{parsed.scheme}://{parsed.netloc}"

        await self.emit(sid, "scan_started", {
            "target": base,
            "mode": "deep-eye",
            "phases": ["recon", "crawl", "scan"],
        })

        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(None, self._run_sync_scan, sid, base, quick, loop)
        finally:
            self._running.pop(sid, None)
            await self.emit(sid, "scan_finished", {"target": base})

        return sid

    def _run_sync_scan(self, sid: str, target: str, quick: bool, loop) -> None:
        if str(DEEP_EYE_PATH) not in sys.path:
            sys.path.insert(0, str(DEEP_EYE_PATH))

        def emit_sync(event_type: str, data: Dict) -> None:
            asyncio.run_coroutine_threadsafe(
                self.emit(sid, event_type, data), loop
            ).result(timeout=30)

        from utils.config_loader import ConfigLoader
        from ai_providers.provider_manager import AIProviderManager
        from core.scanner_engine import ScannerEngine

        config_path = DEEP_EYE_PATH / "config" / "config.yaml"
        if config_path.exists():
            config = ConfigLoader(str(config_path)).load()
        else:
            config = ConfigLoader(str(DEEP_EYE_PATH / "config" / "config.example.yaml")).load()

        config.setdefault("vulnerability_scanner", {}).setdefault("payload_generation", {})["use_ai"] = False

        ai_manager = AIProviderManager(config)
        engine = ScannerEngine(
            target_url=target,
            config=config,
            ai_manager=ai_manager,
            depth=1 if quick else 2,
            threads=3,
            verbose=False,
        )

        emit_sync("phase_changed", {"phase": "crawl", "label": "Crawl Deep Eye"})

        discovered = engine.crawl_recursive()
        root = urlparse(target).scheme + "://" + urlparse(target).netloc

        for url in discovered:
            if not self._running.get(sid):
                break
            path = urlparse(url).path or "/"
            emit_sync("url_discovered", {
                "url": url,
                "path": path,
                "methods": ["GET"],
                "parent": root,
                "status": 200,
            })

        emit_sync("phase_changed", {"phase": "scan", "label": "Scan Deep Eye"})

        scan_urls = {target} if quick else discovered
        engine.scan_all_urls(scan_urls)

        for vuln in engine.vulnerabilities:
            emit_sync("vuln_found", {
                "type": vuln.get("type", "Unknown"),
                "severity": vuln.get("severity", "info"),
                "url": vuln.get("url", target),
                "param": vuln.get("parameter"),
                "payload": vuln.get("payload"),
                "evidence": vuln.get("evidence", ""),
                "cve": vuln.get("cve", ""),
            })

        summary = engine._calculate_severity_summary()
        emit_sync("severity_summary", {**summary, "score": 0, "risk_level": "SCAN COMPLETE"})

    async def stop(self, session_id: str) -> bool:
        if session_id in self._running:
            self._running[session_id] = False
            await self.emit(session_id, "scan_stopped", {})
            return True
        return False