from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from demo_scanner import DemoScanner
from deep_eye_bridge import InstrumentedScanner
from events import EventBus
from live_scanner import LiveScanner
from targets import get_local_targets
from geoip import resolve_geo
from report_generator import generate_report, generate_markdown, generate_llm_prompt
from hardening import generate_hardening, compare_reports

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIST = ROOT / "frontend" / "dist"

bus = EventBus()
demo = DemoScanner(bus)
live = LiveScanner(bus)
deep_eye = InstrumentedScanner(bus)
active_tasks: dict[str, asyncio.Task] = {}


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    for task in active_tasks.values():
        task.cancel()


app = FastAPI(title="PHANTOM War Room", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=3, examples=["http://127.0.0.1:8765"])
    mode: str = Field(default="live", pattern="^(live|demo|deep)$")


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "deep_eye": deep_eye.available,
        "frontend_built": FRONTEND_DIST.exists(),
        "modes": ["live", "demo"] + (["deep"] if deep_eye.available else []),
    }


@app.get("/api/targets")
async def list_targets():
    return get_local_targets()


@app.get("/api/geoip")
async def geoip_lookup(host: str):
    return await resolve_geo(host)


@app.get("/api/sessions")
async def list_sessions():
    return await bus.list_sessions()


# Défini avant les routes /api/sessions/{session_id}/... pour lever toute
# ambiguïté de matching (compare est un littéral, pas un session_id).
@app.get("/api/sessions/compare")
async def compare_sessions(a: str, b: str):
    events_a = await bus.get_history(a)
    events_b = await bus.get_history(b)
    if not events_a or not events_b:
        return JSONResponse({"error": "Une des deux sessions est introuvable"}, status_code=404)
    return compare_reports(generate_report(events_a), generate_report(events_b))


@app.get("/api/sessions/{session_id}/replay")
async def replay_session(session_id: str):
    return await bus.get_history(session_id)


@app.get("/api/sessions/{session_id}/report")
async def session_report(session_id: str, format: str = "json"):
    events = await bus.get_history(session_id)
    if not events:
        return JSONResponse({"error": "Session introuvable"}, status_code=404)

    report = generate_report(events)

    if format == "md":
        return PlainTextResponse(
            generate_markdown(report),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="phantom-{session_id}.md"'},
        )
    if format == "prompt":
        return PlainTextResponse(
            generate_llm_prompt(report),
            media_type="text/plain; charset=utf-8",
        )
    return report


@app.get("/api/sessions/{session_id}/hardening")
async def session_hardening(session_id: str, flavor: str = "caddy"):
    events = await bus.get_history(session_id)
    if not events:
        return PlainTextResponse("# Session introuvable", status_code=404)
    report = generate_report(events)
    config = generate_hardening(report, flavor)
    ext = {"caddy": "Caddyfile", "nginx": "nginx.conf",
           "apache": "apache.conf", "htaccess": ".htaccess"}.get(flavor, "txt")
    return PlainTextResponse(
        config,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="phantom-{flavor}-{session_id}.{ext}"'},
    )


@app.post("/api/scan")
async def start_scan(req: ScanRequest):
    if req.mode == "deep" and not deep_eye.available:
        return {"error": "Deep Eye indisponible", "fallback": "demo"}

    async def runner():
        if req.mode == "deep":
            await deep_eye.start(req.target)
        elif req.mode == "live":
            await live.start(req.target)
        else:
            await demo.start(req.target)

    task = asyncio.create_task(runner())

    sid = None
    for _ in range(40):
        await asyncio.sleep(0.05)
        sessions = await bus.list_sessions()
        running = [s for s in sessions if s["status"] == "running"]
        if running:
            sid = running[0]["id"]
            break

    if sid:
        active_tasks[sid] = task
        task.add_done_callback(lambda _: active_tasks.pop(sid, None))

    return {"status": "started", "session_id": sid, "mode": req.mode}


@app.post("/api/scan/{session_id}/stop")
async def stop_scan(session_id: str):
    stopped = (
        await demo.stop(session_id)
        or await live.stop(session_id)
        or await deep_eye.stop(session_id)
    )
    task = active_tasks.pop(session_id, None)
    if task:
        task.cancel()
    return {"stopped": stopped}


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    queue = await bus.subscribe()
    try:
        while True:
            event = await queue.get()
            await ws.send_text(event.to_json())
    except WebSocketDisconnect:
        pass
    finally:
        bus.unsubscribe(queue)


if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/")
    async def spa():
        return FileResponse(FRONTEND_DIST / "index.html")

    @app.get("/{path:path}")
    async def spa_fallback(path: str):
        file = FRONTEND_DIST / path
        if file.is_file():
            return FileResponse(file)
        return FileResponse(FRONTEND_DIST / "index.html")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8765, reload=False)