"""
Dashboard server.

    uvicorn farm.server:app --port 8080      ->  http://localhost:8080
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

from .orchestrator import RUNS, run_demo

STATIC = Path(__file__).resolve().parent.parent / "dashboard"
app = FastAPI(title="Agent Farm Chaos")


class Hub:
    def __init__(self):
        self.subs: set[asyncio.Queue] = set()
        self.history: list[dict] = []
        self.task: asyncio.Task | None = None
        self.stop = asyncio.Event()

    def publish(self, ev: dict):
        if ev.get("type") == "run_start":
            self.history = []
        self.history.append(ev)
        for q in list(self.subs):
            q.put_nowait(ev)


hub = Hub()


class RunReq(BaseModel):
    mode: str = "chaos"          # chaos | governed
    engine: str = "scripted"     # scripted | gemini
    ticks: int = 14
    delay: float = 2.5


class ReplayReq(BaseModel):
    file: str
    speed: float = 1.0


def _busy():
    return hub.task is not None and not hub.task.done()


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.post("/api/run")
async def run(req: RunReq):
    if _busy():
        return JSONResponse({"error": "a run is in progress"}, status_code=409)
    hub.stop = asyncio.Event()
    hub.task = asyncio.create_task(run_demo(req.mode, req.engine, req.ticks, req.delay, hub.publish, hub.stop))
    return {"ok": True}


@app.post("/api/stop")
async def stop():
    hub.stop.set()
    return {"ok": True}


@app.get("/api/recordings")
def recordings():
    RUNS.mkdir(exist_ok=True)
    return sorted((p.name for p in RUNS.glob("*.jsonl")), reverse=True)


@app.post("/api/replay")
async def replay(req: ReplayReq):
    if _busy():
        return JSONResponse({"error": "a run is in progress"}, status_code=409)
    path = (RUNS / Path(req.file).name)
    if not path.exists():
        return JSONResponse({"error": "not found"}, status_code=404)
    events = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    hub.stop = asyncio.Event()

    async def play():
        prev = None
        for ev in events:
            if hub.stop.is_set():
                break
            if prev is not None:
                await asyncio.sleep(min(max(ev["t"] - prev, 0), 3) / max(req.speed, 0.1))
            prev = ev["t"]
            hub.publish({**ev, "replay": True})

    hub.task = asyncio.create_task(play())
    return {"ok": True}


@app.get("/api/events")
async def events():
    q: asyncio.Queue = asyncio.Queue()
    hub.subs.add(q)

    async def gen():
        try:
            for ev in hub.history:
                yield f"data: {json.dumps(ev, default=str)}\n\n"
            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=15)
                    yield f"data: {json.dumps(ev, default=str)}\n\n"
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            hub.subs.discard(q)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
