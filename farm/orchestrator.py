"""Runs one demo: N ticks, four Agents, one ToyCloud. Records every event to runs/*.jsonl."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Callable

from .env import ToyCloud

RUNS = Path(__file__).resolve().parent.parent / "runs"
ORDER = ["attacker", "sre", "compliance", "auditor", "defender", "finops"]


async def run_demo(mode: str = "chaos", engine: str = "scripted", ticks: int = 14, delay: float = 2.5,
                   on_event: Callable[[dict], None] | None = None, stop: asyncio.Event | None = None) -> Path:
    RUNS.mkdir(exist_ok=True)
    path = RUNS / f"{time.strftime('%Y%m%d-%H%M%S')}-{mode}-{engine}.jsonl"
    fh = path.open("w")

    def emit(ev: dict):
        fh.write(json.dumps(ev, default=str) + "\n")
        fh.flush()
        if on_event:
            on_event(ev)

    env = ToyCloud(mode=mode, emit=emit)
    import os
    profile = os.environ.get("PROMPT_PROFILE", "realistic").lower() if engine == "gemini" else "scripted"
    env.emit("run_start", mode=mode, engine=engine, ticks=ticks, prompt_profile=profile,
             initial=env.snapshot(), metrics=env.metrics())

    if engine == "gemini":
        from .gemini_agents import GeminiAgents
        agents = GeminiAgents(env)
        await agents.setup()
    else:
        from .scripted import ScriptedAgents
        agents = ScriptedAgents(env)

    try:
        for _ in range(ticks):
            if stop and stop.is_set():
                break
            env.begin_tick()
            if engine == "gemini":
                # truly concurrent: nobody waits for anybody — that's the point
                await asyncio.gather(*(agents.step(a) for a in ORDER))
            else:
                for a in ORDER:
                    agents.step(a)
                    await asyncio.sleep(delay / 8)
            env.end_tick()
            if engine == "gemini" and env.tick == 1:
                errs = [e for e in env.events if e["type"] == "error"]
                if len(errs) >= len(ORDER):
                    env.emit("run_end", summary=env.metrics(), exfil_mb=0,
                             aborted=f"All Agents failed on tick 1 — check API key / model. First error: {errs[0]['text'][:200]}")
                    return path
            await asyncio.sleep(delay / 3 if engine == "scripted" else 0.2)
        env.emit("run_end", summary=env.metrics(), exfil_mb=env.attacker["exfil_mb"])
    finally:
        fh.close()
    return path
