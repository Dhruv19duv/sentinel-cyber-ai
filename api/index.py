"""Read-only demonstration. The sample page does not start any agents."""

import time

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from src import __version__
from src.demo import render_page

app = FastAPI(title="Sentinel Cyber AI", description="Sample reporting workspace", version=__version__)
_SAMPLE = render_page()


@app.get("/", response_class=HTMLResponse)
async def root():
    return HTMLResponse(_SAMPLE)


@app.get("/health")
async def health():
    return {"status": "ok", "version": __version__, "timestamp": time.time()}


@app.get("/api/info")
async def api_info():
    return {"name": "Sentinel Cyber AI", "version": __version__, "mode": "sample",
            "status": "operational", "docs": "/docs", "health": "/health", "timestamp": time.time()}
