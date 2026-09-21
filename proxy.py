import asyncio, json, os, time, uuid
from contextlib import asynccontextmanager
from pathlib import Path
import httpx
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response
from detectors import inspect, decide

UPSTREAM = os.getenv("UPSTREAM", "http://localhost:9000")
subscribers: set[asyncio.Queue] = set()

@asynccontextmanager
async def lifespan(app):
    app.state.http = httpx.AsyncClient(timeout=10)
    yield
    await app.state.http.aclose()

app = FastAPI(lifespan=lifespan)

def broadcast(event: dict):
    for q in list(subscribers):
        try: q.put_nowait(event)
        except asyncio.QueueFull: pass

@app.get("/", response_class=HTMLResponse)
async def dashboard():
    return Path("dashboard.html").read_text(encoding="utf-8")

@app.websocket("/ws")
async def ws(sock: WebSocket):
    await sock.accept()
    q: asyncio.Queue = asyncio.Queue(maxsize=200)
    subscribers.add(q)
    try:
        while True:
            await sock.send_json(await q.get())
    except WebSocketDisconnect:
        pass
    finally:
        subscribers.discard(q)

@app.api_route("/{path:path}", methods=["POST", "PUT", "PATCH"])
async def gate(path: str, request: Request):
    raw = await request.body()
    try:
        payload = json.loads(raw)
    except ValueError:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)

    t0 = time.perf_counter()
    clean, findings = inspect(payload)
    action = decide(findings)
    latency_us = round((time.perf_counter() - t0) * 1e6)

    broadcast({
        "id": uuid.uuid4().hex[:8], "ts": time.strftime("%H:%M:%S"),
        "path": "/" + path, "action": action, "latency_us": latency_us,
        "findings": [f.to_dict() for f in findings],
        "raw": payload, "redacted": clean,
    })

    if action == "BLOCK":
        return JSONResponse({"error": "blocked by EntropyShield",
                             "findings": [f.kind for f in findings]}, status_code=403)

    r = await app.state.http.request(request.method, f"{UPSTREAM}/{path}", json=clean)
    return Response(r.content, r.status_code, media_type=r.headers.get("content-type"))
