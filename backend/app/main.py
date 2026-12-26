from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.crypto import router as crypto_router
from app.api.v1.pqc import router as pqc_router
from app.api.v1.auth import router as auth_router
from app.api.v1.vulnerabilities import router as vuln_router
from app.api.v1.network import router as network_router
from app.api.v1.secops import router as secops_router
from app.api.v1.research import router as research_router
from app.realtime.websocket import manager

app = FastAPI(title=settings.app_name, version=settings.version)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.allowed_origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)

app.include_router(dashboard_router, prefix="/api/v1")
app.include_router(crypto_router, prefix="/api/v1")
app.include_router(pqc_router, prefix="/api/v1")
app.include_router(auth_router, prefix="/api/v1")
app.include_router(vuln_router, prefix="/api/v1")
app.include_router(network_router, prefix="/api/v1")
app.include_router(secops_router, prefix="/api/v1")
app.include_router(research_router, prefix="/api/v1")


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": settings.app_name, "version": settings.version}


@app.websocket("/ws/dashboard")
async def ws_dashboard(ws: WebSocket) -> None:
    await manager.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(ws)
