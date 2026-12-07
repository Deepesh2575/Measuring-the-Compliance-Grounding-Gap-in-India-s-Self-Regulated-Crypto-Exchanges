"""CryptoGuard Audit: FastAPI application entry point."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import FRONTEND_DIR
from app.database import Base, SessionLocal, engine
from app.routers import analytics_routes, exchanges, layer1, layer2, zkp_routes
from app.seed import seed_database


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db, force=False)
    finally:
        db.close()
    yield


app = FastAPI(
    title="CryptoGuard Audit",
    description=(
        "Automated Exchange Compliance-Grounding & Resilience Auditor "
        "(85-Criteria MiCA/DORA T&C Analyzer, CycloneDX 1.6 CBOM Scanner, "
        "BCMS-25 Incident Tracker, Tier-2 ZKP Verifier, and Liability Engine)"
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(exchanges.router)
app.include_router(layer1.router)
app.include_router(layer2.router)
app.include_router(zkp_routes.router)
app.include_router(analytics_routes.router)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "CryptoGuard Audit"}


@app.get("/")
def serve_dashboard():
    index_path = FRONTEND_DIR / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path))
    return {"message": "CryptoGuard Audit API is running. Visit /docs for OpenAPI."}
