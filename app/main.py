"""CryptoGuard Audit: FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator, Dict

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import CORS_ALLOWED_ORIGINS, FRONTEND_DIR
from app.database import Base, SessionLocal, engine, get_db
from app.routers import analytics_routes, exchanges, layer1, layer2, zkp_routes
from app.seed import seed_database

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Create the schema and load CSV-backed research data when needed."""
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
    allow_origins=CORS_ALLOWED_ORIGINS,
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


@app.get("/health")
@app.get("/api/health", include_in_schema=False)
def health_check(db: Session = Depends(get_db)) -> Dict[str, str]:
    """Report application and database readiness."""
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        logger.exception("Health check database query failed")
        raise HTTPException(status_code=503, detail="Database unavailable") from exc
    return {"status": "ok", "service": "CryptoGuard Audit", "database": "ok"}


@app.get("/", response_model=None)
def serve_dashboard() -> FileResponse | Dict[str, str]:
    index_path = FRONTEND_DIR / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path))
    return {"message": "CryptoGuard Audit API is running. Visit /docs for OpenAPI."}
