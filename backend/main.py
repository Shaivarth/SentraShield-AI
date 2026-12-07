"""FastAPI application entrypoint for SentraShield AI."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

import backend.models  # noqa: F401 - register all SQLAlchemy tables on Base.metadata
from backend.config import settings
from backend.database import ACTIVE_DB_BACKEND, Base, SessionLocal, engine
from backend.routes.auth_routes import router as auth_router
from backend.routes.dashboard_routes import router as dashboard_router
from backend.routes.event_routes import router as event_router
from backend.routes.incident_routes import router as incident_router
from backend.routes.url_routes import router as url_router
from backend.services.ml_service import get_predictor
from backend.services.seed_service import seed_database

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    get_predictor()
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="SentraShield AI: Cyber Threat Detection, Correlation & Explainable Risk Scoring API",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(url_router)
app.include_router(event_router)
app.include_router(incident_router)
app.include_router(dashboard_router)


@app.get("/api/health", tags=["Health"])
def health_check() -> dict[str, str]:
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "database_backend": ACTIVE_DB_BACKEND,
    }
