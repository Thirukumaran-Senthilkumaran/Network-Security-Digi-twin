"""FastAPI entry point for the VisiNet SaaS layer.

Run locally:
    uvicorn api.main:app --reload --port 8000
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.config import get_settings
from api.routes import auth, collector, connectors, health, tenants


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="VisiNet API",
        description="Backend for the VisiNet SaaS pilot.",
        version=settings.visinet_version,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(health.router, prefix="/health", tags=["health"])
    app.include_router(auth.router, prefix="/auth", tags=["auth"])
    app.include_router(tenants.router, prefix="/tenants", tags=["tenants"])
    app.include_router(connectors.router, prefix="/connectors", tags=["connectors"])
    app.include_router(collector.router, prefix="/collector", tags=["collector"])

    return app


app = create_app()
