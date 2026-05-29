"""Health and readiness probes."""

from fastapi import APIRouter

from api.config import get_settings

router = APIRouter()


@router.get("/")
def health_root():
    settings = get_settings()
    return {
        "status": "ok",
        "version": settings.visinet_version,
        "environment": settings.visinet_env,
        "supabase_configured": settings.supabase_configured,
    }


@router.get("/ready")
def readiness():
    return {"ready": True}
