"""Supabase Postgres client for the API layer.

Uses the service-role key for server-side writes, never exposed to the browser.
Falls back to a no-op client when Supabase is not configured (mock mode).
"""

from typing import Optional

from api.config import get_settings


_service_client = None


def get_service_client():
    """Return a Supabase client with service-role privileges, or None in mock mode."""
    global _service_client
    if _service_client is not None:
        return _service_client

    settings = get_settings()
    if not settings.supabase_url or not settings.supabase_service_role_key:
        return None

    try:
        from supabase import create_client
    except ImportError:
        return None

    _service_client = create_client(settings.supabase_url, settings.supabase_service_role_key)
    return _service_client


def is_mock_mode() -> bool:
    return get_service_client() is None
