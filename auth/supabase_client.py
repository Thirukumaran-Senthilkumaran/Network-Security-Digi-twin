"""Supabase client wrapper with mock-mode fallback.

If SUPABASE_URL and SUPABASE_ANON_KEY are unset, the module returns a deterministic
mock user for local development. This lets the codebase run without a Supabase
project configured (helpful for offline demos and CI).
"""

from typing import Optional

from api.config import get_settings


_supabase_client = None


def _build_client():
    global _supabase_client
    if _supabase_client is not None:
        return _supabase_client

    settings = get_settings()
    if not settings.supabase_configured:
        return None

    try:
        from supabase import create_client
    except ImportError:
        return None

    _supabase_client = create_client(settings.supabase_url, settings.supabase_anon_key)
    return _supabase_client


MOCK_USER = {
    "id": "mock-user-0001",
    "email": "demo@visinet.local",
    "role": "authenticated",
    "user_metadata": {"display_name": "Demo MSP Operator"},
}


def is_mock_mode() -> bool:
    settings = get_settings()
    return not settings.supabase_configured


def get_user_from_token(token: str) -> Optional[dict]:
    """Verify a Supabase JWT and return the user payload, or None if invalid.

    In mock mode (no Supabase configured), any non-empty token returns the mock user.
    """
    if not token:
        return None

    if is_mock_mode():
        return MOCK_USER

    client = _build_client()
    if client is None:
        return None

    try:
        response = client.auth.get_user(token)
    except Exception:
        return None

    user = getattr(response, "user", None)
    if user is None:
        return None

    return {
        "id": user.id,
        "email": user.email,
        "role": getattr(user, "role", "authenticated"),
        "user_metadata": getattr(user, "user_metadata", {}) or {},
    }


def sign_in_with_password(email: str, password: str) -> Optional[dict]:
    """Email + password sign-in. Returns {access_token, user} or None.

    In mock mode any non-empty email/password combination succeeds.
    """
    if not email or not password:
        return None

    if is_mock_mode():
        return {
            "access_token": "mock-token-" + email,
            "user": {**MOCK_USER, "email": email},
        }

    client = _build_client()
    if client is None:
        return None

    try:
        response = client.auth.sign_in_with_password({"email": email, "password": password})
    except Exception:
        return None

    session = getattr(response, "session", None)
    user = getattr(response, "user", None)
    if session is None or user is None:
        return None

    return {
        "access_token": session.access_token,
        "user": {
            "id": user.id,
            "email": user.email,
            "role": getattr(user, "role", "authenticated"),
            "user_metadata": getattr(user, "user_metadata", {}) or {},
        },
    }


def sign_up(email: str, password: str) -> Optional[dict]:
    """Email + password sign-up.

    In mock mode any non-empty email/password combination succeeds.
    """
    if not email or not password:
        return None

    if is_mock_mode():
        return {"user": {**MOCK_USER, "email": email}}

    client = _build_client()
    if client is None:
        return None

    try:
        response = client.auth.sign_up({"email": email, "password": password})
    except Exception:
        return None

    user = getattr(response, "user", None)
    if user is None:
        return None

    return {
        "user": {
            "id": user.id,
            "email": user.email,
            "role": getattr(user, "role", "authenticated"),
        }
    }
