"""Authentication endpoints.

Supabase Auth handles signup/login on the client (Next.js or Streamlit gate).
This module verifies the JWT and returns the current user profile.
"""

from fastapi import APIRouter, Depends

from api.deps import require_user

router = APIRouter()


@router.get("/me")
def get_me(user: dict = Depends(require_user)):
    return {
        "user_id": user.get("id"),
        "email": user.get("email"),
        "role": user.get("role", "authenticated"),
    }
