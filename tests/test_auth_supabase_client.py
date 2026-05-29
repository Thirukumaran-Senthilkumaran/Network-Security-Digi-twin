"""Tests for auth.supabase_client mock-mode behaviour.

Real Supabase calls are never made because the test environment never sets
SUPABASE_URL / SUPABASE_ANON_KEY. We verify only the mock fallback contract.
"""

from auth.supabase_client import (
    MOCK_USER,
    get_user_from_token,
    is_mock_mode,
    sign_in_with_password,
    sign_up,
)


def test_is_mock_mode_when_supabase_unset():
    assert is_mock_mode() is True


def test_get_user_from_token_returns_mock_user_for_any_non_empty_token():
    user = get_user_from_token("anything")
    assert user == MOCK_USER


def test_get_user_from_token_rejects_empty():
    assert get_user_from_token("") is None


def test_sign_in_with_password_mock_mode_accepts_any_credentials():
    result = sign_in_with_password("alice@example.com", "any-pass")
    assert result is not None
    assert result["access_token"].startswith("mock-token-")
    assert result["user"]["email"] == "alice@example.com"


def test_sign_in_with_password_rejects_blank_inputs():
    assert sign_in_with_password("", "") is None
    assert sign_in_with_password("", "x") is None
    assert sign_in_with_password("x", "") is None


def test_sign_up_mock_mode_accepts_any_credentials():
    result = sign_up("bob@example.com", "any-pass")
    assert result is not None
    assert result["user"]["email"] == "bob@example.com"
