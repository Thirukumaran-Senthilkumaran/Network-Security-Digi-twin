"""Streamlit login gate.

Wraps the existing Streamlit app with an email/password sign-in form when
STREAMLIT_REQUIRE_AUTH=true is set in the environment.

Behaviour:
- AUTH OFF (default for local dev): app loads as before.
- AUTH ON: user must sign in. Mock mode accepts any non-empty credentials so
  demos work without Supabase. Real mode validates against Supabase Auth.
"""

import streamlit as st

from api.config import get_settings
from auth.supabase_client import is_mock_mode, sign_in_with_password, sign_up


_AUTH_SESSION_KEY = "_visinet_auth_user"


def _render_login_form():
    st.markdown(
        """
        <div style="text-align: center; padding-top: 32px; padding-bottom: 16px;">
            <div style="font-size: 1.8rem; font-weight: 700; color: #f8fafc;">VisiNet</div>
            <div style="color: #94a3b8; margin-top: 4px;">Configuration risk + digital twin for MSPs</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if is_mock_mode():
        st.info("Local mock mode: any email and password will sign you in.", icon="ℹ️")

    tab_signin, tab_signup = st.tabs(["Sign in", "Create account"])

    with tab_signin:
        with st.form("visinet_signin_form", clear_on_submit=False):
            email = st.text_input("Email", key="signin_email")
            password = st.text_input("Password", type="password", key="signin_password")
            submitted = st.form_submit_button("Sign in", use_container_width=True)
            if submitted:
                result = sign_in_with_password(email, password)
                if result is None:
                    st.error("Invalid email or password.")
                else:
                    st.session_state[_AUTH_SESSION_KEY] = result["user"]
                    st.session_state["_visinet_access_token"] = result["access_token"]
                    st.rerun()

    with tab_signup:
        with st.form("visinet_signup_form", clear_on_submit=False):
            email = st.text_input("Email", key="signup_email")
            password = st.text_input("Password", type="password", key="signup_password")
            submitted = st.form_submit_button("Create account", use_container_width=True)
            if submitted:
                result = sign_up(email, password)
                if result is None:
                    st.error("Could not create account. Try a stronger password.")
                else:
                    st.success("Account created. Please sign in.")


def require_login() -> dict:
    """Block the app until the user is signed in. Returns the user payload.

    If STREAMLIT_REQUIRE_AUTH is false, returns a synthetic local user and skips
    the gate entirely.
    """
    settings = get_settings()
    if not settings.streamlit_require_auth:
        return {"id": "local-dev", "email": "local@visinet.dev", "role": "authenticated"}

    if _AUTH_SESSION_KEY in st.session_state:
        return st.session_state[_AUTH_SESSION_KEY]

    _render_login_form()
    st.stop()
    return {}


def render_user_badge():
    """Show the signed-in user in the sidebar with a sign-out button."""
    user = st.session_state.get(_AUTH_SESSION_KEY)
    if user is None:
        return

    st.sidebar.markdown("---")
    st.sidebar.caption("Signed in as")
    st.sidebar.write(user.get("email", "Unknown user"))
    if st.sidebar.button("Sign out", use_container_width=True):
        st.session_state.pop(_AUTH_SESSION_KEY, None)
        st.session_state.pop("_visinet_access_token", None)
        st.rerun()
