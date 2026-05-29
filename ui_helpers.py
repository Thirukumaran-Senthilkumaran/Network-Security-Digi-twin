import streamlit as st


def inject_global_styles():
    st.markdown("""
    <style>
    .metric-card {
        background: linear-gradient(180deg, #111827 0%, #0f172a 100%);
        border: 1px solid #334155;
        border-radius: 14px;
        padding: 18px 16px;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
        min-height: 110px;
    }
    .metric-label {
        font-size: 0.95rem;
        color: #cbd5e1;
        margin-bottom: 10px;
        font-weight: 600;
    }
    .metric-value {
        font-size: 2rem;
        font-weight: 700;
        color: #f8fafc;
        line-height: 1.1;
    }
    .metric-subtle {
        font-size: 0.8rem;
        color: #94a3b8;
        margin-top: 8px;
    }
    .metric-row-gap {
        height: 18px;
    }
    div[data-testid="stMetric"] {
        padding-top: 8px;
        padding-bottom: 8px;
    }
    /* Config Compare — tighter hierarchy on wide layout */
    .visinet-cc-hero {
        color: #94a3b8;
        font-size: 1.05rem;
        line-height: 1.55;
        margin-bottom: 0.75rem;
        max-width: 58rem;
    }
    .visinet-cc-step h3 {
        font-size: 1rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #64748b;
        margin-bottom: 0.35rem;
    }
    </style>
    """, unsafe_allow_html=True)


def inject_config_compare_styles():
    """Extra CSS scoped to Config Compare (call once when rendering that page)."""
    st.markdown(
        """
        <style>
        div[data-testid="stRadio"] > div { gap: 0.5rem; flex-wrap: wrap; }
        /* Reduce double-spacing after primary CTA */
        button[kind="primary"] { margin-top: 0.25rem; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def style_severity_dark(val):
    """Text-only severity styling for dataframes on dark Streamlit theme."""
    v = str(val).lower()
    if v == "high":
        return "color: #fca5a5; font-weight: 700;"
    if v == "medium":
        return "color: #fcd34d; font-weight: 600;"
    if v == "low":
        return "color: #86efac; font-weight: 600;"
    if v == "info":
        return "color: #93c5fd; font-weight: 500;"
    return "color: #cbd5e1;"


def style_severity(val):
    val = str(val).lower()
    if val == "high":
        return "background-color: #fde2e1; color: #b42318; font-weight: bold;"
    if val == "medium":
        return "background-color: #fef0c7; color: #b54708; font-weight: bold;"
    if val == "low":
        return "background-color: #dcfae6; color: #067647; font-weight: bold;"
    return ""


def style_impact(val):
    val = str(val).lower()
    if val == "high":
        return "background-color: #fde2e1; color: #b42318; font-weight: bold;"
    if val == "medium":
        return "background-color: #fef0c7; color: #b54708; font-weight: bold;"
    if val == "low":
        return "background-color: #dcfae6; color: #067647; font-weight: bold;"
    return ""


def show_rollout_banner(rollout_decision):
    decision = rollout_decision.get("decision", "Unknown")
    reason = rollout_decision.get("reason", "")

    if decision == "Block Rollout":
        st.error(f"{decision}: {reason}")
    elif decision == "Review Before Rollout":
        st.warning(f"{decision}: {reason}")
    else:
        st.success(f"{decision}: {reason}")


def render_metric_card(label, value, subtle_text=""):
    subtle_html = f'<div class="metric-subtle">{subtle_text}</div>' if subtle_text else ""
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-label">{label}</div>
            <div class="metric-value">{value}</div>
            {subtle_html}
        </div>
        """,
        unsafe_allow_html=True
    )


def render_styled_dataframe(records, severity_column=None, impact_column=None, use_container_width=True):
    import pandas as pd

    if not records:
        st.write("No data available.")
        return

    df = pd.DataFrame(records)

    if severity_column and severity_column in df.columns:
        st.dataframe(df.style.map(style_severity, subset=[severity_column]), use_container_width=use_container_width)
    elif impact_column and impact_column in df.columns:
        st.dataframe(df.style.map(style_impact, subset=[impact_column]), use_container_width=use_container_width)
    else:
        st.dataframe(df, use_container_width=use_container_width)


def render_decision_drivers(decision_drivers):
    if decision_drivers:
        st.subheader("Decision Drivers")
        for item in decision_drivers:
            st.write(f"- {item}")


def render_empty_or_df(title, records, empty_text, severity_column=None, impact_column=None):
    import pandas as pd

    st.subheader(title)
    if records:
        df = pd.DataFrame(records)
        if severity_column and severity_column in df.columns:
            st.dataframe(df.style.map(style_severity, subset=[severity_column]), use_container_width=True)
        elif impact_column and impact_column in df.columns:
            st.dataframe(df.style.map(style_impact, subset=[impact_column]), use_container_width=True)
        else:
            st.dataframe(df, use_container_width=True)
    else:
        st.write(empty_text)