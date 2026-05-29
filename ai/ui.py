"""Streamlit panel that renders AI change insights.

Drop this anywhere under a Config Compare or Digital Twin drift result and
it will:
    * Show a friendly "How to enable" hint when the feature is disabled
    * Otherwise render a **Generate AI Insights** button that *streams* the
      narrative live via ``st.write_stream``
    * Cache the result in ``st.session_state[cache_key]`` so reruns don't
      re-bill the OpenAI API
    * Offer **Regenerate** and **Clear** controls
    * Provide a one-click **Copy markdown** code block plus a ``.md``
      download for pasting into Jira / ServiceNow / change tickets
    * Surface token usage so operators can see cost shape
"""

from __future__ import annotations

import json
from typing import Any, Dict

import streamlit as st

from ai.insights import (
    InsightsResult,
    ai_feature_status,
    stream_change_insights,
)


def _render_disabled_state(status, *, container) -> None:
    """Render the disabled-state hint.

    .. note::
        This path intentionally avoids ``st.expander`` so the panel stays
        crash-safe even if a caller accidentally places it inside another
        expander (Streamlit forbids nested expanders). The enabled-state
        rendering still uses inner expanders — see the class docstring.
    """
    container.info(
        f"**AI Insights — disabled.** {status.reason}",
    )
    container.markdown("**How to enable AI Insights**")
    container.markdown(
        """
**1. Get an OpenAI API key** — https://platform.openai.com/api-keys

**2. Add it to your `.env`:**
"""
    )
    container.code(
        "OPENAI_API_KEY=sk-...\n"
        "OPENAI_MODEL=gpt-4o-mini      # optional; default is gpt-4o-mini\n"
        "VISINET_AI_ENABLED=true        # master switch (default: true)\n",
        language="env",
    )
    container.markdown("**3. Install the SDK** (already pinned in `requirements.txt`):")
    container.code(
        "py -m pip install -r requirements.txt",
        language="powershell",
    )
    container.markdown(
        "**4. Restart Streamlit.** The panel above will turn on.\n\n"
        "VisiNet only sends the **structured change summary** (counts, "
        "severities, finding titles, decision) to the model. Raw "
        "configuration text never leaves your machine."
    )


def _render_usage_caption(result: InsightsResult) -> None:
    bits = [f"Model: `{result.model}`"]
    if result.total_tokens is not None:
        bits.append(
            f"Tokens: {result.total_tokens} total "
            f"({result.prompt_tokens or 0} prompt + {result.completion_tokens or 0} completion)"
        )
    st.caption(" · ".join(bits))


def _render_copy_and_download(markdown: str, *, cache_key: str) -> None:
    """Tiny affordances so the engineer can drop the briefing into a ticket."""
    if not markdown.strip():
        return
    with st.expander("Copy markdown / download .md for tickets", expanded=False):
        st.caption(
            "The code block below has a built-in copy button "
            "(top-right corner). Paste straight into Jira, ServiceNow, "
            "Linear, or your change-ticket tool of choice."
        )
        st.code(markdown, language="markdown")
        st.download_button(
            "Download .md",
            data=markdown.encode("utf-8"),
            file_name="visinet_ai_insights.md",
            mime="text/markdown",
            use_container_width=True,
            key=f"{cache_key}__download_md",
        )


def render_ai_insights_panel(
    *,
    kind: str,
    payload: Dict[str, Any],
    cache_key: str,
    heading: str = "AI Insights (Beta)",
    intro: str | None = None,
) -> None:
    """Render the AI insights panel for one Config Compare or drift result.

    .. important::
        Do **NOT** call this from inside an ``st.expander`` block. The panel
        renders its own ``st.expander`` widgets ("How to enable", "Copy
        markdown / download .md", "Payload sent to the model"), and Streamlit
        raises ``StreamlitAPIException: Expanders may not be nested inside
        other expanders.`` Place the panel at the top level of the page, or
        directly after the parent expander closes.

    Args:
        kind: ``"backup_compare"``, ``"quick_check"``, or ``"drift"``.
        payload: Output of :func:`ai.insights.summarize_backup_compare`,
            :func:`ai.insights.summarize_quick_check`, or
            :func:`ai.insights.summarize_drift`.
        cache_key: Unique ``st.session_state`` key for caching this panel's
            most recent result. Different result contexts (e.g. backup vs
            quick vs drift on a specific device) MUST use different keys.
        heading: Section heading shown above the panel.
        intro: Optional caption rendered under the heading.
    """
    st.markdown(f"### {heading}")
    if intro:
        st.caption(intro)

    container = st.container(border=True)

    status = ai_feature_status()
    if not status.enabled:
        _render_disabled_state(status, container=container)
        return

    container.caption(
        f"Model ready: `{status.model}`. Only the structured change summary is sent — "
        "no raw configuration text. Narrative streams in live."
    )

    cached: InsightsResult | None = st.session_state.get(cache_key)

    btn_col, regen_col, clear_col = container.columns([2, 1, 1])
    with btn_col:
        generate_clicked = st.button(
            "Generate AI Insights",
            type="primary",
            key=f"{cache_key}__generate",
            use_container_width=True,
            disabled=cached is not None and cached.ok,
            help="Streams an OpenAI-generated narrative. Cached for this session.",
        )
    with regen_col:
        regen_clicked = st.button(
            "Regenerate",
            key=f"{cache_key}__regenerate",
            use_container_width=True,
            disabled=cached is None,
        )
    with clear_col:
        clear_clicked = st.button(
            "Clear",
            key=f"{cache_key}__clear",
            use_container_width=True,
            disabled=cached is None,
        )

    if clear_clicked:
        st.session_state.pop(cache_key, None)
        st.rerun()

    if generate_clicked or regen_clicked:
        stream = stream_change_insights(payload, kind=kind)
        # st.write_stream renders deltas live and returns the accumulated
        # string. We rely on stream.result() for the canonical, usage-tagged
        # final result.
        with container:
            with st.spinner("Asking the model to summarize your changes…"):
                st.write_stream(stream.text_chunks())
        result = stream.result()
        st.session_state[cache_key] = result

        if result.ok:
            with container:
                _render_usage_caption(result)
                _render_copy_and_download(result.markdown, cache_key=cache_key)
                with st.expander("Payload sent to the model (no raw config text)", expanded=False):
                    st.code(json.dumps(result.payload_preview, indent=2, default=str), language="json")
        else:
            container.error(f"AI Insights failed: {result.error}")
            with container.expander("Debug — payload sent to model", expanded=False):
                st.code(json.dumps(result.payload_preview, indent=2, default=str), language="json")
        # Skip the "render from cache" branch for this run — the streamed
        # text is already on screen. Subsequent reruns will fall through to
        # the cache branch below.
        return

    if cached is None:
        container.caption(
            "Click **Generate AI Insights** to stream a plain-English narrative of this change."
        )
        return

    if not cached.ok:
        container.error(f"AI Insights failed: {cached.error}")
        with container.expander("Debug — payload sent to model", expanded=False):
            st.code(json.dumps(cached.payload_preview, indent=2, default=str), language="json")
        return

    container.markdown(cached.markdown or "_The model returned an empty response. Try Regenerate._")
    with container:
        _render_usage_caption(cached)
        _render_copy_and_download(cached.markdown, cache_key=cache_key)
        with st.expander("Payload sent to the model (no raw config text)", expanded=False):
            st.code(json.dumps(cached.payload_preview, indent=2, default=str), language="json")
