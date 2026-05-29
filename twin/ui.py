import streamlit as st

from twin.discovery_service import run_discovery_for_tenant
from twin.storage import (
    bootstrap_seed_data,
    create_tenant,
    delete_tenant,
    load_all_settings,
    load_snapshot,
)
from twin.ui_overview import render_twin_overview
from twin.ui_topology import render_twin_topology
from twin.ui_reports import render_twin_reports
from twin.ui_settings import render_twin_settings
from twin.ui_impact import render_twin_impact
from licensing import PILOT_PLAN_KEY, get_plan


DIGITAL_TWIN_TABS = ["Overview", "Network Topology", "Impact", "Reports", "Settings"]


def _invalidate_twin_caches() -> None:
    """Force the next render to reload settings + snapshots from disk."""
    st.session_state.pop("_twin_settings_cache", None)
    st.session_state.pop("_twin_snapshot_cache", None)


def _cached_settings_map():
    """Load tenant settings once per session; explicit invalidation on CRUD."""
    cached = st.session_state.get("_twin_settings_cache")
    if cached is not None:
        return cached
    fresh = load_all_settings()
    st.session_state["_twin_settings_cache"] = fresh
    return fresh


def _cached_snapshot(tenant_id: str):
    """Cache snapshots per-tenant in session state. Reloads on invalidation."""
    cache = st.session_state.get("_twin_snapshot_cache") or {}
    if tenant_id in cache:
        return cache[tenant_id]
    snapshot = load_snapshot(tenant_id)
    cache[tenant_id] = snapshot
    st.session_state["_twin_snapshot_cache"] = cache
    return snapshot


def _render_header(snapshot):
    header_left, header_mid, header_right = st.columns([2.6, 1.2, 1.2])

    with header_left:
        st.markdown(f"### Client: {snapshot.tenant_name}")
    with header_mid:
        st.write(f"**Devices:** {len(snapshot.devices)}")
        st.write(f"**Health:** {snapshot.network_health:.1f}%")
    with header_right:
        st.write(f"**Alerts:** {snapshot.alerts_count}")
        if st.button("Run Snapshot Refresh", use_container_width=True):
            try:
                result = run_discovery_for_tenant(snapshot.tenant_id)
                refreshed_snapshot = result["snapshot"] if isinstance(result, dict) else result
                st.session_state["active_twin_snapshot"] = refreshed_snapshot
                _invalidate_twin_caches()
                st.success("Snapshot refreshed.")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))


def _render_tenant_picker(settings_map):
    plan_key = st.session_state.get("_visinet_org_plan", PILOT_PLAN_KEY)
    plan = get_plan(plan_key)
    tenant_count = len(settings_map)
    at_limit = tenant_count >= plan.tenants_allowed

    tenant_options = list(settings_map.keys())
    current_tenant_id = st.selectbox(
        "Select Tenant",
        tenant_options,
        format_func=lambda tenant_id: settings_map[tenant_id].tenant_name,
        key="digital_twin_tenant",
    )

    expander_label = (
        f"+ Add Client  ({tenant_count}/{plan.tenants_allowed} on {plan.name})"
    )
    with st.expander(expander_label, expanded=False):
        if at_limit:
            st.warning(
                f"You're at the {plan.name} plan limit of {plan.tenants_allowed} tenants. "
                "See the About page for details on the research-prototype scope."
            )
        else:
            _render_add_client_form(plan, tenant_count)

    return current_tenant_id


def _render_add_client_form(plan, tenant_count):
    st.markdown("**Add a client (tenant)**")
    st.caption(
        f"{tenant_count}/{plan.tenants_allowed} used on the {plan.name} plan."
    )

    with st.form("add_tenant_form", clear_on_submit=True):
        new_name = st.text_input(
            "Client name",
            placeholder="Acme Bakery Pvt Ltd",
            help="Shown in the tenant selector. A short slug is generated automatically.",
        )
        new_range = st.text_input(
            "Network range (CIDR)",
            placeholder="192.168.1.0/24",
            help="Optional. Used by SNMP discovery later.",
        )
        new_notes = st.text_area(
            "Notes",
            placeholder="Site, contact, contracts, anything you want to remember.",
            height=80,
        )
        submitted = st.form_submit_button("Create", use_container_width=True)
        if submitted:
            try:
                created = create_tenant(
                    tenant_name=new_name,
                    network_range=new_range,
                    notes=new_notes,
                )
            except ValueError as exc:
                st.error(str(exc))
            else:
                _invalidate_twin_caches()
                st.success(f"Created tenant: {created.tenant_name}")
                st.session_state["digital_twin_tenant"] = created.tenant_id
                st.rerun()


def render_digital_twin():
    if not st.session_state.get("_twin_seeded"):
        bootstrap_seed_data()
        st.session_state["_twin_seeded"] = True
    settings_map = _cached_settings_map()

    if not settings_map:
        st.warning("No tenants yet. Add your first client below.")
        plan = get_plan(st.session_state.get("_visinet_org_plan", PILOT_PLAN_KEY))
        _render_add_client_form(plan, tenant_count=0)
        return

    current_tenant_id = _render_tenant_picker(settings_map)

    snapshot = _cached_snapshot(current_tenant_id)
    if snapshot is not None:
        st.session_state["active_twin_snapshot"] = snapshot
    else:
        st.warning("No snapshot available for this tenant.")
        return

    _render_header(snapshot)

    st.markdown("### Digital Twin Navigation")
    tab = st.radio(
        "Choose a section",
        DIGITAL_TWIN_TABS,
        horizontal=True,
    )

    if tab == "Overview":
        render_twin_overview(snapshot)
    elif tab == "Network Topology":
        render_twin_topology(snapshot)
    elif tab == "Impact":
        render_twin_impact(snapshot)
    elif tab == "Reports":
        render_twin_reports(snapshot)
    elif tab == "Settings":
        render_twin_settings(current_tenant_id)

        st.markdown("---")
        with st.expander("Danger zone — delete this tenant"):
            st.caption(
                "Deletes the tenant and its snapshot, baselines, approvals, and decisions. "
                "Seed/demo tenants cannot be deleted."
            )
            confirm = st.text_input(
                "Type the client name to confirm deletion",
                key=f"delete_confirm_{current_tenant_id}",
            )
            if st.button(
                "Permanently delete this tenant",
                type="secondary",
                disabled=(confirm.strip() != settings_map[current_tenant_id].tenant_name),
                key=f"delete_btn_{current_tenant_id}",
            ):
                try:
                    delete_tenant(current_tenant_id)
                except ValueError as exc:
                    st.error(str(exc))
                else:
                    _invalidate_twin_caches()
                    st.success("Tenant deleted.")
                    st.session_state.pop("digital_twin_tenant", None)
                    st.rerun()
