import streamlit as st

from twin.storage import load_all_settings, save_all_settings
from twin.real_vmware_adapter import test_real_vmware_connection
from twin.snmp_adapter import test_snmp_connection
from twin.ssh_adapter import test_ssh_connection


SCAN_INTERVAL_OPTIONS = [
    "Every 5 minutes",
    "Every 15 minutes",
    "Every 30 minutes",
    "Every 1 hour",
]

DISCOVERY_MODE_OPTIONS = ["mock", "real"]
SNMP_MODE_OPTIONS = ["mock", "real"]
SNMP_VERSION_OPTIONS = ["v2c", "v3"]
SNMP_AUTH_OPTIONS = ["SHA", "MD5"]
SNMP_PRIV_OPTIONS = ["AES", "DES"]


def _apply_form_values_to_settings(
    settings,
    discovery_mode,
    scan_interval,
    vmware_url,
    network_range,
    username,
    password,
    verify_ssl,
    snmp_enabled,
    snmp_mode,
    snmp_version,
    snmp_community,
    snmp_username,
    snmp_auth_protocol,
    snmp_auth_password,
    snmp_priv_protocol,
    snmp_priv_password,
    snmp_target_ip,
    snmp_timeout,
    snmp_retries,
    ssh_enabled,
    ssh_target_ip,
    ssh_username,
    ssh_password,
    ssh_port,
    ssh_timeout,
):
    settings.discovery_mode = discovery_mode
    settings.scan_interval = scan_interval
    settings.vmware_url = vmware_url
    settings.network_range = network_range
    settings.vmware_username = username
    settings.vmware_password = password
    settings.verify_ssl = verify_ssl

    settings.snmp_enabled = snmp_enabled
    settings.snmp_mode = snmp_mode
    settings.snmp_version = snmp_version
    settings.snmp_community = snmp_community
    settings.snmp_username = snmp_username
    settings.snmp_auth_protocol = snmp_auth_protocol
    settings.snmp_auth_password = snmp_auth_password
    settings.snmp_priv_protocol = snmp_priv_protocol
    settings.snmp_priv_password = snmp_priv_password
    settings.snmp_target_ip = snmp_target_ip.strip()
    settings.snmp_timeout = int(snmp_timeout)
    settings.snmp_retries = int(snmp_retries)

    settings.ssh_enabled = ssh_enabled
    settings.ssh_target_ip = ssh_target_ip.strip()
    settings.ssh_username = ssh_username
    settings.ssh_password = ssh_password
    settings.ssh_port = int(ssh_port)
    settings.ssh_timeout = int(ssh_timeout)


def render_twin_settings(current_tenant_id):
    settings_map = load_all_settings()
    settings = settings_map[current_tenant_id]

    st.subheader("Scan Configuration")

    discovery_mode = st.selectbox(
        "Discovery Mode",
        options=DISCOVERY_MODE_OPTIONS,
        index=DISCOVERY_MODE_OPTIONS.index(settings.discovery_mode)
        if settings.discovery_mode in DISCOVERY_MODE_OPTIONS else 0,
    )

    scan_interval = st.selectbox(
        "Scan Interval",
        options=SCAN_INTERVAL_OPTIONS,
        index=SCAN_INTERVAL_OPTIONS.index(settings.scan_interval)
        if settings.scan_interval in SCAN_INTERVAL_OPTIONS else 0,
    )

    vmware_url = st.text_input("VMware vCenter / ESXi URL", value=settings.vmware_url)
    network_range = st.text_input("Network Range", value=settings.network_range)
    username = st.text_input("VMware Username", value=settings.vmware_username)
    password = st.text_input("VMware Password", value=settings.vmware_password, type="password")
    verify_ssl = st.checkbox("Verify SSL Certificates", value=settings.verify_ssl)

    st.checkbox("Read-Only Discovery Mode", value=True, disabled=True)
    st.caption("Read-only mode is enforced. No write operations are allowed.")

    st.markdown("### VMware Connection Status")
    vmware_status = settings.last_connection_status or "Not tested"
    if "successful" in vmware_status.lower() or "reachable" in vmware_status.lower() or "version=" in vmware_status.lower():
        st.success(vmware_status)
    elif vmware_status != "Not tested":
        st.warning(vmware_status)
    else:
        st.info(vmware_status)

    st.markdown("---")
    st.subheader("SNMP Configuration")

    snmp_enabled = st.checkbox("Enable SNMP Overlay", value=settings.snmp_enabled)
    snmp_mode = st.selectbox("SNMP Mode", options=SNMP_MODE_OPTIONS, index=SNMP_MODE_OPTIONS.index(settings.snmp_mode))
    snmp_version = st.selectbox("SNMP Version", options=SNMP_VERSION_OPTIONS, index=SNMP_VERSION_OPTIONS.index(settings.snmp_version))
    snmp_target_ip = st.text_input("Manual SNMP Target IP", value=settings.snmp_target_ip, placeholder="e.g. 192.168.133.128")
    snmp_community = st.text_input("SNMP Community", value=settings.snmp_community)
    snmp_username = st.text_input("SNMP v3 Username", value=settings.snmp_username)
    snmp_auth_protocol = st.selectbox("SNMP Auth Protocol", options=SNMP_AUTH_OPTIONS, index=SNMP_AUTH_OPTIONS.index(settings.snmp_auth_protocol))
    snmp_auth_password = st.text_input("SNMP Auth Password", value=settings.snmp_auth_password, type="password")
    snmp_priv_protocol = st.selectbox("SNMP Privacy Protocol", options=SNMP_PRIV_OPTIONS, index=SNMP_PRIV_OPTIONS.index(settings.snmp_priv_protocol))
    snmp_priv_password = st.text_input("SNMP Privacy Password", value=settings.snmp_priv_password, type="password")
    snmp_timeout = st.number_input("SNMP Timeout (seconds)", min_value=1, max_value=10, value=int(settings.snmp_timeout), step=1)
    snmp_retries = st.number_input("SNMP Retries", min_value=0, max_value=5, value=int(settings.snmp_retries), step=1)

    st.markdown("### SNMP Connection Status")
    snmp_status = settings.last_snmp_status or "Not tested"
    if "successful" in snmp_status.lower() or "ready" in snmp_status.lower() or "reachable" in snmp_status.lower():
        st.success(snmp_status)
    elif snmp_status != "Not tested":
        st.warning(snmp_status)
    else:
        st.info(snmp_status)

    st.markdown("---")
    st.subheader("SSH Enrichment Configuration")

    ssh_enabled = st.checkbox("Enable SSH Enrichment", value=settings.ssh_enabled)
    ssh_target_ip = st.text_input("SSH Target IP", value=settings.ssh_target_ip, placeholder="e.g. 192.168.133.128")
    ssh_username = st.text_input("SSH Username", value=settings.ssh_username)
    ssh_password = st.text_input("SSH Password", value=settings.ssh_password, type="password")
    ssh_port = st.number_input("SSH Port", min_value=1, max_value=65535, value=int(settings.ssh_port), step=1)
    ssh_timeout = st.number_input("SSH Timeout (seconds)", min_value=1, max_value=20, value=int(settings.ssh_timeout), step=1)

    st.markdown("### SSH Connection Status")
    ssh_status = settings.last_ssh_status or "Not tested"
    if "successful" in ssh_status.lower() or "reachable" in ssh_status.lower():
        st.success(ssh_status)
    elif ssh_status != "Not tested":
        st.warning(ssh_status)
    else:
        st.info(ssh_status)

    save_col, test_vmware_col, test_snmp_col, test_ssh_col = st.columns(4)

    with save_col:
        if st.button("Save Configuration", use_container_width=True):
            _apply_form_values_to_settings(
                settings,
                discovery_mode, scan_interval, vmware_url, network_range, username, password, verify_ssl,
                snmp_enabled, snmp_mode, snmp_version, snmp_community, snmp_username,
                snmp_auth_protocol, snmp_auth_password, snmp_priv_protocol, snmp_priv_password,
                snmp_target_ip, snmp_timeout, snmp_retries,
                ssh_enabled, ssh_target_ip, ssh_username, ssh_password, ssh_port, ssh_timeout,
            )
            settings_map[current_tenant_id] = settings
            save_all_settings(settings_map)
            st.success("Tenant scan configuration saved.")

    with test_vmware_col:
        if st.button("Test VMware", use_container_width=True):
            _apply_form_values_to_settings(
                settings,
                discovery_mode, scan_interval, vmware_url, network_range, username, password, verify_ssl,
                snmp_enabled, snmp_mode, snmp_version, snmp_community, snmp_username,
                snmp_auth_protocol, snmp_auth_password, snmp_priv_protocol, snmp_priv_password,
                snmp_target_ip, snmp_timeout, snmp_retries,
                ssh_enabled, ssh_target_ip, ssh_username, ssh_password, ssh_port, ssh_timeout,
            )
            try:
                result = test_real_vmware_connection(settings)
                settings.last_connection_status = f"Connection successful: {result}"
                settings_map[current_tenant_id] = settings
                save_all_settings(settings_map)
                st.success(settings.last_connection_status)
            except Exception as exc:
                settings.last_connection_status = f"Connection failed: {exc}"
                settings_map[current_tenant_id] = settings
                save_all_settings(settings_map)
                st.error(settings.last_connection_status)

    with test_snmp_col:
        if st.button("Test SNMP", use_container_width=True):
            _apply_form_values_to_settings(
                settings,
                discovery_mode, scan_interval, vmware_url, network_range, username, password, verify_ssl,
                snmp_enabled, snmp_mode, snmp_version, snmp_community, snmp_username,
                snmp_auth_protocol, snmp_auth_password, snmp_priv_protocol, snmp_priv_password,
                snmp_target_ip, snmp_timeout, snmp_retries,
                ssh_enabled, ssh_target_ip, ssh_username, ssh_password, ssh_port, ssh_timeout,
            )
            try:
                result = test_snmp_connection(settings)
                settings.last_snmp_status = f"SNMP successful: {result}"
                settings_map[current_tenant_id] = settings
                save_all_settings(settings_map)
                st.success(settings.last_snmp_status)
            except Exception as exc:
                settings.last_snmp_status = f"SNMP failed: {exc}"
                settings_map[current_tenant_id] = settings
                save_all_settings(settings_map)
                st.error(settings.last_snmp_status)

    with test_ssh_col:
        if st.button("Test SSH", use_container_width=True):
            _apply_form_values_to_settings(
                settings,
                discovery_mode, scan_interval, vmware_url, network_range, username, password, verify_ssl,
                snmp_enabled, snmp_mode, snmp_version, snmp_community, snmp_username,
                snmp_auth_protocol, snmp_auth_password, snmp_priv_protocol, snmp_priv_password,
                snmp_target_ip, snmp_timeout, snmp_retries,
                ssh_enabled, ssh_target_ip, ssh_username, ssh_password, ssh_port, ssh_timeout,
            )
            try:
                result = test_ssh_connection(settings)
                settings.last_ssh_status = f"SSH successful: {result}"
                settings_map[current_tenant_id] = settings
                save_all_settings(settings_map)
                st.success(settings.last_ssh_status)
            except Exception as exc:
                settings.last_ssh_status = f"SSH failed: {exc}"
                settings_map[current_tenant_id] = settings
                save_all_settings(settings_map)
                st.error(settings.last_ssh_status)