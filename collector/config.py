"""Collector runtime settings from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool) -> bool:
    raw = str(os.getenv(name, str(default))).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(str(os.getenv(name, default)).strip())
    except ValueError:
        return default


@dataclass
class CollectorSettings:
    tenant_id: str
    tenant_name: str
    collector_id: str
    collector_version: str
    api_base_url: str
    collector_api_key: str
    interval_seconds: int
    request_timeout_seconds: int
    spool_dir: str
    run_once: bool
    netflow_enabled: bool
    netflow_bind_host: str
    netflow_port: int
    netflow_window_seconds: int

    vmware_url: str
    vmware_username: str
    vmware_password: str
    verify_ssl: bool

    snmp_enabled: bool
    network_range: str
    snmp_mode: str
    snmp_version: str
    snmp_community: str
    snmp_username: str
    snmp_auth_password: str
    snmp_priv_password: str
    snmp_target_ip: str
    snmp_timeout: int
    snmp_retries: int

    @staticmethod
    def from_env() -> "CollectorSettings":
        tenant_id = str(os.getenv("VISINET_TENANT_ID", "")).strip()
        api_key = str(os.getenv("VISINET_COLLECTOR_API_KEY", "")).strip()
        if not tenant_id:
            raise ValueError("VISINET_TENANT_ID is required.")
        if not api_key:
            raise ValueError("VISINET_COLLECTOR_API_KEY is required.")

        return CollectorSettings(
            tenant_id=tenant_id,
            tenant_name=str(os.getenv("VISINET_TENANT_NAME", tenant_id)).strip(),
            collector_id=str(os.getenv("VISINET_COLLECTOR_ID", f"{tenant_id}-collector")).strip(),
            collector_version=str(os.getenv("VISINET_COLLECTOR_VERSION", "0.1.0")).strip(),
            api_base_url=str(os.getenv("VISINET_API_BASE_URL", "http://localhost:8000")).strip().rstrip("/"),
            collector_api_key=api_key,
            interval_seconds=max(30, _env_int("VISINET_COLLECTOR_INTERVAL_SECONDS", 300)),
            request_timeout_seconds=max(5, _env_int("VISINET_COLLECTOR_TIMEOUT_SECONDS", 20)),
            spool_dir=str(os.getenv("VISINET_COLLECTOR_SPOOL_DIR", "data/collector_spool")).strip(),
            run_once=_env_bool("VISINET_COLLECTOR_RUN_ONCE", False),
            netflow_enabled=_env_bool("VISINET_NETFLOW_ENABLED", True),
            netflow_bind_host=str(os.getenv("VISINET_NETFLOW_BIND_HOST", "0.0.0.0")).strip(),
            netflow_port=max(1, _env_int("VISINET_NETFLOW_PORT", 2055)),
            netflow_window_seconds=max(30, _env_int("VISINET_NETFLOW_WINDOW_SECONDS", 300)),
            vmware_url=str(os.getenv("VISINET_VMWARE_URL", "")).strip(),
            vmware_username=str(os.getenv("VISINET_VMWARE_USERNAME", "")).strip(),
            vmware_password=str(os.getenv("VISINET_VMWARE_PASSWORD", "")).strip(),
            verify_ssl=_env_bool("VISINET_VMWARE_VERIFY_SSL", False),
            snmp_enabled=_env_bool("VISINET_SNMP_ENABLED", True),
            network_range=str(os.getenv("VISINET_SNMP_NETWORK_RANGE", "")).strip(),
            snmp_mode=str(os.getenv("VISINET_SNMP_MODE", "real")).strip(),
            snmp_version=str(os.getenv("VISINET_SNMP_VERSION", "v2c")).strip(),
            snmp_community=str(os.getenv("VISINET_SNMP_COMMUNITY", "public")).strip(),
            snmp_username=str(os.getenv("VISINET_SNMP_USERNAME", "")).strip(),
            snmp_auth_password=str(os.getenv("VISINET_SNMP_AUTH_PASSWORD", "")).strip(),
            snmp_priv_password=str(os.getenv("VISINET_SNMP_PRIV_PASSWORD", "")).strip(),
            snmp_target_ip=str(os.getenv("VISINET_SNMP_TARGET_IP", "")).strip(),
            snmp_timeout=max(1, _env_int("VISINET_SNMP_TIMEOUT_SECONDS", 1)),
            snmp_retries=max(0, _env_int("VISINET_SNMP_RETRIES", 0)),
        )

