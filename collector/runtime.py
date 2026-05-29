"""Hybrid discovery cycle for the on-prem collector."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Dict

from twin.discovery_service import _merge_devices, _merge_links
from twin.real_vmware_adapter import discover_real_vmware_inventory
from twin.snmp_adapter import discover_snmp_inventory
from twin.snapshot_builder import build_snapshot
from twin.stats_builder import build_stats

from collector.config import CollectorSettings


def _build_adapter_settings(settings: CollectorSettings) -> SimpleNamespace:
    return SimpleNamespace(
        tenant_id=settings.tenant_id,
        tenant_name=settings.tenant_name,
        vmware_url=settings.vmware_url,
        vmware_username=settings.vmware_username,
        vmware_password=settings.vmware_password,
        verify_ssl=settings.verify_ssl,
        snmp_enabled=settings.snmp_enabled,
        network_range=settings.network_range,
        snmp_mode=settings.snmp_mode,
        snmp_version=settings.snmp_version,
        snmp_community=settings.snmp_community,
        snmp_username=settings.snmp_username,
        snmp_auth_password=settings.snmp_auth_password,
        snmp_priv_password=settings.snmp_priv_password,
        snmp_target_ip=settings.snmp_target_ip,
        snmp_timeout=settings.snmp_timeout,
        snmp_retries=settings.snmp_retries,
        ssh_enabled=False,
    )


def run_hybrid_discovery_cycle(settings: CollectorSettings) -> Dict:
    """Execute VMware + SNMP discovery and return a TwinSnapshot payload."""
    adapter_settings = _build_adapter_settings(settings)

    vmware_snapshot = discover_real_vmware_inventory(adapter_settings)
    if not vmware_snapshot.devices:
        raise RuntimeError("VMware discovery returned no devices; hybrid ingest blocked.")

    snmp_snapshot = discover_snmp_inventory(adapter_settings)
    if not snmp_snapshot.devices:
        raise RuntimeError("SNMP discovery returned no devices; hybrid ingest blocked.")

    merged_devices = _merge_devices(list(vmware_snapshot.devices), list(snmp_snapshot.devices))
    valid_ids = {device.device_id for device in merged_devices}
    merged_links = _merge_links(
        list(vmware_snapshot.links),
        list(snmp_snapshot.links),
        valid_ids,
        merged_devices,
    )
    stats = build_stats(merged_devices, merged_links)
    snapshot = build_snapshot(
        tenant_id=settings.tenant_id,
        tenant_name=settings.tenant_name,
        environment_name="Hybrid Discovery (VMware + SNMP)",
        devices=merged_devices,
        links=merged_links,
        stats=stats,
    )

    return {
        "source_coverage": {"vmware": True, "snmp": True},
        "snapshot": snapshot.to_dict(),
    }

