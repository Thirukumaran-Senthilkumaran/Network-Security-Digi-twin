import json
import os
import re
from pathlib import Path

import httpx

from twin.models import TenantSettings, TwinSnapshot
from twin.tenant_registry import get_default_tenant_settings, build_seed_snapshots


DATA_DIR = Path("data")
TWIN_DIR = DATA_DIR / "twin"
SETTINGS_FILE = TWIN_DIR / "tenant_settings.json"


def _cloud_snapshot_mode_enabled() -> bool:
    return str(os.getenv("VISINET_TWIN_STORAGE_MODE", "local")).strip().lower() in {"api", "cloud_api"}


def _cloud_snapshot_endpoint(tenant_id: str) -> str:
    base = str(os.getenv("VISINET_API_BASE_URL", "http://localhost:8000")).strip().rstrip("/")
    return f"{base}/collector/snapshots/latest/{tenant_id}"


def _cloud_bearer_headers() -> dict:
    token = str(os.getenv("VISINET_API_BEARER_TOKEN", "mock-token-demo")).strip()
    if not token:
        return {}
    return {"Authorization": f"Bearer {token}"}


def _load_snapshot_from_cloud(tenant_id: str):
    try:
        with httpx.Client(timeout=10.0) as client:
            response = client.get(_cloud_snapshot_endpoint(tenant_id), headers=_cloud_bearer_headers())
    except httpx.HTTPError:
        return None

    if response.status_code != 200:
        return None

    payload = response.json()
    snapshot_payload = payload.get("snapshot")
    if not snapshot_payload:
        return None
    try:
        return TwinSnapshot.from_dict(snapshot_payload)
    except Exception:
        return None


def slugify_tenant_id(name: str) -> str:
    """Generate a Windows/URL-safe tenant_id from a human name."""
    text = (name or "").strip().lower()
    text = re.sub(r"[^a-z0-9]+", "-", text)
    text = re.sub(r"-+", "-", text).strip("-")
    return text or "client"


def ensure_storage():
    TWIN_DIR.mkdir(parents=True, exist_ok=True)


def _snapshot_path(tenant_id: str) -> Path:
    return TWIN_DIR / f"{tenant_id}_snapshot.json"


def _settings_from_payload(tenant_id: str, payload: dict) -> TenantSettings:
    defaults = get_default_tenant_settings()
    default_settings = defaults.get(tenant_id)

    merged = {
        "tenant_id": tenant_id,
        "tenant_name": payload.get("tenant_name", default_settings.tenant_name if default_settings else tenant_id),
        "vmware_url": payload.get("vmware_url", default_settings.vmware_url if default_settings else ""),
        "network_range": payload.get("network_range", default_settings.network_range if default_settings else ""),
        "scan_interval": payload.get("scan_interval", default_settings.scan_interval if default_settings else "Every 15 minutes"),
        "read_only_mode": payload.get("read_only_mode", True),
        "vmware_username": payload.get("vmware_username", ""),
        "vmware_password": payload.get("vmware_password", ""),
        "discovery_mode": payload.get("discovery_mode", "mock"),
        "verify_ssl": payload.get("verify_ssl", False),
        "last_connection_status": payload.get("last_connection_status", "Not tested"),

        "snmp_enabled": payload.get("snmp_enabled", True),
        "snmp_mode": payload.get("snmp_mode", "mock"),
        "snmp_version": payload.get("snmp_version", "v2c"),
        "snmp_community": payload.get("snmp_community", "public"),
        "snmp_username": payload.get("snmp_username", ""),
        "snmp_auth_protocol": payload.get("snmp_auth_protocol", "SHA"),
        "snmp_auth_password": payload.get("snmp_auth_password", ""),
        "snmp_priv_protocol": payload.get("snmp_priv_protocol", "AES"),
        "snmp_priv_password": payload.get("snmp_priv_password", ""),
        "snmp_target_ip": payload.get("snmp_target_ip", ""),
        "snmp_timeout": int(payload.get("snmp_timeout", 1)),
        "snmp_retries": int(payload.get("snmp_retries", 0)),
        "last_snmp_status": payload.get("last_snmp_status", "Not tested"),

        "ssh_enabled": payload.get("ssh_enabled", False),
        "ssh_target_ip": payload.get("ssh_target_ip", ""),
        "ssh_username": payload.get("ssh_username", ""),
        "ssh_password": payload.get("ssh_password", ""),
        "ssh_port": int(payload.get("ssh_port", 22)),
        "ssh_timeout": int(payload.get("ssh_timeout", 5)),
        "last_ssh_status": payload.get("last_ssh_status", "Not tested"),
    }
    return TenantSettings(**merged)


def load_all_settings():
    ensure_storage()

    defaults = get_default_tenant_settings()

    if not SETTINGS_FILE.exists():
        save_all_settings(defaults)
        return defaults

    try:
        with SETTINGS_FILE.open("r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except (json.JSONDecodeError, OSError):
        save_all_settings(defaults)
        return defaults

    settings = {}
    for tenant_id, payload in raw.items():
        try:
            settings[tenant_id] = _settings_from_payload(tenant_id, payload)
        except Exception:
            if tenant_id in defaults:
                settings[tenant_id] = defaults[tenant_id]

    for tenant_id, default_value in defaults.items():
        if tenant_id not in settings:
            settings[tenant_id] = default_value

    return settings


def save_all_settings(settings_map):
    ensure_storage()
    payload = {
        tenant_id: settings.__dict__
        for tenant_id, settings in settings_map.items()
    }
    with SETTINGS_FILE.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)


def load_snapshot(tenant_id: str):
    ensure_storage()
    path = _snapshot_path(tenant_id)
    seed_map = build_seed_snapshots()

    if _cloud_snapshot_mode_enabled():
        cloud_snapshot = _load_snapshot_from_cloud(tenant_id)
        if cloud_snapshot is not None:
            return cloud_snapshot

    if not path.exists():
        if tenant_id in seed_map:
            save_snapshot(seed_map[tenant_id])
            return seed_map[tenant_id]
        return None

    try:
        with path.open("r", encoding="utf-8") as handle:
            raw = json.load(handle)
        return TwinSnapshot.from_dict(raw)
    except (json.JSONDecodeError, OSError, KeyError, TypeError, ValueError):
        if tenant_id in seed_map:
            save_snapshot(seed_map[tenant_id])
            return seed_map[tenant_id]
        return None


def save_snapshot(snapshot: TwinSnapshot):
    ensure_storage()
    path = _snapshot_path(snapshot.tenant_id)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(snapshot.to_dict(), handle, indent=2)


def bootstrap_seed_data():
    ensure_storage()
    seed_map = build_seed_snapshots()

    for tenant_id, snapshot in seed_map.items():
        path = _snapshot_path(tenant_id)

        if not path.exists():
            save_snapshot(snapshot)
            continue

        try:
            with path.open("r", encoding="utf-8") as handle:
                json.load(handle)
        except (json.JSONDecodeError, OSError):
            save_snapshot(snapshot)


def _empty_snapshot(tenant_id: str, tenant_name: str) -> TwinSnapshot:
    """Create a placeholder snapshot for a brand-new tenant (no devices yet)."""
    return TwinSnapshot(
        tenant_id=tenant_id,
        tenant_name=tenant_name,
        environment_name="Awaiting first scan",
        last_scan="never",
        network_health=0.0,
        alerts_count=0,
        devices=[],
        links=[],
        quick_stats=[],
    )


def create_tenant(
    tenant_name: str,
    network_range: str = "",
    notes: str = "",
    *,
    discovery_mode: str = "mock",
) -> TenantSettings:
    """Create a new tenant (MSP client) and seed its empty snapshot.

    Returns the new TenantSettings.
    Raises ValueError if the tenant already exists or the name is empty.
    """
    cleaned_name = (tenant_name or "").strip()
    if not cleaned_name:
        raise ValueError("Tenant name cannot be empty.")

    tenant_id = slugify_tenant_id(cleaned_name)
    settings_map = load_all_settings()

    if tenant_id in settings_map:
        raise ValueError(f"A tenant with id '{tenant_id}' already exists.")

    new_settings = TenantSettings(
        tenant_id=tenant_id,
        tenant_name=cleaned_name,
        vmware_url="",
        network_range=network_range or "",
        scan_interval="Every 15 minutes",
        read_only_mode=True,
        discovery_mode=discovery_mode,
    )

    settings_map[tenant_id] = new_settings
    save_all_settings(settings_map)

    snapshot_path = _snapshot_path(tenant_id)
    if not snapshot_path.exists():
        save_snapshot(_empty_snapshot(tenant_id, cleaned_name))

    return new_settings


def delete_tenant(tenant_id: str) -> bool:
    """Remove a tenant, its snapshot, and its baselines/approvals/decisions on disk.

    Seed tenants (acme-corp, techstart, global-logistics) are protected to keep
    demos working. Returns True when something was deleted.
    """
    if not tenant_id:
        return False

    seed_ids = set(get_default_tenant_settings().keys())
    if tenant_id in seed_ids:
        raise ValueError("Seed/demo tenants cannot be deleted from the UI.")

    settings_map = load_all_settings()
    removed = settings_map.pop(tenant_id, None)
    if removed is None:
        return False

    save_all_settings(settings_map)

    snapshot_path = _snapshot_path(tenant_id)
    if snapshot_path.exists():
        try:
            snapshot_path.unlink()
        except OSError:
            pass

    for sub in ("baselines", "approvals", "decisions"):
        tenant_sub_dir = TWIN_DIR / sub / tenant_id
        if tenant_sub_dir.exists():
            for child in tenant_sub_dir.glob("*"):
                try:
                    child.unlink()
                except OSError:
                    pass
            try:
                tenant_sub_dir.rmdir()
            except OSError:
                pass

    return True