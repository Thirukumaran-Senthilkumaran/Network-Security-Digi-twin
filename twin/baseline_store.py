import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from twin.models import Device
from twin.state_parser import parse_ssh_enrichment


DATA_DIR = Path("data")
TWIN_DIR = DATA_DIR / "twin"
BASELINE_DIR = TWIN_DIR / "baselines"


def ensure_baseline_storage():
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)


def _tenant_dir(tenant_id: str) -> Path:
    return BASELINE_DIR / tenant_id


def _safe_filename(value: str) -> str:
    text = str(value or "").strip()
    text = re.sub(r'[<>:"/\\|?*]+', "_", text)
    text = re.sub(r"_+", "_", text)
    return text.strip("._") or "unknown_device"


def _baseline_file(tenant_id: str, device_id: str) -> Path:
    safe_device_id = _safe_filename(device_id)
    return _tenant_dir(tenant_id) / f"{safe_device_id}.json"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_ssh_structured_state(notes: str) -> dict:
    lines = [line.rstrip() for line in str(notes or "").splitlines()]
    block = []
    in_ssh = False

    for line in lines:
        if line.strip() == "SSH Enrichment:":
            in_ssh = True
        if in_ssh:
            block.append(line)

    if not block:
        return {}

    raw = {
        "ssh_hostname": "",
        "ssh_os_release": "",
        "ssh_ip_addr": "",
        "ssh_routes": "",
        "ssh_listening": "",
    }

    current_section = None
    buffer = {
        "ssh_os_release": [],
        "ssh_ip_addr": [],
        "ssh_routes": [],
        "ssh_listening": [],
    }

    for raw_line in block[1:]:
        line = raw_line.strip()
        if not line:
            continue

        if line.startswith("hostname:"):
            raw["ssh_hostname"] = line.split(":", 1)[1].strip()
            current_section = None
        elif line == "os_release:":
            current_section = "ssh_os_release"
        elif line == "ip_brief:":
            current_section = "ssh_ip_addr"
        elif line == "routes:":
            current_section = "ssh_routes"
        elif line == "listening_services:":
            current_section = "ssh_listening"
        elif current_section:
            buffer[current_section].append(line)

    for key in buffer:
        raw[key] = "\n".join(buffer[key])

    return parse_ssh_enrichment(raw)


def _device_payload(device: Device, tenant_id: str, environment_name: str) -> dict:
    return {
        "tenant_id": tenant_id,
        "device_id": device.device_id,
        "name": device.name,
        "ip_address": device.ip_address,
        "role": device.role,
        "vendor": device.vendor,
        "status": device.status,
        "health_score": device.health_score,
        "cpu_usage": device.cpu_usage,
        "memory_usage": device.memory_usage,
        "storage_usage": device.storage_usage,
        "labels": list(device.labels or []),
        "os_version": device.os_version,
        "model": device.model,
        "notes": device.notes,
        "environment_name": environment_name,
        "structured_state": _extract_ssh_structured_state(device.notes),
    }


def _payload_signature(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_device_baselines(tenant_id: str, device_id: str) -> list[dict]:
    ensure_baseline_storage()
    path = _baseline_file(tenant_id, device_id)

    if not path.exists():
        return []

    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, list):
            return data
        return []
    except (json.JSONDecodeError, OSError):
        return []


def save_device_baselines(tenant_id: str, device_id: str, baselines: list[dict]):
    ensure_baseline_storage()
    tenant_path = _tenant_dir(tenant_id)
    tenant_path.mkdir(parents=True, exist_ok=True)

    path = _baseline_file(tenant_id, device_id)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(baselines, handle, indent=2, ensure_ascii=False)


def append_device_baseline(
    tenant_id: str,
    environment_name: str,
    device: Device,
) -> bool:
    payload = _device_payload(device, tenant_id, environment_name)
    signature = _payload_signature(payload)

    baselines = load_device_baselines(tenant_id, device.device_id)
    latest = baselines[-1] if baselines else None

    if latest and latest.get("signature") == signature:
        return False

    entry = {
        "captured_at": _utc_now_iso(),
        "signature": signature,
        "payload": payload,
    }
    baselines.append(entry)
    save_device_baselines(tenant_id, device.device_id, baselines)
    return True


def persist_snapshot_baselines(snapshot) -> dict:
    ensure_baseline_storage()

    created = 0
    skipped = 0

    for device in snapshot.devices:
        did_create = append_device_baseline(
            tenant_id=snapshot.tenant_id,
            environment_name=snapshot.environment_name,
            device=device,
        )
        if did_create:
            created += 1
        else:
            skipped += 1

    return {
        "created": created,
        "skipped": skipped,
        "total": len(snapshot.devices),
    }


def latest_device_baseline(tenant_id: str, device_id: str) -> dict | None:
    baselines = load_device_baselines(tenant_id, device_id)
    if not baselines:
        return None
    return baselines[-1]


def previous_device_baseline(tenant_id: str, device_id: str) -> dict | None:
    baselines = load_device_baselines(tenant_id, device_id)
    if len(baselines) < 2:
        return None
    return baselines[-2]


def baseline_count(tenant_id: str, device_id: str) -> int:
    return len(load_device_baselines(tenant_id, device_id))


def baseline_at_index(tenant_id: str, device_id: str, index: int) -> dict | None:
    baselines = load_device_baselines(tenant_id, device_id)
    if index < 0 or index >= len(baselines):
        return None
    return baselines[index]


def latest_baseline_index(tenant_id: str, device_id: str) -> int | None:
    baselines = load_device_baselines(tenant_id, device_id)
    if not baselines:
        return None
    return len(baselines) - 1


def baseline_history_meta(tenant_id: str, device_id: str) -> list[dict]:
    baselines = load_device_baselines(tenant_id, device_id)
    history = []

    for index, item in enumerate(baselines):
        payload = item.get("payload", {})
        history.append(
            {
                "index": index,
                "captured_at": item.get("captured_at", "unknown"),
                "signature": item.get("signature", ""),
                "environment_name": payload.get("environment_name", "unknown"),
                "name": payload.get("name", "unknown"),
                "ip_address": payload.get("ip_address", "unknown"),
            }
        )

    return history