import json
import re
from datetime import datetime, timezone
from pathlib import Path


DATA_DIR = Path("data")
TWIN_DIR = DATA_DIR / "twin"
DECISION_DIR = TWIN_DIR / "decisions"


def ensure_decision_storage():
    DECISION_DIR.mkdir(parents=True, exist_ok=True)


def _tenant_dir(tenant_id: str) -> Path:
    return DECISION_DIR / tenant_id


def _safe_filename(value: str) -> str:
    text = str(value or "").strip()
    text = re.sub(r'[<>:"/\\|?*]+', "_", text)
    text = re.sub(r"_+", "_", text)
    return text.strip("._") or "unknown_device"


def _decision_file(tenant_id: str, device_id: str) -> Path:
    return _tenant_dir(tenant_id) / f"{_safe_filename(device_id)}.json"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_device_decisions(tenant_id: str, device_id: str) -> list[dict]:
    ensure_decision_storage()
    path = _decision_file(tenant_id, device_id)

    if not path.exists():
        return []

    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def save_device_decisions(tenant_id: str, device_id: str, decisions: list[dict]):
    ensure_decision_storage()
    tenant_path = _tenant_dir(tenant_id)
    tenant_path.mkdir(parents=True, exist_ok=True)

    path = _decision_file(tenant_id, device_id)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(decisions, handle, indent=2, ensure_ascii=False)


def append_device_decision(
    tenant_id: str,
    device_id: str,
    action: str,
    reason: str,
    baseline_index: int | None = None,
    baseline_signature: str | None = None,
):
    decisions = load_device_decisions(tenant_id, device_id)
    decisions.append(
        {
            "timestamp": _utc_now_iso(),
            "action": action,
            "reason": (reason or "").strip(),
            "baseline_index": baseline_index,
            "baseline_signature": baseline_signature,
        }
    )
    save_device_decisions(tenant_id, device_id, decisions)


def latest_device_decision(tenant_id: str, device_id: str) -> dict | None:
    decisions = load_device_decisions(tenant_id, device_id)
    if not decisions:
        return None
    return decisions[-1]