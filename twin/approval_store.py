import json
import re
from pathlib import Path


DATA_DIR = Path("data")
TWIN_DIR = DATA_DIR / "twin"
APPROVAL_DIR = TWIN_DIR / "approvals"


def ensure_approval_storage():
    APPROVAL_DIR.mkdir(parents=True, exist_ok=True)


def _tenant_dir(tenant_id: str) -> Path:
    return APPROVAL_DIR / tenant_id


def _safe_filename(value: str) -> str:
    text = str(value or "").strip()
    text = re.sub(r'[<>:"/\\|?*]+', "_", text)
    text = re.sub(r"_+", "_", text)
    return text.strip("._") or "unknown_device"


def _approval_file(tenant_id: str, device_id: str) -> Path:
    return _tenant_dir(tenant_id) / f"{_safe_filename(device_id)}.json"


def load_device_approval(tenant_id: str, device_id: str) -> dict | None:
    ensure_approval_storage()
    path = _approval_file(tenant_id, device_id)

    if not path.exists():
        return None

    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (json.JSONDecodeError, OSError):
        return None


def save_device_approval(tenant_id: str, device_id: str, approval: dict):
    ensure_approval_storage()
    tenant_path = _tenant_dir(tenant_id)
    tenant_path.mkdir(parents=True, exist_ok=True)

    path = _approval_file(tenant_id, device_id)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(approval, handle, indent=2, ensure_ascii=False)


def clear_device_approval(tenant_id: str, device_id: str):
    path = _approval_file(tenant_id, device_id)
    if path.exists():
        try:
            path.unlink()
        except OSError:
            pass