"""On-demand read-only config pull for selected Digital Twin device."""

from __future__ import annotations

import difflib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict

from twin.ssh_adapter import execute_readonly_commands


CONFIG_DIR = Path("data") / "twin" / "config_snapshots"


def _tenant_device_path(tenant_id: str, device_id: str) -> Path:
    path = CONFIG_DIR / tenant_id
    path.mkdir(parents=True, exist_ok=True)
    # Windows-safe file name for device identifiers like "snmp::192.168.133.128".
    safe_device = re.sub(r'[<>:"/\\|?*]+', "_", str(device_id or "").strip())
    safe_device = safe_device.strip(" .") or "device"
    return path / f"{safe_device}.json"


def _build_config_commands(device_role: str) -> list[str]:
    role = str(device_role).lower().strip()
    if role in {"firewall", "router", "switch"}:
        return [
            "show running-config",
            "show configuration",
            "show ip route",
            "show interface status",
        ]
    return [
        "hostname",
        "cat /etc/os-release",
        "ip route",
        "ss -tulpn | head -n 60",
    ]


def pull_device_config(tenant_id: str, device, settings) -> Dict:
    """Run read-only commands over SSH and return current/previous diff."""
    commands = _build_config_commands(getattr(device, "role", ""))
    command_results = execute_readonly_commands(
        host_ip=device.ip_address,
        username=settings.ssh_username,
        password=settings.ssh_password,
        port=int(settings.ssh_port),
        timeout=int(settings.ssh_timeout),
        commands=commands,
    )

    lines = []
    for cmd, out in command_results.items():
        lines.append(f"$ {cmd}")
        lines.append(out.strip() if out.strip() else "(empty)")
        lines.append("")
    current_text = "\n".join(lines).strip() + "\n"

    path = _tenant_device_path(tenant_id, device.device_id)
    previous_text = ""
    if path.exists():
        try:
            previous_payload = json.loads(path.read_text(encoding="utf-8"))
            previous_text = str(previous_payload.get("config_text", ""))
        except (json.JSONDecodeError, OSError):
            previous_text = ""

    diff = list(
        difflib.unified_diff(
            previous_text.splitlines(),
            current_text.splitlines(),
            fromfile="previous",
            tofile="current",
            lineterm="",
        )
    )
    captured_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    payload = {
        "tenant_id": tenant_id,
        "device_id": device.device_id,
        "device_name": device.name,
        "captured_at": captured_at,
        "commands": commands,
        "config_text": current_text,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return {
        "captured_at": captured_at,
        "commands": commands,
        "diff_text": "\n".join(diff) if diff else "",
        "changed": bool(diff),
    }

