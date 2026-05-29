try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    paramiko = None
    PARAMIKO_AVAILABLE = False

from twin.models import Device
from twin.state_parser import parse_ssh_enrichment


SAFE_COMMANDS = [
    ("ssh_hostname", "hostname"),
    ("ssh_os_release", "cat /etc/os-release | head -n 6"),
    ("ssh_ip_addr", "ip -br a"),
    ("ssh_routes", "ip route"),
    ("ssh_listening", "ss -tulpn | head -n 20"),
]


def _validate_ssh_settings(settings):
    if not getattr(settings, "ssh_enabled", False):
        raise ValueError("SSH enrichment is disabled.")
    if not getattr(settings, "ssh_target_ip", "").strip():
        raise ValueError("SSH Target IP is required.")
    if not getattr(settings, "ssh_username", "").strip():
        raise ValueError("SSH Username is required.")
    if not getattr(settings, "ssh_password", "").strip():
        raise ValueError("SSH Password is required.")


def _connect_client(settings):
    if not PARAMIKO_AVAILABLE:
        raise RuntimeError("paramiko is not installed. Run: py -m pip install -r requirements.txt")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        client.connect(
            hostname=settings.ssh_target_ip,
            port=int(settings.ssh_port),
            username=settings.ssh_username,
            password=settings.ssh_password,
            timeout=int(settings.ssh_timeout),
            look_for_keys=False,
            allow_agent=False,
        )
        return client
    except Exception as exc:
        raise RuntimeError(f"SSH connection failed: {exc}") from exc


def test_ssh_connection(settings):
    _validate_ssh_settings(settings)
    client = _connect_client(settings)
    try:
        stdin, stdout, stderr = client.exec_command("hostname", timeout=int(settings.ssh_timeout))
        output = stdout.read().decode("utf-8", errors="ignore").strip()
        return f"SSH reachable on {settings.ssh_target_ip} | hostname={output or 'unknown'}"
    finally:
        client.close()


def collect_ssh_enrichment(settings):
    _validate_ssh_settings(settings)
    client = _connect_client(settings)

    results = {}
    try:
        for key, command in SAFE_COMMANDS:
            stdin, stdout, stderr = client.exec_command(command, timeout=int(settings.ssh_timeout))
            out = stdout.read().decode("utf-8", errors="ignore").strip()
            err = stderr.read().decode("utf-8", errors="ignore").strip()
            results[key] = out if out else err
    finally:
        client.close()

    return results


def execute_readonly_commands(
    *,
    host_ip: str,
    username: str,
    password: str,
    port: int = 22,
    timeout: int = 5,
    commands: list[str] | None = None,
):
    """Execute read-only commands on a single host and return outputs."""
    if not PARAMIKO_AVAILABLE:
        raise RuntimeError("paramiko is not installed. Run: py -m pip install -r requirements.txt")
    if not str(host_ip).strip():
        raise ValueError("Host IP is required for SSH command execution.")
    if not str(username).strip():
        raise ValueError("SSH username is required.")
    if not str(password).strip():
        raise ValueError("SSH password is required.")

    selected = [c for c in (commands or []) if str(c).strip()]
    if not selected:
        selected = [cmd for _, cmd in SAFE_COMMANDS]

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=host_ip,
            port=int(port),
            username=username,
            password=password,
            timeout=int(timeout),
            look_for_keys=False,
            allow_agent=False,
        )
        outputs = {}
        for cmd in selected:
            stdin, stdout, stderr = client.exec_command(cmd, timeout=int(timeout))
            out = stdout.read().decode("utf-8", errors="ignore").strip()
            err = stderr.read().decode("utf-8", errors="ignore").strip()
            outputs[cmd] = out if out else err
        return outputs
    except Exception as exc:
        raise RuntimeError(f"SSH command execution failed on {host_ip}: {exc}") from exc
    finally:
        client.close()


def _build_human_notes(raw_enrichment: dict, structured_state: dict) -> str:
    lines = ["SSH Enrichment:"]

    if structured_state.get("hostname"):
        lines.append(f"hostname: {structured_state['hostname']}")

    os_release = structured_state.get("os_release", {})
    if os_release:
        lines.append("os_release:")
        for key in ["NAME", "VERSION", "VERSION_ID", "PRETTY_NAME"]:
            if key in os_release:
                lines.append(f"{key}={os_release[key]}")

    ip_brief = structured_state.get("ip_brief", [])
    if ip_brief:
        lines.append("ip_brief:")
        for item in ip_brief[:8]:
            addr_text = " ".join(item.get("addresses", []))
            lines.append(f"{item.get('interface')} {item.get('state')} {addr_text}".strip())

    routes = structured_state.get("routes", [])
    if routes:
        lines.append("routes:")
        lines.extend(routes[:8])

    listening = structured_state.get("listening_services", [])
    if listening:
        lines.append("listening_services:")
        lines.extend(listening[:10])

    return "\n".join(lines)


def apply_ssh_enrichment_to_devices(devices, settings):
    if not getattr(settings, "ssh_enabled", False):
        return devices

    raw_enrichment = collect_ssh_enrichment(settings)
    structured_state = parse_ssh_enrichment(raw_enrichment)
    target_ip = str(settings.ssh_target_ip).strip()

    updated_devices = []
    for device in devices:
        if device.ip_address != target_ip:
            updated_devices.append(device)
            continue

        human_notes = _build_human_notes(raw_enrichment, structured_state)
        merged_notes = (device.notes.strip() + "\n" + human_notes).strip()

        new_labels = list(device.labels)
        if "ssh" not in new_labels:
            new_labels.append("ssh")
        if "read-only" not in new_labels:
            new_labels.append("read-only")

        updated_devices.append(
            Device(
                device_id=device.device_id,
                name=device.name,
                ip_address=device.ip_address,
                role=device.role,
                vendor=device.vendor,
                status=device.status,
                health_score=device.health_score,
                cpu_usage=device.cpu_usage,
                memory_usage=device.memory_usage,
                storage_usage=device.storage_usage,
                labels=new_labels,
                os_version=device.os_version,
                model=device.model,
                notes=merged_notes,
            )
        )

    return updated_devices