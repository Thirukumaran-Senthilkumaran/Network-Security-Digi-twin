"""Tests for on-demand config pull and drift diff."""

import json
from dataclasses import dataclass

import twin.config_pull as cfg


@dataclass
class DummyDevice:
    device_id: str
    name: str
    ip_address: str
    role: str


@dataclass
class DummySettings:
    ssh_username: str = "admin"
    ssh_password: str = "pw"
    ssh_port: int = 22
    ssh_timeout: int = 5


def test_pull_device_config_diff(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "CONFIG_DIR", tmp_path)

    def _fake_exec(**kwargs):
        return {"show running-config": "hostname fw01\ninterface wan\n"}

    monkeypatch.setattr(cfg, "execute_readonly_commands", _fake_exec)
    device = DummyDevice("fw01", "Firewall", "10.10.20.1", "firewall")
    settings = DummySettings()

    first = cfg.pull_device_config("tenant-a", device, settings)
    assert first["changed"] is True

    second = cfg.pull_device_config("tenant-a", device, settings)
    assert second["changed"] is False

    path = tmp_path / "tenant-a" / "fw01.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["device_name"] == "Firewall"

