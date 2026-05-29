from dataclasses import dataclass, field, asdict
from typing import List, Dict


@dataclass
class TwinMetric:
    name: str
    value: str


@dataclass
class Device:
    device_id: str
    name: str
    ip_address: str
    role: str
    vendor: str
    status: str
    health_score: float
    cpu_usage: int
    memory_usage: int
    storage_usage: int
    labels: List[str] = field(default_factory=list)
    os_version: str = ""
    model: str = ""
    notes: str = ""


@dataclass
class Link:
    source: str
    target: str
    relation: str
    status: str = "active"
    inferred: bool = True


@dataclass
class TenantSettings:
    tenant_id: str
    tenant_name: str
    vmware_url: str
    network_range: str
    scan_interval: str
    read_only_mode: bool = True
    vmware_username: str = ""
    vmware_password: str = ""
    discovery_mode: str = "mock"
    verify_ssl: bool = False
    last_connection_status: str = "Not tested"

    snmp_enabled: bool = True
    snmp_mode: str = "mock"
    snmp_version: str = "v2c"
    snmp_community: str = "public"
    snmp_username: str = ""
    snmp_auth_protocol: str = "SHA"
    snmp_auth_password: str = ""
    snmp_priv_protocol: str = "AES"
    snmp_priv_password: str = ""
    snmp_target_ip: str = ""
    snmp_timeout: int = 1
    snmp_retries: int = 0
    last_snmp_status: str = "Not tested"

    ssh_enabled: bool = False
    ssh_target_ip: str = ""
    ssh_username: str = ""
    ssh_password: str = ""
    ssh_port: int = 22
    ssh_timeout: int = 5
    last_ssh_status: str = "Not tested"


@dataclass
class TwinSnapshot:
    tenant_id: str
    tenant_name: str
    environment_name: str
    last_scan: str
    network_health: float
    alerts_count: int
    devices: List[Device]
    links: List[Link]
    quick_stats: List[TwinMetric]

    def to_dict(self) -> Dict:
        return {
            "tenant_id": self.tenant_id,
            "tenant_name": self.tenant_name,
            "environment_name": self.environment_name,
            "last_scan": self.last_scan,
            "network_health": self.network_health,
            "alerts_count": self.alerts_count,
            "devices": [asdict(device) for device in self.devices],
            "links": [asdict(link) for link in self.links],
            "quick_stats": [asdict(metric) for metric in self.quick_stats],
        }

    @staticmethod
    def from_dict(data: Dict) -> "TwinSnapshot":
        return TwinSnapshot(
            tenant_id=data["tenant_id"],
            tenant_name=data["tenant_name"],
            environment_name=data["environment_name"],
            last_scan=data["last_scan"],
            network_health=data["network_health"],
            alerts_count=data["alerts_count"],
            devices=[Device(**device) for device in data.get("devices", [])],
            links=[Link(**link) for link in data.get("links", [])],
            quick_stats=[TwinMetric(**metric) for metric in data.get("quick_stats", [])],
        )