from dataclasses import dataclass, field
from typing import List


@dataclass
class RawVM:
    vm_id: str
    name: str
    ip_address: str
    guest_os: str
    power_state: str
    cpu_usage: int
    memory_usage: int
    storage_usage: int
    host_id: str
    network_name: str
    role_hint: str = "server"
    vendor: str = "VMware"
    labels: List[str] = field(default_factory=list)
    model: str = "Virtual Machine"
    notes: str = ""


@dataclass
class RawHost:
    host_id: str
    name: str
    ip_address: str
    power_state: str
    cpu_usage: int
    memory_usage: int
    storage_usage: int
    network_name: str
    vendor: str = "VMware"
    model: str = "ESXi Host"
    os_version: str = "ESXi 8"
    labels: List[str] = field(default_factory=lambda: ["compute", "vmware"])
    notes: str = ""


@dataclass
class RawDatastore:
    datastore_id: str
    name: str
    ip_address: str
    power_state: str
    storage_usage: int
    network_name: str
    vendor: str = "Synology"
    model: str = "NAS"
    os_version: str = "DSM 7"
    labels: List[str] = field(default_factory=lambda: ["storage", "shared"])
    notes: str = ""


@dataclass
class RawNetworkAppliance:
    appliance_id: str
    name: str
    ip_address: str
    appliance_type: str
    power_state: str
    cpu_usage: int
    memory_usage: int
    storage_usage: int
    network_name: str
    vendor: str
    os_version: str
    model: str
    labels: List[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class RawManagementNode:
    node_id: str
    name: str
    ip_address: str
    power_state: str
    cpu_usage: int
    memory_usage: int
    storage_usage: int
    network_name: str
    vendor: str = "VMware"
    os_version: str = "vCenter 8"
    model: str = "vCenter Appliance"
    labels: List[str] = field(default_factory=lambda: ["management", "vmware"])
    notes: str = ""


@dataclass
class RawInventoryBundle:
    tenant_id: str
    tenant_name: str
    environment_name: str
    vms: List[RawVM] = field(default_factory=list)
    hosts: List[RawHost] = field(default_factory=list)
    datastores: List[RawDatastore] = field(default_factory=list)
    appliances: List[RawNetworkAppliance] = field(default_factory=list)
    management_nodes: List[RawManagementNode] = field(default_factory=list)