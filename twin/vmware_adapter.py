from twin.discovery_models import (
    RawInventoryBundle,
    RawVM,
    RawHost,
    RawDatastore,
    RawNetworkAppliance,
    RawManagementNode,
)
from twin.inventory_normalizer import normalize_inventory
from twin.snapshot_builder import build_snapshot
from twin.stats_builder import build_stats


def _build_acme_bundle(tenant_id: str, tenant_name: str):
    return RawInventoryBundle(
        tenant_id=tenant_id,
        tenant_name=tenant_name,
        environment_name="VMware Environment - Digital Twin",
        appliances=[
            RawNetworkAppliance(
                appliance_id="fw-01",
                name="Firewall",
                ip_address="192.168.1.2",
                appliance_type="firewall",
                power_state="poweredOn",
                cpu_usage=18,
                memory_usage=36,
                storage_usage=41,
                network_name="Mgmt-Network",
                vendor="Sophos",
                os_version="SFOS 20",
                model="Virtual Firewall",
                labels=["security", "edge"],
                notes="Mock VMware-discovered edge firewall",
            ),
            RawNetworkAppliance(
                appliance_id="rt-01",
                name="Router",
                ip_address="192.168.1.254",
                appliance_type="router",
                power_state="poweredOn",
                cpu_usage=22,
                memory_usage=31,
                storage_usage=26,
                network_name="Core-Network",
                vendor="VyOS",
                os_version="1.4",
                model="Virtual Router",
                labels=["wan", "routing"],
                notes="Mock VMware-discovered router",
            ),
            RawNetworkAppliance(
                appliance_id="sw-01",
                name="Core Switch",
                ip_address="192.168.1.1",
                appliance_type="switch",
                power_state="poweredOn",
                cpu_usage=12,
                memory_usage=25,
                storage_usage=18,
                network_name="Core-Network",
                vendor="Cisco",
                os_version="IOS-XE",
                model="Virtual Core Switch",
                labels=["switching", "core"],
                notes="Mock topology core switch",
            ),
        ],
        management_nodes=[
            RawManagementNode(
                node_id="vc-01",
                name="vCenter Server",
                ip_address="192.168.1.5",
                power_state="poweredOn",
                cpu_usage=37,
                memory_usage=58,
                storage_usage=63,
                network_name="Mgmt-Network",
                notes="Mock VMware vCenter appliance",
            )
        ],
        hosts=[
            RawHost(
                host_id="esx-01",
                name="ESXi Host 01",
                ip_address="192.168.1.10",
                power_state="poweredOn",
                cpu_usage=45,
                memory_usage=62,
                storage_usage=78,
                network_name="Compute-Network",
                notes="Mock VMware hypervisor host",
            ),
            RawHost(
                host_id="esx-02",
                name="ESXi Host 02",
                ip_address="192.168.1.11",
                power_state="poweredOn",
                cpu_usage=39,
                memory_usage=55,
                storage_usage=66,
                network_name="Compute-Network",
                notes="Mock VMware hypervisor host",
            ),
        ],
        datastores=[
            RawDatastore(
                datastore_id="stor-01",
                name="Storage Array",
                ip_address="192.168.1.20",
                power_state="warning",
                storage_usage=78,
                network_name="Storage-Network",
                notes="Mock shared storage appliance",
            )
        ],
        vms=[
            RawVM(
                vm_id="lb-01",
                name="Load Balancer",
                ip_address="192.168.1.15",
                guest_os="HAProxy 2.8",
                power_state="poweredOn",
                cpu_usage=18,
                memory_usage=30,
                storage_usage=20,
                host_id="esx-01",
                network_name="Server-Network",
                role_hint="server",
                vendor="HAProxy",
                labels=["balancer", "traffic"],
                model="Virtual Load Balancer",
                notes="Mock traffic balancer",
            ),
            RawVM(
                vm_id="db-01",
                name="DB Server",
                ip_address="192.168.1.30",
                guest_os="Ubuntu 22.04",
                power_state="poweredOn",
                cpu_usage=29,
                memory_usage=48,
                storage_usage=52,
                host_id="esx-02",
                network_name="Server-Network",
                role_hint="database",
                vendor="Ubuntu",
                labels=["database"],
                model="DB VM",
                notes="Mock application database VM",
            ),
        ],
    )


def _build_techstart_bundle(tenant_id: str, tenant_name: str):
    return RawInventoryBundle(
        tenant_id=tenant_id,
        tenant_name=tenant_name,
        environment_name="VMware Environment - Digital Twin",
        appliances=[
            RawNetworkAppliance(
                appliance_id="fw-01",
                name="Firewall",
                ip_address="10.10.10.2",
                appliance_type="firewall",
                power_state="poweredOn",
                cpu_usage=31,
                memory_usage=42,
                storage_usage=38,
                network_name="Mgmt-Network",
                vendor="Sophos",
                os_version="SFOS 20",
                model="Virtual Firewall",
                labels=["security", "edge"],
                notes="TechStart mock firewall",
            ),
            RawNetworkAppliance(
                appliance_id="sw-01",
                name="Core Switch",
                ip_address="10.10.10.1",
                appliance_type="switch",
                power_state="poweredOn",
                cpu_usage=19,
                memory_usage=33,
                storage_usage=21,
                network_name="Core-Network",
                vendor="Cisco",
                os_version="IOS-XE",
                model="Virtual Core Switch",
                labels=["switching", "core"],
                notes="TechStart mock switch",
            ),
        ],
        management_nodes=[
            RawManagementNode(
                node_id="vc-01",
                name="vCenter Server",
                ip_address="10.10.10.5",
                power_state="poweredOn",
                cpu_usage=43,
                memory_usage=63,
                storage_usage=68,
                network_name="Mgmt-Network",
                notes="TechStart vCenter",
            )
        ],
        hosts=[
            RawHost(
                host_id="esx-01",
                name="ESXi Host 01",
                ip_address="10.10.10.10",
                power_state="poweredOn",
                cpu_usage=52,
                memory_usage=69,
                storage_usage=71,
                network_name="Compute-Network",
                notes="TechStart hypervisor",
            ),
            RawHost(
                host_id="esx-02",
                name="ESXi Host 02",
                ip_address="10.10.10.11",
                power_state="poweredOn",
                cpu_usage=49,
                memory_usage=61,
                storage_usage=66,
                network_name="Compute-Network",
                notes="TechStart hypervisor",
            ),
        ],
        datastores=[
            RawDatastore(
                datastore_id="stor-01",
                name="Storage Array",
                ip_address="10.10.10.20",
                power_state="warning",
                storage_usage=84,
                network_name="Storage-Network",
                notes="Storage warning present",
            )
        ],
        vms=[
            RawVM(
                vm_id="db-01",
                name="DB Server",
                ip_address="10.10.10.30",
                guest_os="Ubuntu 22.04",
                power_state="poweredOn",
                cpu_usage=38,
                memory_usage=55,
                storage_usage=49,
                host_id="esx-01",
                network_name="Server-Network",
                role_hint="database",
                vendor="Ubuntu",
                labels=["database"],
                model="DB VM",
                notes="TechStart database VM",
            )
        ],
    )


def _build_global_logistics_bundle(tenant_id: str, tenant_name: str):
    return RawInventoryBundle(
        tenant_id=tenant_id,
        tenant_name=tenant_name,
        environment_name="VMware Environment - Digital Twin",
        appliances=[
            RawNetworkAppliance(
                appliance_id="fw-01",
                name="Firewall",
                ip_address="172.16.20.2",
                appliance_type="firewall",
                power_state="poweredOn",
                cpu_usage=21,
                memory_usage=37,
                storage_usage=35,
                network_name="Mgmt-Network",
                vendor="Sophos",
                os_version="SFOS 20",
                model="Virtual Firewall",
                labels=["security", "edge"],
                notes="Global Logistics firewall",
            ),
            RawNetworkAppliance(
                appliance_id="sw-01",
                name="Core Switch",
                ip_address="172.16.20.1",
                appliance_type="switch",
                power_state="poweredOn",
                cpu_usage=16,
                memory_usage=29,
                storage_usage=20,
                network_name="Core-Network",
                vendor="Cisco",
                os_version="IOS-XE",
                model="Virtual Core Switch",
                labels=["switching", "core"],
                notes="Global Logistics switch",
            ),
        ],
        management_nodes=[
            RawManagementNode(
                node_id="vc-01",
                name="vCenter Server",
                ip_address="172.16.20.5",
                power_state="poweredOn",
                cpu_usage=35,
                memory_usage=54,
                storage_usage=60,
                network_name="Mgmt-Network",
                notes="Global Logistics vCenter",
            )
        ],
        hosts=[
            RawHost(
                host_id="esx-01",
                name="ESXi Host 01",
                ip_address="172.16.20.10",
                power_state="poweredOn",
                cpu_usage=42,
                memory_usage=59,
                storage_usage=63,
                network_name="Compute-Network",
                notes="Global Logistics hypervisor",
            ),
            RawHost(
                host_id="esx-02",
                name="ESXi Host 02",
                ip_address="172.16.20.11",
                power_state="poweredOn",
                cpu_usage=39,
                memory_usage=53,
                storage_usage=57,
                network_name="Compute-Network",
                notes="Global Logistics hypervisor",
            ),
        ],
        datastores=[
            RawDatastore(
                datastore_id="stor-01",
                name="Storage Array",
                ip_address="172.16.20.20",
                power_state="poweredOn",
                storage_usage=61,
                network_name="Storage-Network",
                notes="Healthy storage",
            )
        ],
        vms=[
            RawVM(
                vm_id="app-01",
                name="App Server",
                ip_address="172.16.20.30",
                guest_os="Ubuntu 22.04",
                power_state="poweredOn",
                cpu_usage=24,
                memory_usage=42,
                storage_usage=34,
                host_id="esx-01",
                network_name="Server-Network",
                role_hint="server",
                vendor="Ubuntu",
                labels=["application"],
                model="App VM",
                notes="Global Logistics app server",
            )
        ],
    )


def _bundle_for_tenant(tenant_id: str, tenant_name: str):
    if tenant_id == "acme-corp":
        return _build_acme_bundle(tenant_id, tenant_name)
    if tenant_id == "techstart":
        return _build_techstart_bundle(tenant_id, tenant_name)
    if tenant_id == "global-logistics":
        return _build_global_logistics_bundle(tenant_id, tenant_name)
    return _build_acme_bundle(tenant_id, tenant_name)


def discover_vmware_inventory(settings):
    raw_bundle = _bundle_for_tenant(settings.tenant_id, settings.tenant_name)
    devices, links = normalize_inventory(raw_bundle)
    stats = build_stats(devices, links)

    return build_snapshot(
        tenant_id=raw_bundle.tenant_id,
        tenant_name=raw_bundle.tenant_name,
        environment_name=raw_bundle.environment_name,
        devices=devices,
        links=links,
        stats=stats,
    )