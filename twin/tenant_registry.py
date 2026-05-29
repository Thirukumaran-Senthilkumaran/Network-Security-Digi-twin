from datetime import datetime

from twin.models import Device, Link, TwinMetric, TwinSnapshot, TenantSettings


def get_default_tenant_settings():
    return {
        "acme-corp": TenantSettings(
            tenant_id="acme-corp",
            tenant_name="Acme Corporation",
            vmware_url="https://vcenter.acme.local",
            network_range="192.168.1.0/24",
            scan_interval="Every 5 minutes",
            read_only_mode=True,
            discovery_mode="mock",
            verify_ssl=False,
            last_connection_status="Not tested",
            snmp_enabled=True,
            snmp_mode="mock",
            snmp_version="v2c",
            snmp_community="public",
            snmp_target_ip="",
            snmp_timeout=1,
            snmp_retries=0,
            last_snmp_status="Not tested",
            ssh_enabled=False,
            ssh_target_ip="",
            ssh_username="",
            ssh_password="",
            ssh_port=22,
            ssh_timeout=5,
            last_ssh_status="Not tested",
        ),
        "techstart": TenantSettings(
            tenant_id="techstart",
            tenant_name="TechStart Industries",
            vmware_url="https://vcenter.techstart.local",
            network_range="10.10.10.0/24",
            scan_interval="Every 15 minutes",
            read_only_mode=True,
            discovery_mode="mock",
            verify_ssl=False,
            last_connection_status="Not tested",
            snmp_enabled=True,
            snmp_mode="mock",
            snmp_version="v2c",
            snmp_community="public",
            snmp_target_ip="",
            snmp_timeout=1,
            snmp_retries=0,
            last_snmp_status="Not tested",
            ssh_enabled=False,
            ssh_target_ip="",
            ssh_username="",
            ssh_password="",
            ssh_port=22,
            ssh_timeout=5,
            last_ssh_status="Not tested",
        ),
        "global-logistics": TenantSettings(
            tenant_id="global-logistics",
            tenant_name="Global Logistics LLC",
            vmware_url="https://vcenter.globallog.local",
            network_range="172.16.20.0/24",
            scan_interval="Every 30 minutes",
            read_only_mode=True,
            discovery_mode="mock",
            verify_ssl=False,
            last_connection_status="Not tested",
            snmp_enabled=True,
            snmp_mode="mock",
            snmp_version="v2c",
            snmp_community="public",
            snmp_target_ip="",
            snmp_timeout=1,
            snmp_retries=0,
            last_snmp_status="Not tested",
            ssh_enabled=False,
            ssh_target_ip="",
            ssh_username="",
            ssh_password="",
            ssh_port=22,
            ssh_timeout=5,
            last_ssh_status="Not tested",
        ),
    }


def build_seed_snapshots():
    now = datetime.now().strftime("%b %d, %Y %H:%M")

    acme_devices = [
        Device("fw-01", "Firewall", "192.168.1.2", "firewall", "Sophos", "Active", 99.0, 18, 36, 41, ["security", "edge"], "SFOS 20", "Virtual Firewall"),
        Device("rt-01", "Router", "192.168.1.254", "router", "VyOS", "Active", 97.2, 22, 31, 26, ["wan", "routing"], "1.4", "Virtual Router"),
        Device("sw-01", "Core Switch", "192.168.1.1", "switch", "Cisco", "Active", 98.4, 12, 25, 18, ["switching", "core"], "IOS-XE", "Virtual Core Switch"),
        Device("lb-01", "Load Balancer", "192.168.1.15", "server", "HAProxy", "Active", 97.9, 18, 30, 20, ["balancer", "traffic"], "2.8", "Virtual Load Balancer"),
        Device("vc-01", "vCenter Server", "192.168.1.5", "management", "VMware", "Active", 98.0, 37, 58, 63, ["management", "vmware"], "vCenter 8", "vCenter Appliance"),
        Device("esx-01", "ESXi Host 01", "192.168.1.10", "hypervisor", "VMware", "Active", 96.8, 45, 62, 78, ["compute", "vmware"], "ESXi 8", "ESXi Host"),
        Device("esx-02", "ESXi Host 02", "192.168.1.11", "hypervisor", "VMware", "Active", 97.5, 39, 55, 66, ["compute", "vmware"], "ESXi 8", "ESXi Host"),
        Device("stor-01", "Storage Array", "192.168.1.20", "storage", "Synology", "Warning", 90.1, 28, 44, 78, ["storage", "shared"], "DSM 7", "NAS"),
        Device("db-01", "DB Server", "192.168.1.30", "database", "Ubuntu", "Active", 97.6, 29, 48, 52, ["database"], "Ubuntu 22.04", "DB VM"),
    ]

    acme_links = [
        Link("fw-01", "sw-01", "upstream", "active", False),
        Link("rt-01", "sw-01", "core-uplink", "active", False),
        Link("sw-01", "lb-01", "server-access", "active", True),
        Link("sw-01", "vc-01", "management", "active", True),
        Link("sw-01", "stor-01", "storage-network", "active", True),
        Link("vc-01", "esx-01", "vmware-host", "active", True),
        Link("vc-01", "esx-02", "vmware-host", "active", True),
        Link("stor-01", "esx-01", "datastore", "active", True),
        Link("stor-01", "esx-02", "datastore", "active", True),
        Link("stor-01", "db-01", "storage-network", "active", True),
    ]

    acme_stats = [
        TwinMetric("Average CPU Usage", "28%"),
        TwinMetric("Average Memory Usage", "44%"),
        TwinMetric("Total Virtual Machines", "12"),
        TwinMetric("Network Throughput", "8.5 Gbps"),
    ]

    acme_snapshot = TwinSnapshot(
        tenant_id="acme-corp",
        tenant_name="Acme Corporation",
        environment_name="VMware Environment - Digital Twin",
        last_scan=now,
        network_health=98.5,
        alerts_count=1,
        devices=acme_devices,
        links=acme_links,
        quick_stats=acme_stats,
    )

    techstart_snapshot = TwinSnapshot(
        tenant_id="techstart",
        tenant_name="TechStart Industries",
        environment_name="VMware Environment - Digital Twin",
        last_scan=now,
        network_health=95.2,
        alerts_count=3,
        devices=acme_devices[:7],
        links=acme_links[:7],
        quick_stats=[
            TwinMetric("Average CPU Usage", "41%"),
            TwinMetric("Average Memory Usage", "58%"),
            TwinMetric("Total Virtual Machines", "18"),
            TwinMetric("Network Throughput", "6.8 Gbps"),
        ],
    )

    global_logistics_snapshot = TwinSnapshot(
        tenant_id="global-logistics",
        tenant_name="Global Logistics LLC",
        environment_name="VMware Environment - Digital Twin",
        last_scan=now,
        network_health=96.8,
        alerts_count=0,
        devices=acme_devices[:8],
        links=acme_links[:8],
        quick_stats=[
            TwinMetric("Average CPU Usage", "35%"),
            TwinMetric("Average Memory Usage", "49%"),
            TwinMetric("Total Virtual Machines", "9"),
            TwinMetric("Network Throughput", "4.2 Gbps"),
        ],
    )

    return {
        "acme-corp": acme_snapshot,
        "techstart": techstart_snapshot,
        "global-logistics": global_logistics_snapshot,
    }