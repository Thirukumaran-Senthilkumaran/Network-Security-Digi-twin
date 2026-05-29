from datetime import datetime

from twin.models import TwinSnapshot


def build_snapshot(tenant_id, tenant_name, environment_name, devices, links, stats):
    return TwinSnapshot(
        tenant_id=tenant_id,
        tenant_name=tenant_name,
        environment_name=environment_name,
        last_scan=datetime.now().strftime("%b %d, %Y %H:%M"),
        network_health=stats["network_health"],
        alerts_count=stats["alerts_count"],
        devices=devices,
        links=links,
        quick_stats=stats["quick_stats"],
    )