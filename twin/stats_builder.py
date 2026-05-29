from twin.models import TwinMetric


def build_stats(devices, links):
    if not devices:
        return {
            "network_health": 0.0,
            "alerts_count": 0,
            "quick_stats": [
                TwinMetric("Average CPU Usage", "0%"),
                TwinMetric("Average Memory Usage", "0%"),
                TwinMetric("Total Virtual Machines", "0"),
                TwinMetric("Network Throughput", "0 Gbps"),
            ],
        }

    active_devices = [d for d in devices if str(d.status).lower() == "active"]
    warning_devices = [d for d in devices if str(d.status).lower() == "warning"]

    avg_cpu = round(sum(d.cpu_usage for d in devices) / len(devices))
    avg_mem = round(sum(d.memory_usage for d in devices) / len(devices))
    avg_health = round(sum(d.health_score for d in devices) / len(devices), 1)

    vm_count = sum(1 for d in devices if d.role in {"server", "database"})
    throughput_estimate = round(max(1.5, len(links) * 0.8), 1)

    alerts_count = len(warning_devices)
    if avg_health < 92:
        alerts_count += 1

    quick_stats = [
        TwinMetric("Average CPU Usage", f"{avg_cpu}%"),
        TwinMetric("Average Memory Usage", f"{avg_mem}%"),
        TwinMetric("Total Virtual Machines", str(vm_count)),
        TwinMetric("Network Throughput", f"{throughput_estimate} Gbps"),
    ]

    return {
        "network_health": avg_health,
        "alerts_count": alerts_count,
        "quick_stats": quick_stats,
        "active_count": len(active_devices),
        "warning_count": len(warning_devices),
    }