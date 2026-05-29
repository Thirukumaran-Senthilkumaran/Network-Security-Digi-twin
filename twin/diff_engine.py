def _sorted_jsonable(value):
    if isinstance(value, dict):
        return {k: _sorted_jsonable(value[k]) for k in sorted(value)}
    if isinstance(value, list):
        if all(isinstance(item, dict) for item in value):
            return [_sorted_jsonable(item) for item in sorted(value, key=lambda x: str(x))]
        return sorted([_sorted_jsonable(item) for item in value], key=lambda x: str(x))
    return value


def _set_diff(current_list, previous_list):
    current = set(current_list or [])
    previous = set(previous_list or [])
    return {
        "added": sorted(list(current - previous)),
        "removed": sorted(list(previous - current)),
        "unchanged_count": len(current & previous),
    }


def _interface_key(item):
    if not isinstance(item, dict):
        return str(item)
    return item.get("interface", str(item))


def _map_by_interface(items):
    mapped = {}
    for item in items or []:
        mapped[_interface_key(item)] = item
    return mapped


def diff_structured_state(current_state: dict, previous_state: dict | None) -> dict:
    if not previous_state:
        return {
            "has_previous": False,
            "hostname_changed": False,
            "os_changed": False,
            "interfaces_added": [],
            "interfaces_removed": [],
            "interfaces_changed": [],
            "routes_added": [],
            "routes_removed": [],
            "services_added": [],
            "services_removed": [],
        }

    current_hostname = str(current_state.get("hostname", "")).strip()
    previous_hostname = str(previous_state.get("hostname", "")).strip()

    current_os = _sorted_jsonable(current_state.get("os_release", {}))
    previous_os = _sorted_jsonable(previous_state.get("os_release", {}))

    current_if = _map_by_interface(current_state.get("ip_brief", []))
    previous_if = _map_by_interface(previous_state.get("ip_brief", []))

    current_if_names = set(current_if.keys())
    previous_if_names = set(previous_if.keys())

    interfaces_added = sorted(list(current_if_names - previous_if_names))
    interfaces_removed = sorted(list(previous_if_names - current_if_names))

    interfaces_changed = []
    for iface in sorted(current_if_names & previous_if_names):
        if _sorted_jsonable(current_if[iface]) != _sorted_jsonable(previous_if[iface]):
            interfaces_changed.append(
                {
                    "interface": iface,
                    "current": current_if[iface],
                    "previous": previous_if[iface],
                }
            )

    route_diff = _set_diff(
        current_state.get("routes", []),
        previous_state.get("routes", []),
    )

    service_diff = _set_diff(
        current_state.get("listening_services", []),
        previous_state.get("listening_services", []),
    )

    return {
        "has_previous": True,
        "hostname_changed": current_hostname != previous_hostname,
        "previous_hostname": previous_hostname,
        "current_hostname": current_hostname,
        "os_changed": current_os != previous_os,
        "previous_os": previous_state.get("os_release", {}),
        "current_os": current_state.get("os_release", {}),
        "interfaces_added": interfaces_added,
        "interfaces_removed": interfaces_removed,
        "interfaces_changed": interfaces_changed,
        "routes_added": route_diff["added"],
        "routes_removed": route_diff["removed"],
        "services_added": service_diff["added"],
        "services_removed": service_diff["removed"],
        "route_unchanged_count": route_diff["unchanged_count"],
        "service_unchanged_count": service_diff["unchanged_count"],
    }