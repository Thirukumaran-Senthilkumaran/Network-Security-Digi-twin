from streamlit_agraph import Node, Edge, Config


ROLE_STYLES = {
    "firewall": {"color": "#DCFCE7", "border": "#22C55E", "icon": "🛡️"},
    "router": {"color": "#DBEAFE", "border": "#2563EB", "icon": "📡"},
    "switch": {"color": "#DCFCE7", "border": "#22C55E", "icon": "🔀"},
    "hypervisor": {"color": "#DCFCE7", "border": "#22C55E", "icon": "🖥️"},
    "storage": {"color": "#FEF3C7", "border": "#D97706", "icon": "🗄️"},
    "database": {"color": "#DCFCE7", "border": "#22C55E", "icon": "🛢️"},
    "server": {"color": "#DCFCE7", "border": "#22C55E", "icon": "🖧"},
    "management": {"color": "#DCFCE7", "border": "#22C55E", "icon": "☁️"},
}

FIXED_POSITIONS = {
    "fw-01": (0, -260),
    "snmp-fw-01": (0, -260),

    "rt-01": (-220, -120),
    "snmp-rt-01": (-220, -120),

    "sw-01": (0, -110),
    "snmp-sw-01": (0, -110),

    "lb-01": (-240, 20),
    "vc-01": (0, 20),
    "stor-01": (240, 20),

    "esx-01": (-160, 180),
    "esx-02": (0, 180),

    "db-01": (200, 180),
    "app-01": (360, 180),
}

SERVER_ROW_Y = 300
SERVER_ROW_START_X = -260
SERVER_ROW_STEP_X = 180


def _node_label(device, style):
    return f"{style['icon']} {device.name}\n{device.ip_address}"


def _edge_color(link):
    relation = str(link.relation).lower()

    if "storage" in relation or "datastore" in relation:
        return "#D97706"
    if "management" in relation or "vmware" in relation:
        return "#10B981"
    if "snmp" in relation:
        return "#2563EB"
    if "inferred-access" in relation:
        return "#64748B"
    if not link.inferred:
        return "#0F172A"
    return "#94A3B8"


def _dynamic_position_for_device(device, index):
    role = str(device.role).lower().strip()

    if role == "server":
        return SERVER_ROW_START_X + (index * SERVER_ROW_STEP_X), SERVER_ROW_Y
    if role == "database":
        return 200 + (index * 40), 220
    if role == "hypervisor":
        return -160 + (index * 160), 180

    return index * 80, index * 40


def build_graph(snapshot):
    nodes = []
    edges = []

    valid_ids = {device.device_id for device in snapshot.devices}

    dynamic_server_index = 0
    dynamic_db_index = 0
    dynamic_hyper_index = 0
    fallback_index = 0

    for device in snapshot.devices:
        style = ROLE_STYLES.get(
            device.role,
            {"color": "#F3F4F6", "border": "#9CA3AF", "icon": "•"},
        )

        if device.device_id in FIXED_POSITIONS:
            x, y = FIXED_POSITIONS[device.device_id]
        else:
            role = str(device.role).lower().strip()
            if role == "server":
                x, y = _dynamic_position_for_device(device, dynamic_server_index)
                dynamic_server_index += 1
            elif role == "database":
                x, y = _dynamic_position_for_device(device, dynamic_db_index)
                dynamic_db_index += 1
            elif role == "hypervisor":
                x, y = _dynamic_position_for_device(device, dynamic_hyper_index)
                dynamic_hyper_index += 1
            else:
                x, y = _dynamic_position_for_device(device, fallback_index)
                fallback_index += 1

        label = _node_label(device, style)

        nodes.append(
            Node(
                id=device.device_id,
                label=label,
                size=36,
                shape="box",
                color=style["color"],
                borderWidth=2,
                font={"size": 16, "color": "#111827", "multi": "md"},
                x=x,
                y=y,
                physics=False,
            )
        )

    for link in snapshot.links:
        if link.source not in valid_ids or link.target not in valid_ids:
            continue

        edges.append(
            Edge(
                source=link.source,
                target=link.target,
                color=_edge_color(link),
                smooth={"enabled": True, "type": "curvedCW"},
            )
        )

    config = Config(
        width="100%",
        height=760,
        directed=False,
        physics=False,
        hierarchical=False,
        nodeHighlightBehavior=True,
        highlightColor="#D1FAE5",
        collapsible=False,
        staticGraph=False,
        staticGraphWithDragAndDrop=False,
    )
    return nodes, edges, config