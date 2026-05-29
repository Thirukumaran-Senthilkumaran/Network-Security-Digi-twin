# Apache Guacamole Integration (VisiNet)

This guide wires Digital Twin node actions to Apache Guacamole, the recommended
access gateway for SMB/MSP pilots.

## 1) Enable Guacamole in VisiNet

Set these variables in `.env`:

```env
VISINET_ACCESS_PROVIDER=guacamole
VISINET_GUAC_BASE_URL=https://guac.yourmsp.com
```

Optional direct templates:

```env
VISINET_GUAC_SSH_URL_TEMPLATE=
VISINET_GUAC_GUI_URL_TEMPLATE=
```

If templates are empty, VisiNet shows a QuickConnect URI and opens Guacamole
home page, where operators paste/connect.

## 2) Guacamole QuickConnect (recommended first)

Enable QuickConnect in your Guacamole deployment.

- Docker env var: `QUICKCONNECT_ENABLED=true`
- Optionally constrain parameters:
  - `QUICKCONNECT_ALLOWED_PARAMETERS`
  - `QUICKCONNECT_DENIED_PARAMETERS`

When enabled, VisiNet provides URI examples like:

```text
ssh://arun@192.168.133.128:22/
```

Paste this into Guacamole QuickConnect bar.

## 3) SSH and GUI behavior in Twin

In `Digital Twin -> Network Topology -> Interactive Node Actions -> Open Access Popup`:

- **Open SSH**
  - opens Guacamole base URL
  - displays generated QuickConnect URI for selected node
  - includes SSH diagnostic test from VisiNet
- **Open GUI**
  - direct browser HTTP/HTTPS button for device web UIs
  - optional Guacamole GUI template for RDP/VNC style sessions

## 4) Optional direct-link templates

If your Guacamole setup supports deterministic connection URLs, set:

```env
VISINET_GUAC_SSH_URL_TEMPLATE=https://guac.yourmsp.com/#/client/{device_id_enc}
VISINET_GUAC_GUI_URL_TEMPLATE=https://guac.yourmsp.com/#/client/{device_id_enc}
```

Available placeholders:

- `{host}` `{ip}` `{user}` `{port}` `{tenant_id}` `{device_id}`
- URL-encoded variants: `{host_enc}`, `{device_id_enc}`, etc.

## 5) Acme SNMP node troubleshooting

If SSH test works in settings but fails on node action:

1. Confirm selected node IP matches reachable host (`192.168.133.128` for Acme SNMP host).
2. Confirm credentials in Twin settings are still valid.
3. Verify firewall allows SSH from machine running Streamlit.
4. Use node action **Test SSH Login for this node** and inspect exact error.
