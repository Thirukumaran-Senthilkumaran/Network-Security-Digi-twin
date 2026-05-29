"""Collector process entrypoint.

Run once (useful for CI/lab smoke test):
    py -m collector.main
"""

from __future__ import annotations

import time

from collector.client import flush_spool, send_heartbeat, send_snapshot, spool_snapshot
from collector.config import CollectorSettings
from collector.netflow_v5 import NetFlowV5Collector
from collector.runtime import run_hybrid_discovery_cycle


def run_forever() -> None:
    settings = CollectorSettings.from_env()
    netflow = None
    if settings.netflow_enabled:
        netflow = NetFlowV5Collector(
            host=settings.netflow_bind_host,
            port=settings.netflow_port,
            window_seconds=settings.netflow_window_seconds,
        )
        netflow.start()

    try:
        while True:
            try:
                flushed = flush_spool(settings)
                envelope = run_hybrid_discovery_cycle(settings)
                if netflow is not None:
                    envelope["flow_summary"] = netflow.summary(top_n=12)
                try:
                    send_snapshot(settings, envelope)
                    send_error = ""
                except Exception as send_exc:
                    spool_snapshot(settings, envelope)
                    send_error = f"snapshot_send_failed: {send_exc}"
                send_heartbeat(
                    settings,
                    source_status={
                        "vmware": "ok",
                        "snmp": "ok",
                        "spool_flushed": flushed,
                        "netflow": "ok" if netflow is not None else "disabled",
                    },
                    last_error=send_error,
                )
            except Exception as exc:
                try:
                    send_heartbeat(
                        settings,
                        source_status={"vmware": "error", "snmp": "error", "netflow": "error"},
                        last_error=str(exc),
                    )
                except Exception:
                    # If control-plane is also down, keep looping and retry next interval.
                    pass

            if settings.run_once:
                break
            time.sleep(settings.interval_seconds)
    finally:
        if netflow is not None:
            netflow.stop()


if __name__ == "__main__":
    run_forever()

