"""Minimal NetFlow v5 UDP collector and summarizer.

This keeps a rolling in-memory view of top talkers/edges for pilot telemetry.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, List, Tuple


_V5_HEADER = struct.Struct("!HHIIIIBBH")
_V5_RECORD = struct.Struct("!IIIHHIIIIHHxBBBHHBBH")


@dataclass
class FlowRecord:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    packets: int
    octets: int
    ts: float


class NetFlowV5Collector:
    def __init__(self, host: str = "0.0.0.0", port: int = 2055, window_seconds: int = 300):
        self.host = host
        self.port = int(port)
        self.window_seconds = max(30, int(window_seconds))
        self._sock = None
        self._thread = None
        self._running = False
        self._lock = threading.Lock()
        self._records: Deque[FlowRecord] = deque()
        self._received_packets = 0
        self._parse_errors = 0

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.settimeout(1.0)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass

    def _loop(self) -> None:
        while self._running:
            try:
                payload, _addr = self._sock.recvfrom(65535)
            except socket.timeout:
                self._prune()
                continue
            except OSError:
                break
            self._process_datagram(payload)
            self._prune()

    def _process_datagram(self, payload: bytes) -> None:
        if len(payload) < _V5_HEADER.size:
            self._parse_errors += 1
            return
        header = _V5_HEADER.unpack_from(payload, 0)
        version, count = header[0], header[1]
        if version != 5:
            self._parse_errors += 1
            return

        expected_len = _V5_HEADER.size + (count * _V5_RECORD.size)
        if len(payload) < expected_len:
            self._parse_errors += 1
            return

        now = time.time()
        offset = _V5_HEADER.size
        parsed = []
        for _ in range(count):
            row = _V5_RECORD.unpack_from(payload, offset)
            offset += _V5_RECORD.size
            srcaddr, dstaddr = row[0], row[1]
            packets, octets = row[5], row[6]
            src_port, dst_port = row[9], row[10]
            proto = row[13]
            parsed.append(
                FlowRecord(
                    src_ip=str(ipaddress.IPv4Address(srcaddr)),
                    dst_ip=str(ipaddress.IPv4Address(dstaddr)),
                    src_port=int(src_port),
                    dst_port=int(dst_port),
                    protocol=int(proto),
                    packets=int(packets),
                    octets=int(octets),
                    ts=now,
                )
            )

        with self._lock:
            self._records.extend(parsed)
            self._received_packets += 1

    def _prune(self) -> None:
        cutoff = time.time() - self.window_seconds
        with self._lock:
            while self._records and self._records[0].ts < cutoff:
                self._records.popleft()

    def summary(self, top_n: int = 10) -> Dict:
        with self._lock:
            records = list(self._records)
            packet_count = self._received_packets
            parse_errors = self._parse_errors

        by_edge: Dict[Tuple[str, str], int] = defaultdict(int)
        by_node: Dict[str, int] = defaultdict(int)
        by_port: Dict[int, int] = defaultdict(int)

        for rec in records:
            by_edge[(rec.src_ip, rec.dst_ip)] += rec.octets
            by_node[rec.src_ip] += rec.octets
            by_node[rec.dst_ip] += rec.octets
            by_port[rec.dst_port] += rec.octets

        top_edges = sorted(by_edge.items(), key=lambda item: item[1], reverse=True)[:top_n]
        top_nodes = sorted(by_node.items(), key=lambda item: item[1], reverse=True)[:top_n]
        top_ports = sorted(by_port.items(), key=lambda item: item[1], reverse=True)[:top_n]

        return {
            "window_seconds": self.window_seconds,
            "samples": len(records),
            "received_datagrams": packet_count,
            "parse_errors": parse_errors,
            "top_edges": [
                {"source_ip": src, "target_ip": dst, "octets": octets}
                for (src, dst), octets in top_edges
            ],
            "top_nodes": [{"ip": ip, "octets": octets} for ip, octets in top_nodes],
            "top_ports": [{"port": port, "octets": octets} for port, octets in top_ports],
            "updated_at_unix": int(time.time()),
        }

