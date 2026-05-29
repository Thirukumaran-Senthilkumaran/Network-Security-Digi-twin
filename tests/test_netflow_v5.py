"""Unit tests for NetFlow v5 parser/summary."""

import struct

from collector.netflow_v5 import NetFlowV5Collector


def _ip_u32(a: int, b: int, c: int, d: int) -> int:
    return (a << 24) + (b << 16) + (c << 8) + d


def test_netflow_v5_process_and_summary():
    collector = NetFlowV5Collector(window_seconds=300)

    header = struct.pack("!HHIIIIBBH", 5, 1, 1, 1000, 2000, 0, 0, 0, 0)
    # src, dst, nexthop, input, output, dPkts, dOctets, first, last,
    # srcport, dstport, pad1, tcp_flags, prot, tos, src_as, dst_as, src_mask, dst_mask, pad2
    record = struct.pack(
        "!IIIHHIIIIHHxBBBHHBBH",
        _ip_u32(10, 10, 20, 30),
        _ip_u32(10, 10, 20, 40),
        0,
        0,
        0,
        10,
        5000,
        100,
        200,
        12345,
        443,
        0,
        6,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    collector._process_datagram(header + record)
    summary = collector.summary(top_n=5)

    assert summary["samples"] == 1
    assert summary["received_datagrams"] == 1
    assert summary["parse_errors"] == 0
    assert summary["top_edges"][0]["source_ip"] == "10.10.20.30"
    assert summary["top_edges"][0]["target_ip"] == "10.10.20.40"
    assert summary["top_edges"][0]["octets"] == 5000

