from __future__ import annotations

import pytest

from mcp_network_forensics.capture import tshark_wrapper
from mcp_network_forensics.core.tshark_runner import TsharkRunner
from mcp_network_forensics.exceptions import FilterError
from mcp_network_forensics.utils.validators import (
    validate_display_filter,
    validate_packet_limit,
)


def test_fields_preserve_empty_columns(fixture_pcap):
    rows = list(
        TsharkRunner().fields(
            str(fixture_pcap),
            ["frame.number", "ipv6.src", "ip.src", "tcp.srcport"],
        )
    )
    assert rows == [
        {
            "frame.number": "1",
            "ipv6.src": None,
            "ip.src": "192.168.1.1",
            "tcp.srcport": "443",
        }
    ]


def test_valid_display_filter_operators_are_allowed():
    assert validate_display_filter("frame.len > 40 && tcp.port == 443")


def test_zero_limit_is_rejected():
    with pytest.raises(Exception):
        validate_packet_limit(0)


def test_invalid_filter_fails(fixture_pcap):
    with pytest.raises(FilterError):
        TsharkRunner().validate_filter(str(fixture_pcap), "frame.len >")


def test_protocol_stats_do_not_sum_hierarchy(fixture_pcap):
    stats = tshark_wrapper.get_protocol_statistics(str(fixture_pcap))
    assert stats["total_packets"] == 1
    assert stats["total_bytes"] == 52
    assert stats["protocols"][0]["percentage_of_frames"] == 100.0


def test_ipv4_summary_and_details(fixture_pcap):
    summary = tshark_wrapper.get_packets_summary(str(fixture_pcap), 1)[0]
    detail = tshark_wrapper.get_packet_detail(str(fixture_pcap), 0)
    assert summary["src_ip"] == "192.168.1.1"
    assert detail is not None
    assert detail["layers"]
