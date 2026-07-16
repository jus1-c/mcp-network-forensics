from __future__ import annotations

from pathlib import Path

import pytest

from mcp_network_forensics.analysis.triage import detect_findings
from mcp_network_forensics.models.forensics import (
    CaptureManifest,
    EvidenceRef,
    FlowRecord,
)
from mcp_network_forensics.storage.case_store import CaseStore
from mcp_network_forensics.exceptions import CaptureChangedError


def test_open_index_and_query(fixture_pcap, tmp_path: Path):
    store = CaseStore(tmp_path / "case")
    manifest = store.open_capture(str(fixture_pcap))
    assert manifest.packet_count == 1
    indexed = store.index_capture(manifest.capture_id)
    assert indexed.status == "indexed"
    flows, total = store.flows(manifest.capture_id)
    assert total == 1
    assert flows[0].evidence is not None
    assert flows[0].evidence.frame_numbers == [1]


def test_capture_mutation_invalidates_manifest(fixture_pcap, tmp_path: Path):
    store = CaseStore(tmp_path / "case")
    manifest = store.open_capture(str(fixture_pcap))
    fixture_pcap.write_bytes(fixture_pcap.read_bytes() + b"x")
    with pytest.raises(CaptureChangedError):
        store.get_capture(manifest.capture_id)


def test_scan_finding_has_rule_and_evidence():
    capture = CaptureManifest(
        capture_id="cap_test",
        file_path="/tmp/test.pcap",
        sha256="0" * 64,
        size_bytes=1,
        modified_ns=1,
    )
    flows = [
        FlowRecord(
            flow_key=f"TCP|10.0.0.1:{1000 + i}->10.0.0.{i + 2}:80",
            transport="TCP",
            src_ip="10.0.0.1",
            dst_ip=f"10.0.0.{i + 2}",
            src_port=1000 + i,
            dst_port=80,
            packet_count=1,
            byte_count=60,
            evidence=EvidenceRef(capture_id="cap_test", frame_numbers=[i + 1]),
        )
        for i in range(10)
    ]
    findings = detect_findings(capture, flows, [])
    assert findings
    assert findings[0].rule_id == "network.horizontal_scan.v1"
    assert findings[0].evidence.capture_id == "cap_test"
