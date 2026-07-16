from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from mcp_network_forensics.analysis.triage import detect_findings
from mcp_network_forensics.models.forensics import (
    CaptureManifest,
    EventRecord,
    EvidenceRef,
    FlowRecord,
)


CORPUS = Path(__file__).parent / "corpus" / "detector_cases.json"


def _capture() -> CaptureManifest:
    return CaptureManifest(
        capture_id="cap_corpus",
        file_path="/tmp/corpus.pcap",
        sha256="0" * 64,
        size_bytes=1,
        modified_ns=1,
    )


def _flows(rows: List[Dict[str, Any]]) -> List[FlowRecord]:
    return [
        FlowRecord(
            flow_key=f"TCP|{row['src_ip']}:{1000 + index}->{row['dst_ip']}:{row.get('dst_port', 443)}",
            transport="TCP",
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            src_port=1000 + index,
            dst_port=row.get("dst_port", 443),
            packet_count=1,
            byte_count=row.get("bytes", 60),
            evidence=EvidenceRef(capture_id="cap_corpus", frame_numbers=[row["frame"]]),
        )
        for index, row in enumerate(rows)
    ]


def test_versioned_detector_corpus_covers_all_rules():
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    expected_rules = {
        "network.horizontal_scan.v1",
        "network.periodic_beacon.v1",
        "dns.possible_tunnel.v1",
        "network.outbound_volume.v1",
        "network.internal_service_fanout.v1",
    }
    observed_rules = set()
    for case in corpus["cases"]:
        events = [
            EventRecord(
                event_id=index,
                kind="dns_query",
                src_ip="10.0.0.5",
                dst_ip="10.0.0.53",
                domain=domain,
                value=domain,
                frame_number=index + 1,
            )
            for index, domain in enumerate(case.get("domains", []))
        ]
        findings = detect_findings(
            _capture(),
            _flows(case.get("flows", [])),
            events,
            activity=case.get("activity", []),
        )
        rules = {finding.rule_id for finding in findings}
        assert case["expected_rule"] in rules, case["id"]
        observed_rules.update(rules)
        for finding in findings:
            assert finding.evidence.capture_id == "cap_corpus"
            assert finding.evidence.frame_numbers
            assert finding.evidence.reproduction_filter
    assert expected_rules <= observed_rules


def test_detector_corpus_does_not_flag_benign_single_flow():
    findings = detect_findings(
        _capture(),
        _flows(
            [
                {
                    "src_ip": "10.0.0.9",
                    "dst_ip": "8.8.8.8",
                    "dst_port": 443,
                    "bytes": 1000,
                    "frame": 1,
                }
            ]
        ),
        [],
        activity=[
            {
                "src_ip": "10.0.0.9",
                "dst_ip": "8.8.8.8",
                "dst_port": 443,
                "timestamp": 1,
                "frame_number": 1,
            }
        ],
    )
    assert findings == []
