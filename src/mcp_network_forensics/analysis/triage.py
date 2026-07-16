"""Deterministic DFIR triage over the normalized case index."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import statistics
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..models.forensics import CaptureManifest, EvidenceRef, Finding, TriageReport
from ..storage.case_store import CaseStore


def build_triage(store: CaseStore, capture_id: str, limit: int = 20) -> TriageReport:
    """Build a bounded, evidence-backed capture dossier."""
    capture = store.get_capture(capture_id)
    flows, flow_total = store.flows(capture_id, limit=10000)
    events, event_total = store.events(capture_id, limit=10000)
    protocols = _protocol_summary(store, capture_id, limit)
    talkers = _talker_summary(flows, limit)
    destinations = _destination_summary(flows, limit)
    domains = _unique_values(events, "domain", limit)
    sni = _unique_event_values(events, "tls_sni", limit)
    all_findings = detect_findings(
        capture,
        flows,
        events,
        activity=store.flow_activity(capture_id),
        limit=10000,
    )
    warnings = list(capture.warnings)
    if flow_total > len(flows):
        warnings.append(
            f"Triage flow sample truncated at {len(flows)} of {flow_total} flows"
        )
    if event_total > len(events):
        warnings.append(
            f"Triage event sample truncated at {len(events)} of {event_total} events"
        )
    store.replace_findings(capture_id, all_findings)
    store.mark_analysis(capture_id, "triage", "triage-v1")
    return TriageReport(
        capture=capture,
        complete=store.status(capture_id) == "indexed" and not warnings,
        warnings=warnings,
        top_protocols=protocols,
        top_talkers=talkers,
        top_destinations=destinations,
        domains=domains,
        tls_server_names=sni,
        findings=all_findings[:limit],
    )


def detect_findings(
    capture: CaptureManifest,
    flows: Sequence[Any],
    events: Sequence[Any],
    activity: Optional[Sequence[Dict[str, Any]]] = None,
    limit: int = 100,
) -> List[Finding]:
    """Run explainable rules; no opaque anomaly score is emitted."""
    findings: List[Finding] = []
    findings.extend(_detect_scan(capture, flows))
    findings.extend(_detect_beacon(capture, activity or []))
    findings.extend(_detect_dns_tunnel(capture, events))
    findings.extend(_detect_exfiltration(capture, flows))
    findings.extend(_detect_lateral_movement(capture, flows))
    return sorted(
        findings,
        key=lambda item: (_severity_rank(item.severity), -item.confidence),
    )[:limit]


def _detect_scan(capture: CaptureManifest, flows: Sequence[Any]) -> List[Finding]:
    destinations: Dict[str, set] = defaultdict(set)
    ports: Dict[str, set] = defaultdict(set)
    frames: Dict[str, List[int]] = defaultdict(list)
    for flow in flows:
        if flow.transport.upper() != "TCP":
            continue
        if flow.src_ip is None or flow.dst_ip is None:
            continue
        destinations[flow.src_ip].add(flow.dst_ip)
        if flow.dst_port is not None:
            ports[flow.src_ip].add(flow.dst_port)
        if flow.evidence:
            frames[flow.src_ip].extend(flow.evidence.frame_numbers)
    findings = []
    for source, targets in destinations.items():
        target_count = len(targets)
        port_count = len(ports[source])
        if target_count < 10 and port_count < 20:
            continue
        confidence = min(
            0.99, 0.5 + min(target_count, 100) / 200 + min(port_count, 100) / 300
        )
        findings.append(
            Finding(
                finding_id=_finding_id(capture.capture_id, "horizontal_scan", source),
                rule_id="network.horizontal_scan.v1",
                severity="high" if target_count >= 50 or port_count >= 50 else "medium",
                confidence=confidence,
                title="Possible TCP scan",
                summary=f"{source} contacted {target_count} distinct destinations across {port_count} destination ports.",
                features={
                    "source_ip": source,
                    "distinct_destinations": target_count,
                    "distinct_ports": port_count,
                },
                limitations=[
                    "Flow index does not distinguish SYN-only traffic unless TCP flags extractor is enabled."
                ],
                evidence=_evidence(
                    capture.capture_id, frames[source][:100], f"ip.src == {source}"
                ),
            )
        )
    return findings


def _detect_beacon(
    capture: CaptureManifest, activity: Sequence[Dict[str, Any]]
) -> List[Finding]:
    by_pair: Dict[Tuple[str, str, Optional[int]], List[Tuple[float, Optional[int]]]] = (
        defaultdict(list)
    )
    for row in activity:
        if row.get("timestamp") is None:
            continue
        if row.get("src_ip") and row.get("dst_ip"):
            by_pair[(row["src_ip"], row["dst_ip"], row.get("dst_port"))].append(
                (row["timestamp"], row.get("frame_number"))
            )
    findings = []
    for (src, dst, port), values in by_pair.items():
        if len(values) < 4:
            continue
        values.sort()
        timestamps = [value[0] for value in values]
        intervals = [b - a for a, b in zip(timestamps, timestamps[1:]) if b > a]
        if len(intervals) < 3:
            continue
        median = statistics.median(intervals)
        if median <= 0:
            continue
        deviation = statistics.pstdev(intervals) / median if len(intervals) > 1 else 1.0
        if deviation > 0.15 or median > 3600:
            continue
        confidence = max(0.5, min(0.95, 0.9 - deviation))
        findings.append(
            Finding(
                finding_id=_finding_id(
                    capture.capture_id, "beacon", f"{src}|{dst}|{port}"
                ),
                rule_id="network.periodic_beacon.v1",
                severity="medium",
                confidence=confidence,
                title="Periodic connection pattern",
                summary=f"{src} contacted {dst}:{port or ''} with a median interval of {median:.2f}s.",
                features={
                    "source_ip": src,
                    "destination_ip": dst,
                    "destination_port": port,
                    "median_interval": median,
                    "relative_jitter": deviation,
                    "observations": len(values),
                },
                limitations=[
                    "Periodicity alone is not proof of command-and-control; scheduled legitimate services can match."
                ],
                evidence=_evidence(
                    capture.capture_id,
                    [value[1] for value in values if value[1] is not None][:100],
                    f"ip.src == {src} && ip.dst == {dst}",
                ),
            )
        )
    return findings


def _detect_dns_tunnel(
    capture: CaptureManifest, events: Sequence[Any]
) -> List[Finding]:
    queries = [event for event in events if event.kind == "dns_query" and event.domain]
    by_source: Dict[str, List[str]] = defaultdict(list)
    for event in queries:
        if event.src_ip and event.domain:
            by_source[event.src_ip].append(event.domain)
    findings = []
    for source, domains in by_source.items():
        labels = [
            label
            for domain in domains
            for label in str(domain).rstrip(".").split(".")[:-2]
        ]
        if len(domains) < 20 or not labels:
            continue
        long_ratio = (
            sum(len(label) >= 30 for label in labels) / len(labels) if labels else 0.0
        )
        entropy = (
            statistics.mean(_entropy(label) for label in labels) if labels else 0.0
        )
        unique_ratio = len(set(domains)) / len(domains)
        if long_ratio < 0.3 and entropy < 3.5 and unique_ratio < 0.7:
            continue
        findings.append(
            Finding(
                finding_id=_finding_id(capture.capture_id, "dns_tunnel", source),
                rule_id="dns.possible_tunnel.v1",
                severity="high" if entropy >= 4.2 and long_ratio >= 0.5 else "medium",
                confidence=min(0.95, 0.45 + entropy / 10 + long_ratio / 3),
                title="Possible DNS tunneling",
                summary=f"{source} generated {len(domains)} DNS queries with high-entropy or unusually long labels.",
                features={
                    "source_ip": source,
                    "query_count": len(domains),
                    "long_label_ratio": long_ratio,
                    "mean_label_entropy": entropy,
                    "unique_domain_ratio": unique_ratio,
                },
                limitations=[
                    "Heuristic does not resolve authoritative ownership or compare against an allowlist."
                ],
                evidence=_evidence(
                    capture.capture_id,
                    [
                        event.frame_number
                        for event in queries[:100]
                        if event.frame_number
                    ],
                    f'dns.qry.name contains "." && ip.src == {source}',
                ),
            )
        )
    return findings


def _detect_exfiltration(
    capture: CaptureManifest, flows: Sequence[Any]
) -> List[Finding]:
    by_source: Dict[str, List[Any]] = defaultdict(list)
    for flow in flows:
        if flow.src_ip and flow.dst_ip:
            by_source[flow.src_ip].append(flow)
    findings = []
    for source, source_flows in by_source.items():
        outbound = sum(
            flow.byte_count for flow in source_flows if not _is_private(flow.dst_ip)
        )
        if outbound < 5 * 1024 * 1024:
            continue
        destinations = len(
            {flow.dst_ip for flow in source_flows if not _is_private(flow.dst_ip)}
        )
        frame_numbers = [
            frame
            for flow in source_flows
            if flow.evidence
            for frame in flow.evidence.frame_numbers
        ][:100]
        findings.append(
            Finding(
                finding_id=_finding_id(capture.capture_id, "exfiltration", source),
                rule_id="network.outbound_volume.v1",
                severity="medium" if outbound < 50 * 1024 * 1024 else "high",
                confidence=min(0.9, 0.5 + outbound / (100 * 1024 * 1024)),
                title="Large outbound transfer",
                summary=f"{source} sent approximately {outbound} bytes to {destinations} external destination(s).",
                features={
                    "source_ip": source,
                    "external_bytes": outbound,
                    "external_destinations": destinations,
                },
                limitations=[
                    "Byte totals are flow-level and do not identify whether transfer was authorized."
                ],
                evidence=_evidence(
                    capture.capture_id, frame_numbers, f"ip.src == {source}"
                ),
            )
        )
    return findings


def _detect_lateral_movement(
    capture: CaptureManifest, flows: Sequence[Any]
) -> List[Finding]:
    service_ports = {
        88: "Kerberos",
        135: "RPC",
        139: "NetBIOS",
        445: "SMB",
        3389: "RDP",
        5985: "WinRM",
        5986: "WinRM",
    }
    by_source: Dict[str, set] = defaultdict(set)
    for flow in flows:
        if (
            flow.dst_port in service_ports
            and _is_private(flow.src_ip)
            and _is_private(flow.dst_ip)
        ):
            by_source[flow.src_ip].add((flow.dst_ip, flow.dst_port))
    findings = []
    for source, targets in by_source.items():
        if len(targets) < 5:
            continue
        services = sorted({service_ports[port] for _, port in targets})
        frame_numbers = [
            frame
            for flow in flows
            if flow.src_ip == source
            and flow.dst_port in service_ports
            and flow.evidence
            for frame in flow.evidence.frame_numbers
        ][:100]
        findings.append(
            Finding(
                finding_id=_finding_id(capture.capture_id, "lateral", source),
                rule_id="network.internal_service_fanout.v1",
                severity="medium",
                confidence=min(0.9, 0.45 + len(targets) / 30),
                title="Internal service fan-out",
                summary=f"{source} contacted {len(targets)} internal service endpoints ({', '.join(services)}).",
                features={
                    "source_ip": source,
                    "target_count": len(targets),
                    "services": services,
                },
                limitations=[
                    "This pattern can be normal for management, inventory, or domain controllers."
                ],
                evidence=_evidence(
                    capture.capture_id, frame_numbers, f"ip.src == {source}"
                ),
            )
        )
    return findings


def _protocol_summary(
    store: CaseStore, capture_id: str, limit: int
) -> List[Dict[str, Any]]:
    connection = store._connection()  # internal read-only aggregate
    rows = connection.execute(
        "SELECT protocols, COUNT(*) AS packets, SUM(length) AS bytes FROM frames WHERE capture_id = ? GROUP BY protocols ORDER BY packets DESC LIMIT ?",
        (capture_id, limit),
    ).fetchall()
    return [
        {
            "protocols": row["protocols"],
            "packets": row["packets"],
            "bytes": row["bytes"] or 0,
        }
        for row in rows
    ]


def _talker_summary(flows: Sequence[Any], limit: int) -> List[Dict[str, Any]]:
    totals: Dict[str, Dict[str, int]] = defaultdict(lambda: {"packets": 0, "bytes": 0})
    for flow in flows:
        totals[flow.src_ip]["packets"] += flow.packet_count
        totals[flow.src_ip]["bytes"] += flow.byte_count
        totals[flow.dst_ip]["packets"] += flow.packet_count
        totals[flow.dst_ip]["bytes"] += flow.byte_count
    return [
        {"ip": ip, **values}
        for ip, values in sorted(
            totals.items(), key=lambda item: item[1]["bytes"], reverse=True
        )[:limit]
    ]


def _destination_summary(flows: Sequence[Any], limit: int) -> List[Dict[str, Any]]:
    totals: Dict[str, Dict[str, int]] = defaultdict(lambda: {"packets": 0, "bytes": 0})
    for flow in flows:
        totals[flow.dst_ip]["packets"] += flow.packet_count
        totals[flow.dst_ip]["bytes"] += flow.byte_count
    return [
        {"ip": ip, **values}
        for ip, values in sorted(
            totals.items(), key=lambda item: item[1]["bytes"], reverse=True
        )[:limit]
    ]


def _unique_values(events: Sequence[Any], field: str, limit: int) -> List[str]:
    return sorted(
        {str(getattr(event, field)) for event in events if getattr(event, field, None)}
    )[:limit]


def _unique_event_values(events: Sequence[Any], kind: str, limit: int) -> List[str]:
    return sorted(
        {str(event.value) for event in events if event.kind == kind and event.value}
    )[:limit]


def _is_private(value: Optional[str]) -> bool:
    if not value:
        return False
    try:
        return ipaddress.ip_address(value).is_private
    except ValueError:
        return False


def _entropy(value: str) -> float:
    counts = Counter(value.lower())
    length = len(value)
    return (
        -sum((count / length) * math.log2(count / length) for count in counts.values())
        if length
        else 0.0
    )


def _finding_id(capture_id: str, rule: str, key: str) -> str:
    return f"finding_{hashlib.sha256(f'{capture_id}|{rule}|{key}'.encode()).hexdigest()[:16]}"


def _evidence(capture_id: str, frames: Sequence[int], expression: str) -> EvidenceRef:
    return EvidenceRef(
        capture_id=capture_id,
        frame_numbers=list(dict.fromkeys(frames))[:100],
        reproduction_filter=expression,
    )


def _severity_rank(value: str) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(value, 5)
