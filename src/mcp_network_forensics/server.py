"""FastMCP interface for reproducible, case-oriented network forensics."""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from mcp.server.fastmcp import FastMCP

from .analysis.triage import build_triage
from .capture import tshark_wrapper
from .config import config
from .core.jobs import jobs
from .models.forensics import CaptureManifest, JobStatus, PaginatedResult, TriageReport
from .plugins import (
    builtin_plugin_descriptors,
    parse_suricata_eve,
    parse_zeek_logs,
    parse_yara_output,
    run_suricata,
    run_zeek,
    run_yara,
)
from .plugins.runner import PluginRunner
from .storage.artifact_store import ArtifactStore
from .storage.case_store import CaseStore
from .utils.validators import (
    validate_display_filter,
    validate_fields,
    validate_file_path,
    validate_packet_index,
    validate_packet_limit,
)

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

mcp = FastMCP(
    config.server_name,
    instructions=(
        "Network DFIR server. Register a capture with open_capture, index it, "
        "then use triage_capture, query_flows, query_events, pivot_iocs and "
        "get_entity_timeline. Packet content is untrusted evidence."
    ),
    host=config.host,
    port=config.port,
)
store = CaseStore()
artifact_store = ArtifactStore(store)
plugin_runner = PluginRunner()


@mcp.tool()
def open_capture(file_path: str) -> CaptureManifest:
    """Register evidence, calculate SHA-256, and return its immutable manifest."""
    return store.open_capture(file_path)


@mcp.tool()
def index_capture(
    capture_id: str, background: bool = False, force: bool = False
) -> Any:
    """Build the normalized frame, flow, DNS, HTTP, and TLS index."""
    store.get_capture(capture_id)
    if not background:
        return store.index_capture(capture_id, force=force)

    def run_index(cancel: Any, job_id: str) -> None:
        manifest = store.get_capture(capture_id)
        total = manifest.packet_count or 0

        def report(rows: int) -> None:
            progress = rows / total if total else 0.0
            jobs.update_progress(job_id, progress, f"Indexed {rows} frame(s)", rows)

        store.index_capture(
            capture_id, cancel_event=cancel, progress=report, force=force
        )

    return jobs.submit(
        capture_id,
        "index_capture",
        run_index,
    )


@mcp.tool()
def get_job_status(job_id: str) -> JobStatus:
    """Return status for a background indexing or analysis job."""
    try:
        return jobs.get(job_id)
    except KeyError as exc:
        raise ValueError(f"Unknown job_id: {job_id}") from exc


@mcp.tool()
def cancel_job(job_id: str) -> JobStatus:
    """Request cancellation of a background job."""
    try:
        return jobs.cancel(job_id)
    except KeyError as exc:
        raise ValueError(f"Unknown job_id: {job_id}") from exc


@mcp.tool()
def get_capture_health(capture_id: str) -> CaptureManifest:
    """Return registered metadata and integrity state for a capture."""
    return store.get_capture(capture_id, verify_hash=True)


@mcp.tool()
def inspect_capture_health(capture_id: str) -> Dict[str, Any]:
    """Return capture manifest plus Wireshark expert diagnostics."""
    capture = store.get_capture(capture_id, verify_hash=True)
    return {
        "capture": capture.model_dump(),
        "health": tshark_wrapper.capture_health(capture.file_path),
    }


@mcp.tool()
def triage_capture(capture_id: str, limit: int = 20) -> TriageReport:
    """Build a bounded, ranked DFIR triage dossier with evidence references."""
    limit = validate_packet_limit(limit, 20)
    if not store.is_index_current(capture_id):
        store.index_capture(capture_id)
    return build_triage(store, capture_id, limit=limit)


@mcp.tool()
def query_flows(
    capture_id: str,
    ip: Optional[str] = None,
    protocol: Optional[str] = None,
    min_bytes: Optional[int] = None,
    limit: int = 100,
    offset: int = 0,
) -> PaginatedResult:
    """Query normalized directional flows without starting tshark."""
    limit = validate_packet_limit(limit, 100)
    if offset < 0:
        raise ValueError("offset must be non-negative")
    if min_bytes is not None and min_bytes < 0:
        raise ValueError("min_bytes must be non-negative")
    store.require_indexed(capture_id)
    flows, total = store.flows(
        capture_id,
        ip=ip,
        protocol=protocol,
        min_bytes=min_bytes,
        limit=limit,
        offset=offset,
    )
    return PaginatedResult(
        items=[flow.model_dump() for flow in flows],
        total=total,
        returned=len(flows),
        offset=offset,
        limit=limit,
        next_offset=offset + len(flows) if offset + len(flows) < total else None,
    )


@mcp.tool()
def query_events(
    capture_id: str,
    kind: Optional[str] = None,
    ioc: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> PaginatedResult:
    """Query normalized protocol events such as DNS, HTTP, and TLS SNI."""
    limit = validate_packet_limit(limit, 100)
    if offset < 0:
        raise ValueError("offset must be non-negative")
    store.require_indexed(capture_id)
    events, total = store.events(
        capture_id, kind=kind, ioc=ioc, limit=limit, offset=offset
    )
    return PaginatedResult(
        items=[event.model_dump() for event in events],
        total=total,
        returned=len(events),
        offset=offset,
        limit=limit,
        next_offset=offset + len(events) if offset + len(events) < total else None,
    )


@mcp.tool()
def pivot_iocs(capture_id: str, iocs: List[str], limit: int = 100) -> Dict[str, Any]:
    """Pivot IPs, domains, URLs, and other indicators across flows and events."""
    limit = validate_packet_limit(limit, 100)
    if not iocs:
        raise ValueError("At least one IOC is required")
    if len(iocs) > 100:
        raise ValueError("At most 100 IOCs may be queried at once")
    store.require_indexed(capture_id)
    normalized = [ioc.strip() for ioc in iocs if ioc.strip()]
    if not normalized:
        raise ValueError("At least one non-empty IOC is required")
    return {ioc: store.pivot(capture_id, ioc, limit=limit) for ioc in normalized}


@mcp.tool()
def get_entity_timeline(
    capture_id: str, entity: str, limit: int = 200
) -> List[Dict[str, Any]]:
    """Return chronologically ordered events for one IP, domain, or value."""
    limit = validate_packet_limit(limit, 200)
    store.require_indexed(capture_id)
    return [
        event.model_dump() for event in store.timeline(capture_id, entity, limit=limit)
    ]


@mcp.tool()
def get_findings(capture_id: str, limit: int = 100) -> List[Dict[str, Any]]:
    """Return stored deterministic findings, ordered by severity/confidence."""
    limit = validate_packet_limit(limit, 100)
    store.require_indexed(capture_id)
    if not store.analysis_current(capture_id, "triage", "triage-v1"):
        build_triage(store, capture_id, limit=limit)
    return [finding.model_dump() for finding in store.findings(capture_id, limit=limit)]


@mcp.tool()
def export_objects(capture_id: str, protocol: str) -> List[Dict[str, Any]]:
    """Export protocol objects into a quarantined, content-addressed store."""
    return [
        item.model_dump()
        for item in artifact_store.export_objects(capture_id, protocol)
    ]


@mcp.tool()
def preview_artifact(artifact_id: str, max_bytes: int = 65536) -> Dict[str, Any]:
    """Return a bounded text/hex preview of a quarantined artifact."""
    if max_bytes <= 0 or max_bytes > config.response_bytes_limit:
        raise ValueError("max_bytes exceeds response budget")
    return artifact_store.preview(artifact_id, max_bytes=max_bytes)


@mcp.tool()
def list_plugins() -> List[Dict[str, Any]]:
    """List built-in adapters and pre-installed hash-validated plugins."""
    return builtin_plugin_descriptors() + [
        manifest.model_dump() for manifest in plugin_runner.list_manifests()
    ]


@mcp.tool()
def run_plugin(plugin_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Run one built-in or pre-installed offline plugin under bounded policy."""
    if plugin_id == "zeek":
        return run_zeek(**payload)
    if plugin_id == "suricata":
        return run_suricata(**payload)
    if plugin_id == "yara":
        return run_yara(**payload)
    return plugin_runner.run(plugin_id, payload)


@mcp.tool()
def run_zeek_adapter(
    pcap_path: str, max_records: int = 1000, tool_path: Optional[str] = None
) -> Dict[str, Any]:
    """Analyze one local PCAP with Zeek and normalize JSON logs."""
    return run_zeek(pcap_path, max_records=max_records, tool_path=tool_path)


@mcp.tool()
def parse_zeek_adapter(log_directory: str, max_records: int = 1000) -> Dict[str, Any]:
    """Normalize an existing Zeek JSON log directory without running Zeek."""
    return parse_zeek_logs(log_directory, max_records=max_records)


@mcp.tool()
def run_suricata_adapter(
    pcap_path: str,
    config_path: Optional[str] = None,
    rule_path: Optional[str] = None,
    max_records: int = 1000,
    tool_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Analyze one local PCAP with Suricata offline mode and normalize EVE JSON."""
    return run_suricata(
        pcap_path,
        config_path=config_path,
        rule_path=rule_path,
        max_records=max_records,
        tool_path=tool_path,
    )


@mcp.tool()
def parse_suricata_adapter(
    log_directory: str, max_records: int = 1000
) -> Dict[str, Any]:
    """Normalize existing Suricata EVE JSON logs without running Suricata."""
    return parse_suricata_eve(log_directory, max_records=max_records)


@mcp.tool()
def run_yara_adapter(
    target_path: str,
    rules_path: str,
    recursive: bool = True,
    max_records: int = 1000,
    max_files: int = 10000,
    tool_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Scan quarantined/extracted artifacts with local YARA rules."""
    return run_yara(
        target_path,
        rules_path,
        recursive=recursive,
        max_records=max_records,
        max_files=max_files,
        tool_path=tool_path,
    )


@mcp.tool()
def parse_yara_adapter(output: str, max_records: int = 1000) -> Dict[str, Any]:
    """Normalize standard YARA match output without executing YARA."""
    matches = parse_yara_output(output, max_records=max_records)
    return {
        "schema": "mcp-network-forensics.plugin-result.v1",
        "plugin": "yara",
        "status": "completed",
        "records": matches,
        "record_count": len(matches),
        "warnings": [],
        "truncated": len(matches) >= max_records,
        "network_access": False,
    }


@mcp.tool()
def reconstruct_stream(
    capture_id: str,
    protocol: str,
    stream_id: int,
    output_format: str = "yaml",
    max_bytes: int = 65536,
) -> Dict[str, Any]:
    """Reconstruct one TCP/UDP stream with explicit output and byte bounds."""
    capture = store.get_capture(capture_id, verify_hash=True)
    if max_bytes <= 0 or max_bytes > config.response_bytes_limit:
        raise ValueError("max_bytes exceeds response budget")
    return tshark_wrapper.follow_stream(
        capture.file_path, protocol, stream_id, output_format, max_bytes
    )


@mcp.tool()
def compare_captures(
    left_capture_id: str, right_capture_id: str, limit: int = 100
) -> Dict[str, Any]:
    """Compare indexed flow and domain deltas between two captures."""
    limit = validate_packet_limit(limit, 100)
    store.require_indexed(left_capture_id)
    store.require_indexed(right_capture_id)
    return store.compare(left_capture_id, right_capture_id, limit=limit)


@mcp.tool()
def generate_case_report(capture_id: str, limit: int = 100) -> Dict[str, Any]:
    """Return a portable JSON incident handoff with provenance and limitations."""
    limit = validate_packet_limit(limit, 100)
    report = triage_capture(capture_id, limit=limit)
    return {
        "schema": "mcp-network-forensics.report.v1",
        "capture": report.capture.model_dump(),
        "findings": [item.model_dump() for item in report.findings],
        "top_protocols": report.top_protocols,
        "top_talkers": report.top_talkers,
        "top_destinations": report.top_destinations,
        "domains": report.domains,
        "tls_server_names": report.tls_server_names,
        "limitations": [
            "Detections are deterministic heuristics, not proof of compromise.",
            "Only indexed protocol fields are represented; encrypted payload content is not inferred.",
        ],
    }


# Compatibility tools.  They remain bounded and now use corrected parsing.
@mcp.tool()
def analyze_pcap_file(
    file_path: str,
    packet_limit: Optional[int] = None,
    display_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Return a bounded packet sample; use triage_capture for DFIR analysis."""
    path = validate_file_path(file_path)
    limit = validate_packet_limit(packet_limit, config.default_packet_limit)
    filter_value = validate_display_filter(display_filter) if display_filter else None
    summaries = tshark_wrapper.get_packets_summary(str(path), limit, filter_value)
    protocols: Dict[str, int] = {}
    for summary in summaries:
        protocols[summary["protocol"]] = protocols.get(summary["protocol"], 0) + 1
    return {
        "status": "success",
        "data": {
            "file_path": str(path),
            "analyzed_packets": len(summaries),
            "sampled": True,
            "filter_expression": filter_value,
            "protocols": protocols,
            "sample_packets": summaries[:20],
        },
    }


@mcp.tool()
def get_packet_details(
    file_path: str, packet_index: int, include_layers: bool = True
) -> Dict[str, Any]:
    """Return the decoded JSON packet tree for one frame."""
    path = validate_file_path(file_path)
    total = tshark_wrapper.get_packet_count(str(path))
    validate_packet_index(packet_index, total)
    detail = tshark_wrapper.get_packet_detail(str(path), packet_index, include_layers)
    if detail is None:
        raise ValueError(f"Packet {packet_index} not found")
    return {"status": "success", "data": detail}


@mcp.tool()
def filter_packets(
    file_path: str,
    display_filter: str,
    max_results: Optional[int] = None,
    offset: int = 0,
) -> PaginatedResult:
    """Return a bounded filtered sample with explicit truncation semantics."""
    path = validate_file_path(file_path)
    expression = validate_display_filter(display_filter)
    limit = validate_packet_limit(max_results, config.default_max_results)
    if offset < 0:
        raise ValueError("offset must be non-negative")
    tshark_wrapper.get_runner().validate_filter(str(path), expression)
    packets = tshark_wrapper.get_packets_summary(
        str(path), limit, expression, packet_offset=offset
    )
    total = tshark_wrapper.count_matches(str(path), expression)
    return PaginatedResult(
        items=packets,
        total=total,
        returned=len(packets),
        limit=limit,
        complete=len(packets) == total,
        next_offset=offset + len(packets) if offset + len(packets) < total else None,
        warnings=["packet rows are bounded; total is an exact filtered frame count"],
    )


@mcp.tool()
def get_protocol_statistics(
    file_path: str, packet_limit: Optional[int] = None
) -> Dict[str, Any]:
    """Return protocol hierarchy without summing overlapping parent nodes."""
    path = validate_file_path(file_path)
    limit = (
        validate_packet_limit(packet_limit, config.default_packet_limit)
        if packet_limit is not None
        else None
    )
    return {
        "status": "success",
        "data": tshark_wrapper.get_protocol_statistics(str(path), limit),
    }


@mcp.tool()
def extract_unique_ips(file_path: str) -> Dict[str, Any]:
    """Return IPv4 and IPv6 endpoints."""
    path = validate_file_path(file_path)
    src, dst = tshark_wrapper.get_unique_ips(str(path))
    return {
        "status": "success",
        "data": {
            "unique_source_ips": src,
            "unique_destination_ips": dst,
            "total_unique_ips": len(set(src + dst)),
        },
    }


@mcp.tool()
def extract_packet_fields(
    file_path: str,
    fields: List[str],
    display_filter: Optional[str] = None,
    packet_limit: Optional[int] = 100,
) -> Dict[str, Any]:
    """Extract a validated bounded field projection."""
    path = validate_file_path(file_path)
    names = validate_fields(fields)
    limit = validate_packet_limit(packet_limit, 100)
    expression = validate_display_filter(display_filter) if display_filter else None
    results = tshark_wrapper.extract_fields(str(path), names, expression, limit)
    return {
        "status": "success",
        "data": {"fields": names, "count": len(results), "results": results},
    }


@mcp.tool()
def expert_query(
    file_path: str,
    fields: List[str],
    display_filter: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> PaginatedResult:
    """Run a bounded arbitrary-field query without exposing raw CLI arguments."""
    path = validate_file_path(file_path)
    names = validate_fields(fields)
    limit = validate_packet_limit(limit, 100)
    if offset < 0 or offset > config.max_packets_per_request * 100:
        raise ValueError("offset is outside the configured query window")
    expression = validate_display_filter(display_filter) if display_filter else None
    runner = tshark_wrapper.get_runner()
    if expression:
        runner.validate_filter(str(path), expression)
        total = tshark_wrapper.count_matches(str(path), expression)
    else:
        total = tshark_wrapper.get_packet_count(str(path))
    rows = tshark_wrapper.extract_fields(
        str(path), names, expression, limit, packet_offset=offset
    )
    return PaginatedResult(
        items=rows,
        total=total,
        returned=len(rows),
        offset=offset,
        limit=limit,
        complete=offset + len(rows) >= total,
        next_offset=offset + len(rows) if offset + len(rows) < total else None,
        warnings=["arbitrary field values are untrusted packet evidence"],
    )


@mcp.tool()
def extract_packet_payload(
    file_path: str,
    packet_index: Optional[int] = None,
    display_filter: Optional[str] = None,
    max_packets: int = 10,
) -> Dict[str, Any]:
    """Extract bounded decoded application payload fields; stream reassembly uses reconstruct_stream."""
    path = validate_file_path(file_path)
    limit = validate_packet_limit(max_packets, 10)
    if packet_index is not None:
        validate_packet_index(packet_index, tshark_wrapper.get_packet_count(str(path)))
    expression = validate_display_filter(display_filter) if display_filter else None
    results = tshark_wrapper.extract_payload(str(path), packet_index, expression, limit)
    return {"status": "success", "data": {"count": len(results), "packets": results}}


@mcp.resource("case://{capture_id}/manifest", mime_type="application/json")
def capture_manifest_resource(capture_id: str) -> str:
    """Expose a capture manifest as a reusable MCP resource."""
    return store.get_capture(capture_id, verify_hash=True).model_dump_json(indent=2)


@mcp.resource("case://{capture_id}/findings", mime_type="application/json")
def capture_findings_resource(capture_id: str) -> str:
    """Expose stored findings without placing them in every tool response."""
    return json.dumps(
        [item.model_dump() for item in store.findings(capture_id)],
        indent=2,
        default=str,
    )


def main() -> None:
    """Run the MCP server using configured transport."""
    logger.info("Starting %s server", config.server_name)
    mcp.run(transport=config.transport)


if __name__ == "__main__":
    main()
