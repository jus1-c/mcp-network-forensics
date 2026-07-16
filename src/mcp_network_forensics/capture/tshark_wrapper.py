"""Compatibility functions backed by the bounded :mod:`TsharkRunner`."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from ..config import config
from ..core.tshark_runner import get_runner
from ..exceptions import CaptureError, TsharkNotFoundError

logger = logging.getLogger(__name__)


def get_tshark_path() -> str:
    """Return configured tshark path or discover it on PATH."""
    path = config.tshark_path or shutil.which("tshark")
    if path and Path(path).exists():
        return path
    raise TsharkNotFoundError("tshark not found. Please install Wireshark.")


def run_tshark(
    pcap_file: str, args: List[str], timeout: int = 60
) -> Tuple[str, str, int]:
    """Run a bounded command for legacy callers."""
    runner = get_runner()
    command = ["-r", pcap_file, *args]
    result = runner._run(  # noqa: SLF001 - compatibility boundary
        command,
        timeout_seconds=timeout,
        max_output_bytes=config.response_bytes_limit,
        include_read_file=False,
    )
    return result.stdout, result.stderr, result.returncode


def get_packet_count(pcap_file: str) -> int:
    """Get exact count from machine-readable capinfos, with a bounded fallback."""
    capinfos = config.capinfos_path or shutil.which("capinfos")
    if capinfos:
        kwargs = {
            "capture_output": True,
            "text": True,
            "timeout": config.timeout_seconds,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        try:
            result = subprocess.run(
                [capinfos, "-T", "-B", "-N", "-R", "-c", pcap_file], **kwargs
            )
            if result.returncode == 0:
                lines = result.stdout.splitlines()
                if len(lines) >= 2:
                    headers = lines[0].split("\t")
                    values = lines[1].split("\t")
                    for header, value in zip(headers, values):
                        if header.lower().startswith("number of packets"):
                            return int(value.strip().replace(",", ""))
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            logger.debug("capinfos count failed: %s", exc)

    count = 0
    for _ in get_runner().fields(
        pcap_file,
        ["frame.number"],
        packet_limit=None,
        max_output_bytes=config.extraction_bytes_limit,
    ):
        count += 1
    return count


def get_packets_summary(
    pcap_file: str,
    packet_limit: int = 1000,
    display_filter: Optional[str] = None,
    packet_offset: int = 0,
) -> List[Dict]:
    """Return bounded packet summaries, including IPv4 and IPv6 endpoints."""
    if packet_limit <= 0 or packet_offset < 0:
        raise ValueError("packet_limit must be positive and packet_offset non-negative")
    scan_limit = packet_limit + packet_offset if display_filter else packet_limit
    fields = [
        "frame.number",
        "frame.time_epoch",
        "frame.protocols",
        "frame.len",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "_ws.col.info",
    ]
    rows = get_runner().fields(
        pcap_file,
        fields,
        display_filter=display_filter,
        packet_limit=scan_limit,
    )
    summaries = [_summary_from_row(row) for row in _take(rows, scan_limit)]
    return summaries[packet_offset : packet_offset + packet_limit]


def get_protocol_statistics(pcap_file: str, packet_limit: Optional[int] = None) -> Dict:
    """Return protocol hierarchy with root frame totals and child percentages.

    ``io,phs`` contains parent and child rows.  Summing all rows is incorrect,
    so this implementation uses an explicit frame count and reports hierarchy
    rows as a distribution without pretending they are disjoint packets.
    """
    stats_args = ["-q"]
    if packet_limit is not None:
        if packet_limit <= 0:
            raise ValueError("packet_limit must be positive")
        stats_args.extend(["-c", str(packet_limit)])
    stats_args.extend(["-z", "io,phs"])
    stdout, stderr, rc = run_tshark(
        pcap_file, stats_args, timeout=config.timeout_seconds
    )
    if rc != 0:
        raise CaptureError(f"tshark failed: {stderr or 'unknown error'}")

    protocols: List[Dict] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("=") or line.lower().startswith("protocol"):
            continue
        if "frames:" not in line or "bytes:" not in line:
            continue
        parts = line.split()
        try:
            frame_token = next(item for item in parts if item.startswith("frames:"))
            byte_token = next(item for item in parts if item.startswith("bytes:"))
            protocols.append(
                {
                    "protocol": parts[0],
                    "count": int(frame_token.split(":", 1)[1]),
                    "bytes": int(byte_token.split(":", 1)[1]),
                }
            )
        except (StopIteration, ValueError):
            continue

    frame_rows = [item for item in protocols if item["protocol"].lower() == "frame"]
    total_packets = frame_rows[0]["count"] if frame_rows else 0
    total_bytes = frame_rows[0]["bytes"] if frame_rows else 0
    if packet_limit is None and not frame_rows:
        total_packets = get_packet_count(pcap_file)
    for item in protocols:
        item["percentage_of_frames"] = (
            round(item["count"] / total_packets * 100, 2) if total_packets else 0.0
        )

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "protocols": sorted(protocols, key=lambda item: item["count"], reverse=True),
        "complete": packet_limit is None,
        "sampled": packet_limit is not None,
        "packet_limit": packet_limit,
    }


def get_unique_ips(pcap_file: str) -> Tuple[List[str], List[str]]:
    """Extract distinct IPv4 and IPv6 source/destination addresses."""
    fields = ["ip.src", "ip.dst", "ipv6.src", "ipv6.dst"]
    src_ips = set()
    dst_ips = set()
    for row in get_runner().fields(
        pcap_file, fields, max_output_bytes=config.extraction_bytes_limit
    ):
        for key in ("ip.src", "ipv6.src"):
            if row.get(key):
                src_ips.add(str(row[key]))
        for key in ("ip.dst", "ipv6.dst"):
            if row.get(key):
                dst_ips.add(str(row[key]))
    return sorted(src_ips), sorted(dst_ips)


def get_packet_detail(
    pcap_file: str,
    packet_index: int,
    include_layers: bool = True,
) -> Optional[Dict]:
    """Return packet tree information for one frame."""
    if packet_index < 0:
        return None
    packets = get_runner().json_packets(
        pcap_file,
        display_filter=f"frame.number == {packet_index + 1}",
        packet_limit=1,
    )
    if not isinstance(packets, list) or not packets:
        return None
    packet = packets[0]
    if not isinstance(packet, dict):
        return None
    result = _json_packet_to_detail(packet, packet_index)
    if not include_layers:
        result.pop("layers", None)
    return result


def extract_fields(
    pcap_file: str,
    fields: List[str],
    display_filter: Optional[str] = None,
    packet_limit: Optional[int] = None,
    packet_offset: int = 0,
) -> List[Dict[str, Optional[str]]]:
    """Extract fields without shifting empty columns or buffering all output."""
    if packet_limit is not None and packet_limit <= 0:
        return []
    if packet_offset < 0:
        raise ValueError("packet_offset must be non-negative")
    scan_limit = (
        packet_limit + packet_offset
        if packet_limit is not None and display_filter
        else packet_limit
    )
    rows = get_runner().fields(
        pcap_file,
        fields,
        display_filter=display_filter,
        packet_limit=scan_limit,
        max_output_bytes=config.extraction_bytes_limit,
    )
    values = list(_take(rows, scan_limit))
    end = packet_offset + packet_limit if packet_limit is not None else None
    return values[packet_offset:end]


def iter_fields(
    pcap_file: str,
    fields: Sequence[str],
    display_filter: Optional[str] = None,
    packet_limit: Optional[int] = None,
    max_output_bytes: Optional[int] = None,
    cancel_event: object = None,
) -> Iterator[Dict[str, Optional[str]]]:
    """Stream field rows for indexers."""
    rows = get_runner().fields(
        pcap_file,
        fields,
        display_filter=display_filter,
        packet_limit=packet_limit,
        max_output_bytes=max_output_bytes or config.extraction_bytes_limit,
        cancel_event=cancel_event,
    )
    yield from _take(rows, packet_limit)


def extract_payload(
    pcap_file: str,
    packet_index: Optional[int] = None,
    display_filter: Optional[str] = None,
    max_packets: int = 100,
) -> List[Dict]:
    """Extract application payload fields with explicit payload semantics."""
    if max_packets <= 0:
        return []
    effective_filter = display_filter
    if packet_index is not None:
        if packet_index < 0:
            return []
        effective_filter = f"frame.number == {packet_index + 1}"
    fields = [
        "frame.number",
        "frame.protocols",
        "frame.time_epoch",
        "data.data",
        "tcp.payload",
        "udp.payload",
    ]
    rows = get_runner().fields(
        pcap_file,
        fields,
        display_filter=effective_filter,
        packet_limit=max_packets,
        max_output_bytes=config.extraction_bytes_limit,
    )
    results = []
    for row in _take(rows, max_packets):
        results.append(
            {
                "index": _int_or_default(row.get("frame.number"), len(results)) - 1,
                "protocols": row.get("frame.protocols") or "",
                "timestamp": row.get("frame.time_epoch"),
                "payload_hex": row.get("data.data")
                or row.get("tcp.payload")
                or row.get("udp.payload"),
                "payload_kind": (
                    "data.data"
                    if row.get("data.data")
                    else "tcp.payload"
                    if row.get("tcp.payload")
                    else "udp.payload"
                    if row.get("udp.payload")
                    else None
                ),
            }
        )
    return results


def count_matches(pcap_file: str, display_filter: str) -> int:
    """Count filtered frames without retaining the result rows."""
    count = 0
    for _ in get_runner().fields(
        pcap_file,
        ["frame.number"],
        display_filter=display_filter,
        packet_limit=None,
        max_output_bytes=config.extraction_bytes_limit,
    ):
        count += 1
    return count


def capture_health(pcap_file: str) -> Dict[str, object]:
    """Collect bounded expert diagnostics and file-level quality metadata."""
    stdout, stderr, rc = run_tshark(
        pcap_file,
        ["-q", "-z", "expert"],
        timeout=config.timeout_seconds,
    )
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    severity_counts = {"error": 0, "warning": 0, "note": 0, "chat": 0}
    for line in lines:
        lowered = line.lower()
        for severity in severity_counts:
            if severity in lowered:
                severity_counts[severity] += 1
    return {
        "packet_count": get_packet_count(pcap_file),
        "expert_returncode": rc,
        "expert_severity_counts": severity_counts,
        "expert_preview": lines[:100],
        "stderr": stderr[: config.max_stderr_bytes],
        "complete": rc == 0,
    }


def follow_stream(
    pcap_file: str,
    protocol: str,
    stream_id: int,
    output_format: str = "yaml",
    max_bytes: Optional[int] = None,
) -> Dict[str, object]:
    """Follow one reassembled stream and return bounded text plus provenance."""
    protocol = protocol.lower()
    if protocol not in {"tcp", "udp"}:
        raise ValueError("protocol must be tcp or udp")
    if output_format not in {"ascii", "hex", "raw", "yaml"}:
        raise ValueError("output_format must be ascii, hex, raw, or yaml")
    if stream_id < 0:
        raise ValueError("stream_id must be non-negative")
    limit = max_bytes or config.response_bytes_limit
    stdout, stderr, rc = run_tshark(
        pcap_file,
        ["-n", "-q", "-z", f"follow,{protocol},{output_format},{stream_id}"],
        timeout=config.timeout_seconds,
    )
    if rc != 0:
        raise CaptureError(stderr or "stream reconstruction failed")
    encoded = stdout.encode("utf-8", "replace")
    truncated = len(encoded) > limit
    if truncated:
        stdout = encoded[:limit].decode("utf-8", "replace")
    return {
        "protocol": protocol,
        "stream_id": stream_id,
        "output_format": output_format,
        "content": stdout,
        "bytes_returned": len(stdout.encode("utf-8", "replace")),
        "truncated": truncated,
        "warning": "stream output is a tshark follow-stream rendering, not original frame bytes",
    }


def _summary_from_row(row: Dict[str, Optional[str]]) -> Dict:
    protocols = row.get("frame.protocols") or ""
    src_ip = row.get("ip.src") or row.get("ipv6.src")
    dst_ip = row.get("ip.dst") or row.get("ipv6.dst")
    return {
        "index": _int_or_default(row.get("frame.number"), 1) - 1,
        "timestamp": row.get("frame.time_epoch"),
        "protocol": protocols.split(":")[-1] if protocols else "Unknown",
        "protocols": protocols.split(":") if protocols else [],
        "length": _int_or_default(row.get("frame.len"), 0),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": row.get("tcp.srcport") or row.get("udp.srcport"),
        "dst_port": row.get("tcp.dstport") or row.get("udp.dstport"),
        "info": row.get("_ws.col.info"),
    }


def _json_packet_to_detail(packet: Dict, packet_index: int) -> Dict:
    layers = []
    for layer in packet.get("_source", {}).get("layers", {}).items():
        name, fields = layer
        layers.append(
            {
                "layer_name": name,
                "fields": fields if isinstance(fields, dict) else {"value": fields},
            }
        )
    source = packet.get("_source", {}).get("layers", {})
    frame = source.get("frame", {}) if isinstance(source, dict) else {}
    return {
        "index": packet_index,
        "timestamp": _first(frame, "frame.time_epoch"),
        "protocol": _first(frame, "frame.protocols", default="Unknown").split(":")[-1],
        "length": _int_or_default(_first(frame, "frame.len"), 0),
        "src_ip": _first(source.get("ip", {}), "ip.src")
        or _first(source.get("ipv6", {}), "ipv6.src"),
        "dst_ip": _first(source.get("ip", {}), "ip.dst")
        or _first(source.get("ipv6", {}), "ipv6.dst"),
        "src_port": _first(source.get("tcp", {}), "tcp.srcport")
        or _first(source.get("udp", {}), "udp.srcport"),
        "dst_port": _first(source.get("tcp", {}), "tcp.dstport")
        or _first(source.get("udp", {}), "udp.dstport"),
        "layers": layers,
        "raw_hex": None,
    }


def _first(value: object, key: str, default: str = "") -> str:
    if not isinstance(value, dict):
        return default
    item = value.get(key, default)
    if isinstance(item, list):
        return str(item[0]) if item else default
    return str(item) if item is not None else default


def _int_or_default(value: Optional[str], default: int) -> int:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return default


def _take(iterable: Iterable[Dict], limit: Optional[int]) -> Iterator[Dict]:
    for index, item in enumerate(iterable):
        if limit is not None and index >= limit:
            break
        yield item
