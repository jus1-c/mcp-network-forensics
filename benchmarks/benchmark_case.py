#!/usr/bin/env python3
"""Benchmark cold capture indexing and warm SQLite queries.

Example:
    python benchmarks/benchmark_case.py /evidence/large.pcapng \
        --case-root /tmp/network-forensics-bench --queries 5 \
        --json-out /tmp/network-forensics-bench.json

The benchmark deliberately uses the public ``CaseStore`` API.  It therefore
measures the same indexing and warm-query paths used by MCP tools, rather than
an unrelated synthetic loop.  Use a fresh ``--case-root`` for a cold-index
measurement; use ``--force`` when reusing an existing case root.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mcp_network_forensics.config import config  # noqa: E402
from mcp_network_forensics.storage.case_store import CaseStore  # noqa: E402


SCHEMA = "mcp-network-forensics.benchmark.v1"


def run_benchmark(
    pcap_path: str,
    *,
    case_root: Optional[Path] = None,
    queries: int = 5,
    force: bool = False,
    max_rss_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Run benchmark and return JSON-serializable measurements."""
    if queries <= 0:
        raise ValueError("queries must be positive")
    if max_rss_bytes is not None and max_rss_bytes <= 0:
        raise ValueError("max_rss_bytes must be positive")

    temporary_root: Optional[tempfile.TemporaryDirectory[str]] = None
    if case_root is None:
        temporary_root = tempfile.TemporaryDirectory(prefix="mcp-nf-bench-")
        case_root = Path(temporary_root.name)
    else:
        case_root = case_root.expanduser().resolve()
        case_root.mkdir(parents=True, exist_ok=True)

    try:
        before_rss = _max_rss_bytes()
        store = CaseStore(case_root)
        register_start = time.perf_counter()
        manifest = store.open_capture(pcap_path)
        register_seconds = time.perf_counter() - register_start

        index_start = time.perf_counter()
        indexed = store.index_capture(manifest.capture_id, force=force)
        index_seconds = time.perf_counter() - index_start

        warm_samples: List[Dict[str, Any]] = []
        flow_count = 0
        event_count = 0
        for _ in range(queries):
            started = time.perf_counter()
            flows, flow_total = store.flows(manifest.capture_id, limit=100)
            events, event_total = store.events(manifest.capture_id, limit=100)
            if flows:
                store.pivot(manifest.capture_id, flows[0].src_ip, limit=20)
            elapsed = time.perf_counter() - started
            flow_count = flow_total
            event_count = event_total
            warm_samples.append(
                {
                    "duration_seconds": round(elapsed, 6),
                    "returned_flows": len(flows),
                    "returned_events": len(events),
                }
            )

        after_rss = _max_rss_bytes()
        peak_rss = max(before_rss, after_rss)
        result: Dict[str, Any] = {
            "schema": SCHEMA,
            "pcap_path": manifest.file_path,
            "capture_id": manifest.capture_id,
            "size_bytes": manifest.size_bytes,
            "packet_count": manifest.packet_count,
            "indexed_status": indexed.status,
            "registered_seconds": round(register_seconds, 6),
            "cold_index_seconds": round(index_seconds, 6),
            "warm_query": {
                "iterations": queries,
                "p50_seconds": round(_percentile(warm_samples, 0.50), 6),
                "p95_seconds": round(_percentile(warm_samples, 0.95), 6),
                "samples": warm_samples,
                "indexed_flow_count": flow_count,
                "indexed_event_count": event_count,
            },
            "resource_observations": {
                "peak_rss_bytes": peak_rss,
                "rss_limit_bytes": max_rss_bytes,
                "configured_file_limit_bytes": config.max_file_size,
                "configured_extraction_output_limit_bytes": config.extraction_bytes_limit,
                "configured_response_limit_bytes": config.response_bytes_limit,
                "output_budget_enforced_by_runner": True,
            },
            "budgets": {
                "file_within_limit": manifest.size_bytes <= config.max_file_size,
                "rss_within_limit": max_rss_bytes is None or peak_rss <= max_rss_bytes,
            },
        }
        if max_rss_bytes is not None and peak_rss > max_rss_bytes:
            raise RuntimeError(
                f"Peak RSS {peak_rss} exceeds configured benchmark limit {max_rss_bytes}"
            )
        return result
    finally:
        if temporary_root is not None:
            temporary_root.cleanup()


def _percentile(samples: List[Dict[str, Any]], percentile: float) -> float:
    values = sorted(float(sample["duration_seconds"]) for sample in samples)
    if len(values) == 1:
        return values[0]
    position = (len(values) - 1) * percentile
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    fraction = position - lower
    return values[lower] + (values[upper] - values[lower]) * fraction


def _max_rss_bytes() -> int:
    try:
        import resource

        self_value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        children_value = int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
        value = max(self_value, children_value)
        return value * 1024 if sys.platform.startswith("linux") else value
    except (ImportError, AttributeError):
        return 0


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap_path", help="Absolute PCAP/PCAPNG evidence path")
    parser.add_argument("--case-root", type=Path, help="Persistent benchmark case root")
    parser.add_argument("--queries", type=int, default=5, help="Warm-query iterations")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force reindex when the case root already contains this capture",
    )
    parser.add_argument(
        "--max-rss-bytes",
        type=int,
        help="Fail if process peak RSS exceeds this bound",
    )
    parser.add_argument("--json-out", type=Path, help="Write result JSON to this path")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    result = run_benchmark(
        args.pcap_path,
        case_root=args.case_root,
        queries=args.queries,
        force=args.force,
        max_rss_bytes=args.max_rss_bytes,
    )
    encoded = json.dumps(result, indent=2, sort_keys=True)
    print(encoded)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(encoded + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
