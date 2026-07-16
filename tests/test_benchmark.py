from __future__ import annotations

from pathlib import Path

from benchmarks.benchmark_case import run_benchmark


def test_benchmark_reports_cold_index_and_warm_query(fixture_pcap, tmp_path: Path):
    result = run_benchmark(str(fixture_pcap), case_root=tmp_path / "bench", queries=2)
    assert result["schema"] == "mcp-network-forensics.benchmark.v1"
    assert result["indexed_status"] == "indexed"
    assert result["cold_index_seconds"] >= 0
    assert result["warm_query"]["iterations"] == 2
    assert result["resource_observations"]["output_budget_enforced_by_runner"] is True
    assert result["budgets"]["file_within_limit"] is True
