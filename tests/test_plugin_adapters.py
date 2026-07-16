from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from mcp_network_forensics.exceptions import ValidationError
from mcp_network_forensics.plugins.adapters import (
    parse_suricata_eve,
    parse_zeek_logs,
    parse_yara_output,
    run_suricata,
    run_zeek,
    run_yara,
)


def _script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def test_zeek_json_logs_are_normalized(tmp_path: Path):
    logs = tmp_path / "zeek"
    logs.mkdir()
    (logs / "conn.log").write_text(
        json.dumps(
            {
                "ts": 1.5,
                "uid": "C1",
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "203.0.113.7",
                "id.orig_p": 50000,
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    result = parse_zeek_logs(str(logs))
    assert result["status"] == "completed"
    assert result["record_count"] == 1
    assert result["records"][0]["uid"] == "C1"
    assert result["records"][0]["dst_port"] == 443


def test_zeek_adapter_uses_fixed_offline_command(fixture_pcap, tmp_path: Path):
    tool = _script(
        tmp_path / "zeek-fake",
        'from pathlib import Path; Path(\'conn.log\').write_text(\'{"ts": 2, "uid": "fake"}\\n\')',
    )
    result = run_zeek(str(fixture_pcap), tool_path=str(tool))
    assert result["status"] == "completed"
    assert result["records"][0]["uid"] == "fake"
    assert result["network_access"] is False


def test_suricata_eve_alerts_are_normalized(tmp_path: Path):
    logs = tmp_path / "suricata"
    logs.mkdir()
    (logs / "eve.json").write_text(
        json.dumps(
            {
                "timestamp": "2026-07-15T00:00:00.000000+0000",
                "event_type": "alert",
                "pcap_cnt": 12,
                "src_ip": "10.0.0.1",
                "dest_ip": "203.0.113.8",
                "src_port": 4444,
                "dest_port": 443,
                "proto": "TCP",
                "alert": {
                    "signature": "Test IOC",
                    "signature_id": 42,
                    "category": "Test",
                    "severity": 1,
                    "action": "allowed",
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )
    result = parse_suricata_eve(str(logs))
    assert result["alert_count"] == 1
    assert result["alerts"][0]["signature"] == "Test IOC"
    assert result["records"][0]["frame_number"] == 12


def test_suricata_adapter_requires_config(fixture_pcap, tmp_path: Path):
    tool = _script(tmp_path / "suricata-fake", "raise SystemExit(0)")
    result = run_suricata(str(fixture_pcap), tool_path=str(tool))
    assert result["status"] == "unavailable"
    assert "configuration" in " ".join(result["warnings"]).lower()


def test_suricata_adapter_normalizes_eve_output(fixture_pcap, tmp_path: Path):
    config = tmp_path / "suricata.yaml"
    config.write_text("outputs: []\n", encoding="utf-8")
    tool = _script(
        tmp_path / "suricata-fake",
        'from pathlib import Path; Path(\'eve.json\').write_text(\'{"event_type": "flow", "pcap_cnt": 3}\\n\')',
    )
    result = run_suricata(
        str(fixture_pcap), config_path=str(config), tool_path=str(tool)
    )
    assert result["status"] == "completed"
    assert result["record_count"] == 1
    assert result["records"][0]["event_type"] == "flow"


def test_yara_output_parser_and_adapter(tmp_path: Path):
    assert parse_yara_output("RuleOne /tmp/a.bin\nRuleTwo /tmp/b.bin") == [
        {"source": "yara", "rule": "RuleOne", "target_path": "/tmp/a.bin"},
        {"source": "yara", "rule": "RuleTwo", "target_path": "/tmp/b.bin"},
    ]
    target = tmp_path / "artifact.bin"
    target.write_bytes(b"test")
    rules = tmp_path / "rules.yar"
    rules.write_text("rule Test { condition: true }\n", encoding="utf-8")
    tool = _script(
        tmp_path / "yara-fake",
        "print('Test ' + __import__('sys').argv[-1])",
    )
    result = run_yara(str(target), str(rules), tool_path=str(tool))
    assert result["status"] == "completed"
    assert result["records"][0]["rule"] == "Test"


def test_yara_adapter_places_rules_before_scan_list(tmp_path: Path):
    target = tmp_path / "artifact.bin"
    target.write_bytes(b"test")
    rules = tmp_path / "rules.yar"
    rules.write_text("rule Test { condition: true }\n", encoding="utf-8")
    tool = _script(
        tmp_path / "yara-args",
        "import sys; print('Test ' + sys.argv[sys.argv.index('--scan-list') + 1])",
    )
    result = run_yara(str(target), str(rules), tool_path=str(tool))
    assert result["status"] == "completed"
    assert result["records"][0]["rule"] == "Test"


def test_missing_optional_binary_is_explicitly_unavailable(
    fixture_pcap, tmp_path: Path
):
    result = run_zeek(str(fixture_pcap), tool_path=str(tmp_path / "missing-zeek"))
    assert result["status"] == "unavailable"
    assert result["records"] == []


def test_adapter_stops_child_that_exceeds_stdout_budget(fixture_pcap, tmp_path: Path):
    tool = _script(
        tmp_path / "zeek-noisy",
        "import sys; sys.stdout.write('x' * 2000000); sys.stdout.flush()",
    )
    result = run_zeek(str(fixture_pcap), tool_path=str(tool))
    assert result["status"] == "failed"
    assert any("stdout" in warning for warning in result["warnings"])


def test_yara_rejects_symlink_target(tmp_path: Path):
    target = tmp_path / "real.bin"
    target.write_bytes(b"x")
    link = tmp_path / "link.bin"
    link.symlink_to(target)
    rules = tmp_path / "rules.yar"
    rules.write_text("rule Test { condition: true }\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        run_yara(str(link), str(rules), tool_path=str(tmp_path / "missing-yara"))
