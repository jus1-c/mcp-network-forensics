"""Small deterministic fixtures for the network forensics test suite."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))


@pytest.fixture
def fixture_pcap(tmp_path: Path) -> Path:
    """Create a one-packet Ethernet/IPv4/TCP PCAP with text2pcap."""
    hex_dump = (
        "0000  00 11 22 33 44 55 66 77 88 99 aa bb 08 00 45 00\n"
        "0010  00 28 00 01 00 00 40 06 00 00 c0 a8 01 01 c0 a8 01 02\n"
        "0020  c0 00 01 bb 00 00 00 01 00 00 00 00 50 02 20 00\n"
        "0030  00 00 00 00\n"
    )
    output = tmp_path / "fixture.pcapng"
    subprocess.run(
        ["text2pcap", "-q", "-l", "1", "-", str(output)],
        input=hex_dump,
        text=True,
        check=True,
        capture_output=True,
    )
    return output
