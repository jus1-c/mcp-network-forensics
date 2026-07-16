"""Optional plugin boundary for offline enrichment and detection packs."""

from .adapters import (
    builtin_plugin_descriptors,
    parse_suricata_eve,
    parse_zeek_logs,
    parse_yara_output,
    run_suricata,
    run_zeek,
    run_yara,
)
from .runner import PluginManifest, PluginRunner

__all__ = [
    "PluginManifest",
    "PluginRunner",
    "builtin_plugin_descriptors",
    "parse_suricata_eve",
    "parse_zeek_logs",
    "parse_yara_output",
    "run_suricata",
    "run_zeek",
    "run_yara",
]
