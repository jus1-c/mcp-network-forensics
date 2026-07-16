"""Runtime configuration.

Configuration is deliberately small and environment driven so the server can
run from Claude Desktop without an additional config file.  Values that bound
work are validated while loading; a malformed environment must fail closed
instead of silently creating an unlimited scan.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Tuple


def _int_env(name: str, default: int, minimum: int = 0) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if parsed < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return parsed


@dataclass(frozen=True)
class Config:
    """Configuration and resource budgets for local forensic analysis."""

    server_name: str = "mcp-network-forensics"
    transport: str = "stdio"
    host: str = "127.0.0.1"
    port: int = 8000

    max_file_size: int = 10 * 1024 * 1024 * 1024
    allowed_extensions: Tuple[str, ...] = (".pcap", ".pcapng", ".cap")
    max_packets_per_request: int = 10000
    timeout_seconds: int = 300
    response_bytes_limit: int = 1024 * 1024
    extraction_bytes_limit: int = 20 * 1024 * 1024 * 1024
    max_stderr_bytes: int = 64 * 1024
    max_concurrent_jobs: int = 2
    plugin_memory_bytes: int = 2 * 1024 * 1024 * 1024

    tshark_path: Optional[str] = None
    capinfos_path: Optional[str] = None
    wireshark_profile: Optional[str] = None
    name_resolution: bool = False

    default_packet_limit: int = 1000
    default_max_results: int = 100
    case_root: Path = field(
        default_factory=lambda: Path.home() / ".mcp-network-forensics"
    )
    allowed_roots: Tuple[Path, ...] = ()
    artifact_bytes_limit: int = 50 * 1024 * 1024

    @classmethod
    def from_env(cls) -> "Config":
        """Load and validate environment configuration."""
        transport = os.getenv("MCP_TRANSPORT", cls.transport)
        if transport not in {"stdio", "sse", "streamable-http"}:
            raise ValueError("MCP_TRANSPORT must be stdio, sse, or streamable-http")

        root_text = os.getenv("MCP_CASE_ROOT")
        case_root = (
            Path(root_text).expanduser()
            if root_text
            else Path.home() / ".mcp-network-forensics"
        )
        roots_text = os.getenv("MCP_ALLOWED_ROOTS", "")
        allowed_roots = tuple(
            Path(item).expanduser().resolve()
            for item in roots_text.split(os.pathsep)
            if item.strip()
        )

        return cls(
            server_name=os.getenv("MCP_SERVER_NAME", cls.server_name),
            transport=transport,
            host=os.getenv("MCP_HOST", cls.host),
            port=_int_env("MCP_PORT", cls.port, 1),
            max_file_size=_int_env("MCP_MAX_FILE_SIZE", cls.max_file_size, 1),
            max_packets_per_request=_int_env(
                "MCP_MAX_PACKETS", cls.max_packets_per_request, 1
            ),
            timeout_seconds=_int_env("MCP_TIMEOUT", cls.timeout_seconds, 1),
            response_bytes_limit=_int_env(
                "MCP_RESPONSE_BYTES", cls.response_bytes_limit, 1024
            ),
            extraction_bytes_limit=_int_env(
                "MCP_EXTRACTION_BYTES", cls.extraction_bytes_limit, 1024
            ),
            max_stderr_bytes=_int_env(
                "MCP_MAX_STDERR_BYTES", cls.max_stderr_bytes, 1024
            ),
            max_concurrent_jobs=_int_env(
                "MCP_MAX_CONCURRENT_JOBS", cls.max_concurrent_jobs, 1
            ),
            plugin_memory_bytes=_int_env(
                "MCP_PLUGIN_MEMORY_BYTES", cls.plugin_memory_bytes, 64 * 1024 * 1024
            ),
            tshark_path=os.getenv("TSHARK_PATH"),
            capinfos_path=os.getenv("CAPINFOS_PATH"),
            wireshark_profile=os.getenv("WIRESHARK_PROFILE"),
            name_resolution=os.getenv("MCP_NAME_RESOLUTION", "false").lower() == "true",
            default_packet_limit=_int_env(
                "MCP_DEFAULT_PACKET_LIMIT", cls.default_packet_limit, 1
            ),
            default_max_results=_int_env(
                "MCP_DEFAULT_MAX_RESULTS", cls.default_max_results, 1
            ),
            case_root=case_root,
            allowed_roots=allowed_roots,
            artifact_bytes_limit=_int_env(
                "MCP_ARTIFACT_BYTES", cls.artifact_bytes_limit, 1
            ),
        )


config = Config.from_env()
