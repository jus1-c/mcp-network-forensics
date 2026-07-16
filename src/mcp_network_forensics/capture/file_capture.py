"""File capture compatibility manager backed by the bounded TShark runner."""

import logging
from pathlib import Path
from typing import Iterator, List, Optional

from ..config import config
from ..models.packet import PacketDetail, PacketSummary
from . import tshark_wrapper

logger = logging.getLogger(__name__)


class FileCaptureManager:
    """Manager for file-based packet capture using tshark directly."""

    def __init__(self, file_path: str, tshark_path: Optional[str] = None):
        """Initialize file capture manager.

        Args:
            file_path: Path to PCAP file
            tshark_path: Optional path to tshark executable
        """
        self.file_path = Path(file_path)
        self._tshark_path = tshark_path
        self._total_packets: Optional[int] = None

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        pass

    @property
    def tshark_path(self) -> Optional[str]:
        """Get tshark path."""
        return self._tshark_path or tshark_wrapper.get_tshark_path()

    def get_total_packets(self) -> int:
        """Get total number of packets in file.

        Returns:
            Total packet count
        """
        if self._total_packets is None:
            self._total_packets = tshark_wrapper.get_packet_count(str(self.file_path))
        return self._total_packets

    def get_packet(self, index: int) -> Optional[PacketDetail]:
        """Get packet at specific index.

        Args:
            index: Packet index (0-based)

        Returns:
            Packet or None if not found
        """
        data = tshark_wrapper.get_packet_detail(
            str(self.file_path), index, include_layers=False
        )
        if not data:
            return None
        return PacketDetail(
            index=data["index"],
            timestamp=data.get("timestamp"),
            protocol=data.get("protocol", "Unknown"),
            length=data.get("length", 0),
            src_ip=data.get("src_ip"),
            dst_ip=data.get("dst_ip"),
            src_port=data.get("src_port"),
            dst_port=data.get("dst_port"),
            info=None,
            layers=[],
            raw_hex=data.get("raw_hex"),
        )

    def get_summary(self, max_packets: int = 100) -> List[PacketSummary]:
        """Get summary of packets.

        Args:
            max_packets: Maximum packets to summarize

        Returns:
            List of packet summaries
        """
        packets = tshark_wrapper.get_packets_summary(
            str(self.file_path), packet_limit=max_packets
        )
        return [_summary_model(packet) for packet in packets]

    def get_packet_detail(
        self, index: int, include_layers: bool = True
    ) -> Optional[PacketDetail]:
        """Get detailed packet information.

        Args:
            index: Packet index (0-based)
            include_layers: Include layer details

        Returns:
            Packet detail or None
        """
        data = tshark_wrapper.get_packet_detail(
            str(self.file_path), index, include_layers=include_layers
        )
        if not data:
            return None
        from ..models.packet import PacketLayer

        layers = [
            PacketLayer(layer_name=item["layer_name"], fields=item.get("fields", {}))
            for item in data.get("layers", [])
        ]
        return PacketDetail(
            index=data["index"],
            timestamp=data.get("timestamp"),
            protocol=data.get("protocol", "Unknown"),
            length=data.get("length", 0),
            src_ip=data.get("src_ip"),
            dst_ip=data.get("dst_ip"),
            src_port=data.get("src_port"),
            dst_port=data.get("dst_port"),
            info=None,
            layers=layers,
            raw_hex=data.get("raw_hex"),
        )

    def filter_packets(
        self, display_filter: str, max_results: int = 100
    ) -> List[PacketSummary]:
        """Filter packets using display filter.

        Args:
            display_filter: Wireshark display filter
            max_results: Maximum results to return

        Returns:
            List of matching packet summaries
        """
        packets = tshark_wrapper.get_packets_summary(
            str(self.file_path), packet_limit=max_results, display_filter=display_filter
        )
        return [_summary_model(packet) for packet in packets]

    def iter_packets(
        self, packet_limit: Optional[int] = None, display_filter: Optional[str] = None
    ) -> Iterator[dict]:
        """Iterate over packets.

        Args:
            packet_limit: Maximum packets to yield
            display_filter: Wireshark display filter

        Yields:
            Packet dictionaries
        """
        if packet_limit is not None and packet_limit <= 0:
            raise ValueError("packet_limit must be positive")
        limit = packet_limit or config.default_packet_limit
        yield from tshark_wrapper.get_packets_summary(
            str(self.file_path), packet_limit=limit, display_filter=display_filter
        )


def _summary_model(packet: dict) -> PacketSummary:
    return PacketSummary(
        index=packet["index"],
        timestamp=packet.get("timestamp"),
        protocol=packet.get("protocol", "Unknown"),
        length=packet.get("length", 0),
        src_ip=packet.get("src_ip"),
        dst_ip=packet.get("dst_ip"),
        src_port=packet.get("src_port"),
        dst_port=packet.get("dst_port"),
        info=packet.get("info"),
    )
