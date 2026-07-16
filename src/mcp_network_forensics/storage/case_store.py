"""Small SQLite-backed case registry and normalized packet index."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..capture import tshark_wrapper
from ..config import config
from ..core.tshark_runner import get_runner
from ..exceptions import (
    CaptureChangedError,
    CaptureError,
    InvalidFileError,
    ValidationError,
)
from ..models.forensics import (
    CaptureManifest,
    EvidenceRef,
    EventRecord,
    Finding,
    FlowRecord,
)
from ..utils.validators import validate_file_path


CORE_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.stream",
    "udp.stream",
    "dns.qry.name",
    "dns.qry.type",
    "dns.a",
    "dns.aaaa",
    "dns.cname",
    "dns.flags.response",
    "http.host",
    "http.request.uri",
    "http.request.method",
    "http.user_agent",
    "tls.handshake.extensions_server_name",
    "tls.handshake.ja3",
    "_ws.col.info",
]


class CaseStore:
    """Own case state and perform deterministic normalized extraction."""

    def __init__(self, root: Optional[Path] = None) -> None:
        self.root = (root or config.case_root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "case.db"
        self.artifact_root = self.root / "artifacts"
        self.artifact_root.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._toolchain_version = get_runner().version()
        self._schema_key: Optional[str] = None
        self._initialize()

    def _connection(self) -> sqlite3.Connection:
        connection = getattr(self._local, "connection", None)
        if connection is None:
            connection = sqlite3.connect(self.db_path, timeout=30)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA foreign_keys=ON")
            self._local.connection = connection
        return connection

    def _initialize(self) -> None:
        connection = self._connection()
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS captures (
                capture_id TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                modified_ns INTEGER NOT NULL,
                metadata_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                index_status TEXT NOT NULL DEFAULT 'registered',
                indexed_schema TEXT
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_captures_hash ON captures(sha256);
            CREATE TABLE IF NOT EXISTS frames (
                capture_id TEXT NOT NULL REFERENCES captures(capture_id) ON DELETE CASCADE,
                frame_number INTEGER NOT NULL,
                timestamp REAL,
                length INTEGER NOT NULL DEFAULT 0,
                protocols TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                info TEXT,
                PRIMARY KEY (capture_id, frame_number)
            );
            CREATE INDEX IF NOT EXISTS idx_frames_time ON frames(capture_id, timestamp);
            CREATE INDEX IF NOT EXISTS idx_frames_ips ON frames(capture_id, src_ip, dst_ip);
            CREATE TABLE IF NOT EXISTS flows (
                capture_id TEXT NOT NULL REFERENCES captures(capture_id) ON DELETE CASCADE,
                flow_key TEXT NOT NULL,
                transport TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER,
                dst_port INTEGER,
                packet_count INTEGER NOT NULL,
                byte_count INTEGER NOT NULL,
                first_timestamp REAL,
                last_timestamp REAL,
                stream_id INTEGER,
                PRIMARY KEY (capture_id, flow_key)
            );
            CREATE INDEX IF NOT EXISTS idx_flows_ips ON flows(capture_id, src_ip, dst_ip);
            CREATE INDEX IF NOT EXISTS idx_flows_bytes ON flows(capture_id, byte_count DESC);
            CREATE TABLE IF NOT EXISTS events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                capture_id TEXT NOT NULL REFERENCES captures(capture_id) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                timestamp REAL,
                frame_number INTEGER,
                src_ip TEXT,
                dst_ip TEXT,
                domain TEXT,
                url TEXT,
                value TEXT,
                data_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_kind ON events(capture_id, kind, timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_ioc ON events(capture_id, domain, src_ip, dst_ip);
            CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY,
                capture_id TEXT NOT NULL REFERENCES captures(capture_id) ON DELETE CASCADE,
                rule_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                features_json TEXT NOT NULL,
                limitations_json TEXT NOT NULL,
                evidence_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS artifacts (
                artifact_id TEXT PRIMARY KEY,
                capture_id TEXT NOT NULL REFERENCES captures(capture_id) ON DELETE CASCADE,
                sha256 TEXT NOT NULL,
                path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                media_type TEXT,
                source_protocol TEXT,
                source_frames_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS analysis_runs (
                capture_id TEXT NOT NULL REFERENCES captures(capture_id) ON DELETE CASCADE,
                operation TEXT NOT NULL,
                schema_key TEXT NOT NULL,
                status TEXT NOT NULL,
                completed_at TEXT,
                PRIMARY KEY (capture_id, operation, schema_key)
            );
            """
        )
        connection.commit()

    def open_capture(self, file_path: str) -> CaptureManifest:
        path = validate_file_path(file_path)
        stat = path.stat()
        digest = _sha256(path)
        existing = (
            self._connection()
            .execute("SELECT * FROM captures WHERE sha256 = ?", (digest,))
            .fetchone()
        )
        if existing:
            self.assert_unchanged(existing)
            return self._manifest_from_row(existing)

        metadata = _capture_metadata(path)
        capture_id = f"cap_{digest[:16]}"
        packet_count = _optional_int(_meta(metadata, "number_of_packets"))
        if packet_count is None:
            try:
                packet_count = tshark_wrapper.get_packet_count(str(path))
            except Exception as exc:
                raise InvalidFileError("File is not a readable packet capture") from exc
        manifest = CaptureManifest(
            capture_id=capture_id,
            file_path=str(path),
            sha256=digest,
            size_bytes=stat.st_size,
            modified_ns=stat.st_mtime_ns,
            format=_meta(metadata, "file_type"),
            encapsulation=_meta(metadata, "file_encapsulation"),
            packet_count=packet_count,
            total_bytes=_optional_int(
                _meta(metadata, "data_size_(bytes)", "data_size")
            ),
            duration_seconds=_optional_float(
                _meta(metadata, "capture_duration_(seconds)", "capture_duration")
            ),
            start_time=_meta(metadata, "start_time", "earliest_packet_time"),
            end_time=_meta(metadata, "end_time", "latest_packet_time"),
            chronological=_optional_bool(
                _meta(metadata, "strict_time_order", "chronological")
            ),
            snaplen=_optional_int(_meta(metadata, "packet_size_limit")),
            tshark_version=get_runner().version(),
            warnings=[],
        )
        connection = self._connection()
        connection.execute(
            "INSERT INTO captures VALUES (?, ?, ?, ?, ?, ?, ?, 'registered', NULL)",
            (
                capture_id,
                str(path),
                digest,
                stat.st_size,
                stat.st_mtime_ns,
                json.dumps(manifest.model_dump(), sort_keys=True),
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        connection.commit()
        return manifest

    def get_capture(
        self, capture_id: str, verify_hash: bool = False
    ) -> CaptureManifest:
        row = (
            self._connection()
            .execute("SELECT * FROM captures WHERE capture_id = ?", (capture_id,))
            .fetchone()
        )
        if not row:
            raise ValidationError(f"Unknown capture_id: {capture_id}")
        self.assert_unchanged(row, verify_hash=verify_hash)
        return self._manifest_from_row(row)

    def assert_unchanged(
        self, row_or_capture_id: Any, verify_hash: bool = True
    ) -> None:
        row = row_or_capture_id
        if isinstance(row_or_capture_id, str):
            row = (
                self._connection()
                .execute(
                    "SELECT * FROM captures WHERE capture_id = ?", (row_or_capture_id,)
                )
                .fetchone()
            )
        if not row:
            raise ValidationError("Unknown capture")
        path = Path(row["file_path"])
        if not path.exists():
            raise CaptureChangedError("Registered evidence file no longer exists")
        stat = path.stat()
        if stat.st_size != row["size_bytes"] or stat.st_mtime_ns != row["modified_ns"]:
            raise CaptureChangedError("Evidence file changed since registration")
        if verify_hash and _sha256(path) != row["sha256"]:
            raise CaptureChangedError("Evidence hash changed since registration")

    def index_capture(
        self,
        capture_id: str,
        cancel_event: Optional[threading.Event] = None,
        progress: Optional[Any] = None,
        force: bool = False,
    ) -> CaptureManifest:
        row = (
            self._connection()
            .execute("SELECT * FROM captures WHERE capture_id = ?", (capture_id,))
            .fetchone()
        )
        if not row:
            raise ValidationError(f"Unknown capture_id: {capture_id}")
        self.assert_unchanged(row, verify_hash=True)
        if (
            not force
            and row["index_status"] == "indexed"
            and row["indexed_schema"] == self._index_key()
        ):
            return self._manifest_from_row(row)
        path = row["file_path"]
        connection = self._connection()
        connection.execute("DELETE FROM frames WHERE capture_id = ?", (capture_id,))
        connection.execute("DELETE FROM flows WHERE capture_id = ?", (capture_id,))
        connection.execute("DELETE FROM events WHERE capture_id = ?", (capture_id,))
        connection.execute("DELETE FROM findings WHERE capture_id = ?", (capture_id,))
        connection.execute(
            "DELETE FROM analysis_runs WHERE capture_id = ?", (capture_id,)
        )
        flow_state: Dict[str, Dict[str, Any]] = {}
        rows_processed = 0
        try:
            for packet in tshark_wrapper.iter_fields(
                path,
                CORE_FIELDS,
                packet_limit=None,
                max_output_bytes=config.extraction_bytes_limit,
                cancel_event=cancel_event,
            ):
                if cancel_event and cancel_event.is_set():
                    raise CaptureError("capture indexing cancelled")
                frame_no = _optional_int(packet.get("frame.number"))
                if frame_no is None:
                    continue
                rows_processed += 1
                if progress:
                    progress(rows_processed)
                timestamp = _optional_float(packet.get("frame.time_epoch"))
                src = packet.get("ip.src") or packet.get("ipv6.src")
                dst = packet.get("ip.dst") or packet.get("ipv6.dst")
                src_port = _optional_int(
                    packet.get("tcp.srcport") or packet.get("udp.srcport")
                )
                dst_port = _optional_int(
                    packet.get("tcp.dstport") or packet.get("udp.dstport")
                )
                length = _optional_int(packet.get("frame.len")) or 0
                protocols = packet.get("frame.protocols") or ""
                connection.execute(
                    "INSERT OR REPLACE INTO frames VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        capture_id,
                        frame_no,
                        timestamp,
                        length,
                        protocols,
                        src,
                        dst,
                        src_port,
                        dst_port,
                        packet.get("_ws.col.info"),
                    ),
                )
                if src and dst:
                    transport = (
                        "TCP"
                        if packet.get("tcp.srcport")
                        else "UDP"
                        if packet.get("udp.srcport")
                        else "IP"
                    )
                    flow_key, left, right = _flow_key(
                        transport, str(src), src_port, str(dst), dst_port
                    )
                    state = flow_state.setdefault(
                        flow_key,
                        {
                            "transport": transport,
                            "src_ip": left[0],
                            "dst_ip": right[0],
                            "src_port": left[1],
                            "dst_port": right[1],
                            "packet_count": 0,
                            "byte_count": 0,
                            "first_timestamp": timestamp,
                            "last_timestamp": timestamp,
                            "stream_id": _optional_int(
                                packet.get("tcp.stream") or packet.get("udp.stream")
                            ),
                        },
                    )
                    state["packet_count"] += 1
                    state["byte_count"] += length
                    state["first_timestamp"] = _min_timestamp(
                        state["first_timestamp"], timestamp
                    )
                    state["last_timestamp"] = _max_timestamp(
                        state["last_timestamp"], timestamp
                    )

                self._insert_events(
                    connection, capture_id, packet, frame_no, timestamp, src, dst
                )

            # Detect mutation that preserves size and mtime before committing
            # derived evidence.  Registration and indexing are chain-of-custody
            # boundaries; warm queries only need the cheaper stat check.
            self.assert_unchanged(row, verify_hash=True)
            for key, state in flow_state.items():
                connection.execute(
                    "INSERT INTO flows VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        capture_id,
                        key,
                        state["transport"],
                        state["src_ip"],
                        state["dst_ip"],
                        state["src_port"],
                        state["dst_port"],
                        state["packet_count"],
                        state["byte_count"],
                        state["first_timestamp"],
                        state["last_timestamp"],
                        state["stream_id"],
                    ),
                )
            connection.execute(
                "UPDATE captures SET index_status = 'indexed', indexed_schema = ? WHERE capture_id = ?",
                (self._index_key(), capture_id),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            connection.execute(
                "UPDATE captures SET index_status = 'failed' WHERE capture_id = ?",
                (capture_id,),
            )
            connection.commit()
            raise
        return self.get_capture(capture_id)

    def _insert_events(
        self,
        connection: sqlite3.Connection,
        capture_id: str,
        packet: Dict[str, Optional[str]],
        frame_no: int,
        timestamp: Optional[float],
        src: Optional[str],
        dst: Optional[str],
    ) -> int:
        events: List[
            Tuple[
                str,
                Optional[str],
                Optional[str],
                Optional[str],
                Optional[str],
                Dict[str, Any],
            ]
        ] = []
        query = packet.get("dns.qry.name")
        if query:
            events.append(
                (
                    "dns_query",
                    query,
                    None,
                    query,
                    packet.get("dns.qry.type"),
                    {"response": packet.get("dns.flags.response")},
                )
            )
        for key in ("dns.a", "dns.aaaa", "dns.cname"):
            if packet.get(key):
                events.append(("dns_answer", packet.get(key), None, None, key, {}))
        host = packet.get("http.host")
        uri = packet.get("http.request.uri")
        if host or uri:
            url = f"http://{host or ''}{uri or ''}" if host or uri else None
            events.append(
                (
                    "http_request",
                    host,
                    url,
                    host,
                    packet.get("http.request.method"),
                    {"user_agent": packet.get("http.user_agent")},
                )
            )
        sni = packet.get("tls.handshake.extensions_server_name")
        if sni:
            events.append(
                (
                    "tls_sni",
                    sni,
                    None,
                    sni,
                    None,
                    {"ja3": packet.get("tls.handshake.ja3")},
                )
            )
        for kind, value, url, domain, field, data in events:
            connection.execute(
                "INSERT INTO events(capture_id, kind, timestamp, frame_number, src_ip, dst_ip, domain, url, value, data_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    capture_id,
                    kind,
                    timestamp,
                    frame_no,
                    src,
                    dst,
                    domain,
                    url,
                    value,
                    json.dumps({"field": field, **data}, sort_keys=True),
                ),
            )
        return len(events)

    def flows(
        self,
        capture_id: str,
        *,
        ip: Optional[str] = None,
        protocol: Optional[str] = None,
        min_bytes: Optional[int] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[List[FlowRecord], int]:
        self.get_capture(capture_id)
        clauses = ["f.capture_id = ?"]
        params: List[Any] = [capture_id]
        if ip:
            clauses.append("(f.src_ip = ? OR f.dst_ip = ?)")
            params.extend([ip, ip])
        if protocol:
            clauses.append("upper(f.transport) = upper(?)")
            params.append(protocol)
        if min_bytes is not None:
            clauses.append("f.byte_count >= ?")
            params.append(min_bytes)
        where = " AND ".join(clauses)
        connection = self._connection()
        total = connection.execute(
            f"SELECT COUNT(*) FROM flows AS f WHERE {where}", params
        ).fetchone()[0]
        rows = connection.execute(
            f"SELECT f.*, GROUP_CONCAT(fr.frame_number) AS evidence_frames "
            f"FROM flows AS f LEFT JOIN frames AS fr ON fr.capture_id = f.capture_id "
            f"AND fr.src_ip = f.src_ip AND fr.dst_ip = f.dst_ip "
            f"AND (fr.src_port = f.src_port OR (f.src_port IS NULL AND fr.src_port IS NULL)) "
            f"AND (fr.dst_port = f.dst_port OR (f.dst_port IS NULL AND fr.dst_port IS NULL)) "
            f"WHERE {where} GROUP BY f.capture_id, f.flow_key "
            f"ORDER BY f.byte_count DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        return [self._flow_from_row(row, capture_id) for row in rows], total

    def flow_activity(
        self, capture_id: str, limit: int = 10000
    ) -> List[Dict[str, Any]]:
        """Return timestamp observations used by periodicity detectors."""
        self.get_capture(capture_id)
        rows = (
            self._connection()
            .execute(
                "SELECT src_ip, dst_ip, dst_port, timestamp, frame_number FROM frames "
                "WHERE capture_id = ? AND src_ip IS NOT NULL AND dst_ip IS NOT NULL "
                "AND timestamp IS NOT NULL ORDER BY timestamp LIMIT ?",
                (capture_id, limit),
            )
            .fetchall()
        )
        return [dict(row) for row in rows]

    def events(
        self,
        capture_id: str,
        *,
        kind: Optional[str] = None,
        ioc: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[List[EventRecord], int]:
        self.get_capture(capture_id)
        clauses = ["capture_id = ?"]
        params: List[Any] = [capture_id]
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        if ioc:
            clauses.append(
                "(domain = ? OR value = ? OR src_ip = ? OR dst_ip = ? OR url = ?)"
            )
            params.extend([ioc, ioc, ioc, ioc, ioc])
        where = " AND ".join(clauses)
        connection = self._connection()
        total = connection.execute(
            f"SELECT COUNT(*) FROM events WHERE {where}", params
        ).fetchone()[0]
        rows = connection.execute(
            f"SELECT * FROM events WHERE {where} ORDER BY timestamp, event_id LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        return [self._event_from_row(row) for row in rows], total

    def timeline(
        self, capture_id: str, entity: str, limit: int = 200
    ) -> List[EventRecord]:
        self.get_capture(capture_id)
        connection = self._connection()
        rows = connection.execute(
            "SELECT * FROM events WHERE capture_id = ? AND (src_ip = ? OR dst_ip = ? OR domain = ? OR value = ?) ORDER BY timestamp, event_id LIMIT ?",
            (capture_id, entity, entity, entity, entity, limit),
        ).fetchall()
        return [self._event_from_row(row) for row in rows]

    def pivot(self, capture_id: str, ioc: str, limit: int = 100) -> Dict[str, Any]:
        events, total_events = self.events(capture_id, ioc=ioc, limit=limit)
        flows, total_flows = self.flows(capture_id, ip=ioc, limit=limit)
        return {
            "ioc": ioc,
            "events": [item.model_dump() for item in events],
            "flows": [item.model_dump() for item in flows],
            "total_events": total_events,
            "total_flows": total_flows,
        }

    def compare(
        self, left_capture_id: str, right_capture_id: str, limit: int = 100
    ) -> Dict[str, Any]:
        """Compare indexed entities and flows between two registered captures."""
        self.get_capture(left_capture_id)
        self.get_capture(right_capture_id)
        connection = self._connection()
        left_flows = {
            row["flow_key"]: row
            for row in connection.execute(
                "SELECT * FROM flows WHERE capture_id = ?", (left_capture_id,)
            ).fetchall()
        }
        right_flows = {
            row["flow_key"]: row
            for row in connection.execute(
                "SELECT * FROM flows WHERE capture_id = ?", (right_capture_id,)
            ).fetchall()
        }
        left_domains = {
            row[0]
            for row in connection.execute(
                "SELECT DISTINCT domain FROM events WHERE capture_id = ? AND domain IS NOT NULL",
                (left_capture_id,),
            ).fetchall()
        }
        right_domains = {
            row[0]
            for row in connection.execute(
                "SELECT DISTINCT domain FROM events WHERE capture_id = ? AND domain IS NOT NULL",
                (right_capture_id,),
            ).fetchall()
        }
        return {
            "left_capture_id": left_capture_id,
            "right_capture_id": right_capture_id,
            "new_flows": [
                key for key in sorted(set(right_flows) - set(left_flows))[:limit]
            ],
            "removed_flows": [
                key for key in sorted(set(left_flows) - set(right_flows))[:limit]
            ],
            "changed_flows": [
                {
                    "flow_key": key,
                    "left_bytes": left_flows[key]["byte_count"],
                    "right_bytes": right_flows[key]["byte_count"],
                    "left_packets": left_flows[key]["packet_count"],
                    "right_packets": right_flows[key]["packet_count"],
                }
                for key in sorted(set(left_flows) & set(right_flows))
                if left_flows[key]["byte_count"] != right_flows[key]["byte_count"]
                or left_flows[key]["packet_count"] != right_flows[key]["packet_count"]
            ][:limit],
            "new_domains": sorted(right_domains - left_domains)[:limit],
            "removed_domains": sorted(left_domains - right_domains)[:limit],
        }

    def save_findings(self, findings: Sequence[Finding]) -> None:
        connection = self._connection()
        for finding in findings:
            connection.execute(
                "INSERT OR REPLACE INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    finding.finding_id,
                    finding.evidence.capture_id,
                    finding.rule_id,
                    finding.severity,
                    finding.confidence,
                    finding.title,
                    finding.summary,
                    json.dumps(finding.features, sort_keys=True),
                    json.dumps(finding.limitations),
                    finding.evidence.model_dump_json(),
                ),
            )
        connection.commit()

    def replace_findings(self, capture_id: str, findings: Sequence[Finding]) -> None:
        """Replace findings so a rerun cannot leave stale detections behind."""
        connection = self._connection()
        connection.execute("DELETE FROM findings WHERE capture_id = ?", (capture_id,))
        for finding in findings:
            connection.execute(
                "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    finding.finding_id,
                    capture_id,
                    finding.rule_id,
                    finding.severity,
                    finding.confidence,
                    finding.title,
                    finding.summary,
                    json.dumps(finding.features, sort_keys=True),
                    json.dumps(finding.limitations),
                    finding.evidence.model_dump_json(),
                ),
            )
        connection.commit()

    def analysis_current(
        self, capture_id: str, operation: str, schema_key: str
    ) -> bool:
        row = (
            self._connection()
            .execute(
                "SELECT status FROM analysis_runs WHERE capture_id = ? AND operation = ? AND schema_key = ?",
                (capture_id, operation, schema_key),
            )
            .fetchone()
        )
        return bool(row and row["status"] == "completed")

    def mark_analysis(self, capture_id: str, operation: str, schema_key: str) -> None:
        self._connection().execute(
            "INSERT OR REPLACE INTO analysis_runs VALUES (?, ?, ?, 'completed', ?)",
            (capture_id, operation, schema_key, datetime.now(timezone.utc).isoformat()),
        )
        self._connection().commit()

    def findings(self, capture_id: str, limit: int = 100) -> List[Finding]:
        self.get_capture(capture_id)
        rows = (
            self._connection()
            .execute(
                "SELECT * FROM findings WHERE capture_id = ? ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, confidence DESC LIMIT ?",
                (capture_id, limit),
            )
            .fetchall()
        )
        return [
            Finding(
                finding_id=row["finding_id"],
                rule_id=row["rule_id"],
                severity=row["severity"],
                confidence=row["confidence"],
                title=row["title"],
                summary=row["summary"],
                features=json.loads(row["features_json"]),
                limitations=json.loads(row["limitations_json"]),
                evidence=EvidenceRef.model_validate_json(row["evidence_json"]),
            )
            for row in rows
        ]

    def status(self, capture_id: str) -> str:
        row = (
            self._connection()
            .execute(
                "SELECT index_status FROM captures WHERE capture_id = ?", (capture_id,)
            )
            .fetchone()
        )
        if not row:
            raise ValidationError(f"Unknown capture_id: {capture_id}")
        return str(row[0])

    def require_indexed(self, capture_id: str) -> None:
        status = self.status(capture_id)
        row = (
            self._connection()
            .execute(
                "SELECT indexed_schema FROM captures WHERE capture_id = ?",
                (capture_id,),
            )
            .fetchone()
        )
        if status != "indexed" or not row or row["indexed_schema"] != self._index_key():
            raise ValidationError(
                f"Capture {capture_id} is not indexed for current toolchain (status: {status}); "
                "call index_capture again"
            )

    def is_index_current(self, capture_id: str) -> bool:
        row = (
            self._connection()
            .execute(
                "SELECT index_status, indexed_schema FROM captures WHERE capture_id = ?",
                (capture_id,),
            )
            .fetchone()
        )
        if not row:
            raise ValidationError(f"Unknown capture_id: {capture_id}")
        return (
            row["index_status"] == "indexed"
            and row["indexed_schema"] == self._index_key()
        )

    def _index_key(self) -> str:
        if self._schema_key is None:
            profile = config.wireshark_profile or "default"
            resolution = "on" if config.name_resolution else "off"
            self._schema_key = f"core-v1|{self._toolchain_version}|profile={profile}|resolution={resolution}"
        return self._schema_key

    @staticmethod
    def _manifest_from_row(row: sqlite3.Row) -> CaptureManifest:
        manifest = CaptureManifest.model_validate(json.loads(row["metadata_json"]))
        manifest.status = row["index_status"]
        return manifest

    def _flow_from_row(self, row: sqlite3.Row, capture_id: str) -> FlowRecord:
        first = row["first_timestamp"]
        last = row["last_timestamp"]
        if "evidence_frames" in row.keys():
            frame_numbers = [
                int(value)
                for value in (row["evidence_frames"] or "").split(",")
                if value
            ][:100]
        else:
            frame_rows = (
                self._connection()
                .execute(
                    "SELECT frame_number FROM frames WHERE capture_id = ? AND src_ip = ? "
                    "AND dst_ip = ? AND (src_port = ? OR (? IS NULL AND src_port IS NULL)) "
                    "AND (dst_port = ? OR (? IS NULL AND dst_port IS NULL)) "
                    "ORDER BY frame_number LIMIT 100",
                    (
                        capture_id,
                        row["src_ip"],
                        row["dst_ip"],
                        row["src_port"],
                        row["src_port"],
                        row["dst_port"],
                        row["dst_port"],
                    ),
                )
                .fetchall()
            )
            frame_numbers = [item["frame_number"] for item in frame_rows]
        return FlowRecord(
            flow_key=row["flow_key"],
            transport=row["transport"],
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            src_port=row["src_port"],
            dst_port=row["dst_port"],
            packet_count=row["packet_count"],
            byte_count=row["byte_count"],
            first_timestamp=first,
            last_timestamp=last,
            duration_seconds=(last - first)
            if first is not None and last is not None
            else None,
            stream_id=row["stream_id"],
            evidence=EvidenceRef(
                capture_id=capture_id,
                frame_numbers=frame_numbers,
                stream_id=row["stream_id"],
            ),
        )

    @staticmethod
    def _event_from_row(row: sqlite3.Row) -> EventRecord:
        return EventRecord(
            event_id=row["event_id"],
            kind=row["kind"],
            timestamp=row["timestamp"],
            frame_number=row["frame_number"],
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            domain=row["domain"],
            url=row["url"],
            value=row["value"],
            data=json.loads(row["data_json"]),
            evidence=EvidenceRef(
                capture_id=row["capture_id"],
                frame_numbers=[row["frame_number"]] if row["frame_number"] else [],
                event_ids=[row["event_id"]],
            ),
        )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _capture_metadata(path: Path) -> Dict[str, str]:
    import shutil
    import subprocess

    capinfos = config.capinfos_path or shutil.which("capinfos")
    if not capinfos:
        return {}

    try:
        result = subprocess.run(
            [
                capinfos,
                "-T",
                "-B",
                "-N",
                "-R",
                "-t",
                "-E",
                "-c",
                "-s",
                "-d",
                "-l",
                "-u",
                "-a",
                "-e",
                "-o",
                str(path),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=config.timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    result_data: Dict[str, str] = {}
    lines = result.stdout.splitlines()
    if len(lines) >= 2:
        headers = lines[0].split("\t")
        values = lines[1].split("\t")
        result_data.update(
            {
                header.strip().lower().replace(" ", "_"): value.strip().strip('"')
                for header, value in zip(headers, values)
            }
        )
    if result.returncode != 0:
        result_data["warning"] = result.stderr.strip()[: config.max_stderr_bytes]
    return result_data


def _flow_key(
    transport: str, src: str, src_port: Optional[int], dst: str, dst_port: Optional[int]
) -> Tuple[str, Tuple[str, Optional[int]], Tuple[str, Optional[int]]]:
    return (
        f"{transport}|{src}:{src_port}->{dst}:{dst_port}",
        (src, src_port),
        (dst, dst_port),
    )


def _meta(values: Dict[str, str], *names: str) -> Optional[str]:
    for name in names:
        value = values.get(name)
        if value and value not in {"n/a", "(not set)"}:
            return value
    return None


def _optional_int(value: Any) -> Optional[int]:
    try:
        return int(str(value)) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _optional_float(value: Any) -> Optional[float]:
    try:
        return float(str(value)) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _optional_bool(value: Any) -> Optional[bool]:
    if value in (None, ""):
        return None
    return str(value).lower() in {"true", "yes", "1"}


def _min_timestamp(current: Optional[float], value: Optional[float]) -> Optional[float]:
    if current is None:
        return value
    if value is None:
        return current
    return min(current, value)


def _max_timestamp(current: Optional[float], value: Optional[float]) -> Optional[float]:
    if current is None:
        return value
    if value is None:
        return current
    return max(current, value)
