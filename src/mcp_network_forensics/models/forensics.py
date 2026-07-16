"""Versioned models returned by the DFIR workflows."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class EvidenceRef(BaseModel):
    capture_id: str
    frame_numbers: List[int] = Field(default_factory=list)
    stream_id: Optional[int] = None
    event_ids: List[int] = Field(default_factory=list)
    reproduction_filter: Optional[str] = None


class CaptureManifest(BaseModel):
    capture_id: str
    file_path: str
    sha256: str
    size_bytes: int
    modified_ns: int
    format: Optional[str] = None
    encapsulation: Optional[str] = None
    packet_count: Optional[int] = None
    total_bytes: Optional[int] = None
    duration_seconds: Optional[float] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    chronological: Optional[bool] = None
    snaplen: Optional[int] = None
    tshark_version: Optional[str] = None
    warnings: List[str] = Field(default_factory=list)
    status: str = "registered"


class FlowRecord(BaseModel):
    flow_key: str
    transport: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    packet_count: int
    byte_count: int
    first_timestamp: Optional[float] = None
    last_timestamp: Optional[float] = None
    duration_seconds: Optional[float] = None
    stream_id: Optional[int] = None
    evidence: Optional[EvidenceRef] = None


class EventRecord(BaseModel):
    event_id: int
    kind: str
    timestamp: Optional[float] = None
    frame_number: Optional[int] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    domain: Optional[str] = None
    url: Optional[str] = None
    value: Optional[str] = None
    data: Dict[str, Any] = Field(default_factory=dict)
    evidence: Optional[EvidenceRef] = None


class Finding(BaseModel):
    finding_id: str
    rule_id: str
    severity: str
    confidence: float = Field(ge=0, le=1)
    title: str
    summary: str
    features: Dict[str, Any] = Field(default_factory=dict)
    limitations: List[str] = Field(default_factory=list)
    evidence: EvidenceRef


class ArtifactRecord(BaseModel):
    artifact_id: str
    sha256: str
    path: str
    size_bytes: int
    media_type: Optional[str] = None
    source_protocol: Optional[str] = None
    source_frames: List[int] = Field(default_factory=list)
    quarantined: bool = True


class JobStatus(BaseModel):
    job_id: str
    capture_id: str
    operation: str
    status: str
    progress: float = 0.0
    message: Optional[str] = None
    error: Optional[str] = None
    rows_processed: int = 0


class PaginatedResult(BaseModel):
    items: List[Dict[str, Any]] = Field(default_factory=list)
    total: int
    returned: int
    offset: int = 0
    limit: int
    complete: bool = True
    next_offset: Optional[int] = None
    warnings: List[str] = Field(default_factory=list)


class TriageReport(BaseModel):
    capture: CaptureManifest
    complete: bool
    warnings: List[str] = Field(default_factory=list)
    top_protocols: List[Dict[str, Any]] = Field(default_factory=list)
    top_talkers: List[Dict[str, Any]] = Field(default_factory=list)
    top_destinations: List[Dict[str, Any]] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    tls_server_names: List[str] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
