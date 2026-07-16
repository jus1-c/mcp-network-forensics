"""Content-addressed, quarantined artifact storage."""

from __future__ import annotations

import hashlib
import mimetypes
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from ..config import config
from ..core.tshark_runner import get_runner
from ..exceptions import ArtifactError, CaptureError, ValidationError
from ..models.forensics import ArtifactRecord
from .case_store import CaseStore


_PROTOCOL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


class ArtifactStore:
    """Export and expose files without allowing tshark to write outside case root."""

    def __init__(self, case_store: CaseStore) -> None:
        self.case_store = case_store

    def export_objects(self, capture_id: str, protocol: str) -> List[ArtifactRecord]:
        if not _PROTOCOL_RE.fullmatch(protocol):
            raise ValidationError("Invalid export protocol")
        capture = self.case_store.get_capture(capture_id, verify_hash=True)
        destination = self.case_store.artifact_root / capture_id / protocol
        destination.mkdir(parents=True, exist_ok=True)
        staging = Path(
            tempfile.mkdtemp(prefix="export-", dir=str(self.case_store.root))
        )
        try:
            result = get_runner().run(
                ["-r", capture.file_path, "--export-objects", f"{protocol},{staging}"],
                timeout_seconds=config.timeout_seconds,
                max_output_bytes=64 * 1024,
            )
            if result.returncode != 0:
                raise CaptureError(result.stderr or "Object export failed")
            records: List[ArtifactRecord] = []
            total_bytes = 0
            for path in sorted(staging.rglob("*")):
                if not path.is_file():
                    continue
                if path.is_symlink() or not _is_relative_to(path.resolve(), staging):
                    raise ArtifactError("TShark exported an unsafe artifact path")
                size = path.stat().st_size
                total_bytes += size
                if total_bytes > config.artifact_bytes_limit:
                    raise ArtifactError(
                        "Artifact export exceeded configured byte limit"
                    )
                digest = _sha256(path)
                media_type = mimetypes.guess_type(str(path))[0]
                stored = destination / digest[:2] / digest
                stored.parent.mkdir(parents=True, exist_ok=True)
                if path != stored:
                    shutil.copyfile(path, stored)
                    path.unlink()
                artifact_id = f"artifact_{digest[:16]}"
                record = ArtifactRecord(
                    artifact_id=artifact_id,
                    sha256=digest,
                    path=str(stored),
                    size_bytes=size,
                    media_type=media_type,
                    source_protocol=protocol,
                    source_frames=[],
                    quarantined=True,
                )
                self._register(capture_id, record)
                records.append(record)
            return records
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    def preview(self, artifact_id: str, max_bytes: int = 64 * 1024) -> Dict[str, Any]:
        row = (
            self.case_store._connection()
            .execute("SELECT * FROM artifacts WHERE artifact_id = ?", (artifact_id,))
            .fetchone()
        )
        if not row:
            raise ValidationError(f"Unknown artifact_id: {artifact_id}")
        path = Path(row["path"])
        if not path.is_file() or not _is_relative_to(
            path.resolve(), self.case_store.artifact_root
        ):
            raise ArtifactError("Artifact path is outside quarantine")
        with path.open("rb") as stream:
            data = stream.read(min(max_bytes, config.response_bytes_limit))
        return {
            "artifact_id": artifact_id,
            "sha256": row["sha256"],
            "size_bytes": row["size_bytes"],
            "media_type": row["media_type"],
            "preview_hex": data.hex(),
            "preview_text": data.decode("utf-8", "replace"),
            "truncated": len(data) < row["size_bytes"],
            "quarantined": True,
        }

    def _register(self, capture_id: str, record: ArtifactRecord) -> None:
        connection = self.case_store._connection()
        connection.execute(
            "INSERT OR REPLACE INTO artifacts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.artifact_id,
                capture_id,
                record.sha256,
                record.path,
                record.size_bytes,
                record.media_type,
                record.source_protocol,
                "[]",
            ),
        )
        connection.commit()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent.resolve())
        return True
    except ValueError:
        return False
