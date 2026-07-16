"""Manifest-driven, subprocess-isolated plugin execution.

Plugins are discovered from an operator-controlled directory only.  An MCP
request can invoke an already-installed plugin, but cannot install executable
code or grant it network access.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from ..config import config
from ..exceptions import JobError, ValidationError


class PluginManifest(BaseModel):
    plugin_id: str
    version: str
    entrypoint: str
    plugin_type: str = "analyzer"
    api_version: str = "v1"
    sha256: Optional[str] = None
    network_access: bool = False
    max_output_bytes: int = Field(default=1024 * 1024, gt=0)
    timeout_seconds: int = Field(default=60, gt=0)
    max_memory_bytes: int = Field(default=512 * 1024 * 1024, gt=0)
    max_cpu_seconds: int = Field(default=60, gt=0)
    required_fields: List[str] = Field(default_factory=list)


class PluginRunner:
    """Run trusted, pre-registered JSONL plugins with bounded resources."""

    def __init__(self, plugin_root: Optional[Path] = None) -> None:
        self.plugin_root = (plugin_root or config.case_root / "plugins").resolve()

    def load_manifest(self, plugin_id: str) -> PluginManifest:
        if not plugin_id or "/" in plugin_id or "\\" in plugin_id or ".." in plugin_id:
            raise ValidationError("Invalid plugin_id")
        path = self.plugin_root / plugin_id / "manifest.json"
        if not path.is_file() or not _is_relative_to(path.resolve(), self.plugin_root):
            raise ValidationError(f"Unknown plugin: {plugin_id}")
        try:
            manifest = PluginManifest.model_validate_json(
                path.read_text(encoding="utf-8")
            )
        except (OSError, ValueError) as exc:
            raise ValidationError(f"Invalid plugin manifest: {plugin_id}") from exc
        entrypoint = (path.parent / manifest.entrypoint).resolve()
        if not entrypoint.is_file() or not _is_relative_to(entrypoint, path.parent):
            raise ValidationError("Plugin entrypoint escapes plugin directory")
        if manifest.sha256 and _sha256(entrypoint) != manifest.sha256:
            raise ValidationError("Plugin hash does not match manifest")
        return manifest

    def list_manifests(self) -> List[PluginManifest]:
        """List only valid manifests from the operator-controlled plugin root."""
        if not self.plugin_root.is_dir():
            return []
        manifests: List[PluginManifest] = []
        for path in sorted(self.plugin_root.glob("*/manifest.json")):
            try:
                manifests.append(self.load_manifest(path.parent.name))
            except ValidationError:
                continue
        return manifests

    def run(self, plugin_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        manifest = self.load_manifest(plugin_id)
        if manifest.network_access:
            raise ValidationError("Network-enabled plugins are disabled by default")
        plugin_dir = self.plugin_root / plugin_id
        entrypoint = (plugin_dir / manifest.entrypoint).resolve()
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONUNBUFFERED": "1"}
        with (
            tempfile.TemporaryFile() as stdout_file,
            tempfile.TemporaryFile() as stderr_file,
        ):
            process = subprocess.Popen(
                [str(entrypoint)],
                stdin=subprocess.PIPE,
                stdout=stdout_file,
                stderr=stderr_file,
                cwd=plugin_dir,
                env=env,
                preexec_fn=_resource_limits(manifest),
            )
            try:
                process.communicate(
                    input=(json.dumps(payload) + "\n").encode("utf-8"),
                    timeout=manifest.timeout_seconds,
                )
            except subprocess.TimeoutExpired as exc:
                process.kill()
                process.wait(timeout=2)
                raise JobError(f"Plugin timed out: {plugin_id}") from exc

            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout_bytes = stdout_file.read(manifest.max_output_bytes + 1)
            stderr_bytes = stderr_file.read(config.max_stderr_bytes)
        if len(stdout_bytes) > manifest.max_output_bytes:
            raise JobError(f"Plugin output exceeded limit: {plugin_id}")
        if process.returncode != 0:
            raise JobError(
                stderr_bytes.decode("utf-8", "replace").strip()
                or f"Plugin failed: {plugin_id}"
            )
        try:
            result = json.loads(stdout_bytes.decode("utf-8", "replace"))
        except json.JSONDecodeError as exc:
            raise JobError(f"Plugin returned invalid JSON: {plugin_id}") from exc
        if not isinstance(result, dict):
            raise JobError("Plugin result must be an object")
        return result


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


def _resource_limits(manifest: PluginManifest):
    """Apply best-effort POSIX CPU/RSS limits; timeout/output caps remain universal."""
    if os.name == "nt":
        return None
    import resource

    def limit() -> None:
        resource.setrlimit(
            resource.RLIMIT_CPU,
            (manifest.max_cpu_seconds, manifest.max_cpu_seconds),
        )
        resource.setrlimit(
            resource.RLIMIT_AS,
            (manifest.max_memory_bytes, manifest.max_memory_bytes),
        )
        resource.setrlimit(
            resource.RLIMIT_FSIZE,
            (manifest.max_output_bytes, manifest.max_output_bytes),
        )

    return limit
