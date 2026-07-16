"""Safe, offline adapters for optional Zeek, Suricata, and YARA tooling.

The adapters deliberately expose a small fixed command surface.  They never
accept an arbitrary argument vector, never enable network capture, and return
bounded normalized records instead of forwarding tool output directly to MCP.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..config import config
from ..exceptions import JobError, ValidationError
from ..utils.validators import validate_file_path


PLUGIN_RESULT_SCHEMA = "mcp-network-forensics.plugin-result.v1"
DEFAULT_MAX_RECORDS = 1000
DEFAULT_MAX_FILES = 10000
_MANIFEST_DIR = Path(__file__).with_name("manifests")


@dataclass
class _CommandResult:
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False


def builtin_plugin_descriptors() -> List[Dict[str, Any]]:
    """Describe built-in integrations without claiming their binaries exist."""
    env_names = {
        "zeek": ("zeek", "ZEEK_PATH"),
        "suricata": ("suricata", "SURICATA_PATH"),
        "yara": ("yara", "YARA_PATH"),
    }
    descriptors: List[Dict[str, Any]] = []
    for manifest_path in sorted(_MANIFEST_DIR.glob("*.json")):
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        plugin_id = str(manifest["plugin_id"])
        executable, env_name = env_names[plugin_id]
        manifest["manifest_path"] = str(manifest_path)
        manifest["capability"] = _tool_capability(executable, env_name)
        descriptors.append(manifest)
    return descriptors


def run_zeek(
    pcap_path: str,
    *,
    max_records: int = DEFAULT_MAX_RECORDS,
    tool_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Run Zeek against one local PCAP and normalize its JSON log files."""
    capture = validate_file_path(pcap_path)
    _validate_record_limit(max_records)
    resolved_tool = _resolve_tool(tool_path, "ZEEK_PATH", "zeek")
    if resolved_tool is None:
        return _unavailable("zeek", "ZEEK_PATH")

    output_root = _plugin_workspace("zeek")
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="run-", dir=str(output_root)) as log_dir:
        args = [
            resolved_tool,
            "-r",
            str(capture),
            "LogAscii::use_json=T",
            f"Log::default_logdir={log_dir}",
        ]
        command = _run_external(args, cwd=Path(log_dir), plugin_id="zeek")
        records, warnings, truncated = _read_zeek_logs(
            Path(log_dir), max_records=max_records
        )
    warnings.extend(_command_warnings(command))
    status = "completed" if command.returncode == 0 else "failed"
    if command.timed_out:
        status = "failed"
    return _result(
        "zeek",
        status=status,
        input_path=str(capture),
        records=records,
        warnings=warnings,
        truncated=truncated,
        error=(command.stderr.strip() or None) if status == "failed" else None,
        duration_seconds=time.monotonic() - started,
        tool_path=resolved_tool,
    )


def parse_zeek_logs(
    log_directory: str, *, max_records: int = DEFAULT_MAX_RECORDS
) -> Dict[str, Any]:
    """Parse an existing Zeek JSON log directory without executing Zeek."""
    _validate_record_limit(max_records)
    directory = _validate_directory(log_directory)
    records, warnings, truncated = _read_zeek_logs(directory, max_records=max_records)
    return _result(
        "zeek",
        status="completed",
        input_path=str(directory),
        records=records,
        warnings=warnings,
        truncated=truncated,
        tool_path=None,
    )


def run_suricata(
    pcap_path: str,
    *,
    config_path: Optional[str] = None,
    rule_path: Optional[str] = None,
    max_records: int = DEFAULT_MAX_RECORDS,
    tool_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Run Suricata in offline PCAP mode and normalize EVE JSON events."""
    capture = validate_file_path(pcap_path)
    _validate_record_limit(max_records)
    resolved_tool = _resolve_tool(tool_path, "SURICATA_PATH", "suricata")
    if resolved_tool is None:
        return _unavailable("suricata", "SURICATA_PATH")

    resolved_config = _optional_file(config_path, "SURICATA_CONFIG")
    if resolved_config is None:
        return _unavailable(
            "suricata",
            "SURICATA_CONFIG",
            "A Suricata YAML configuration is required for deterministic EVE output",
        )
    resolved_rules = _validate_optional_file(rule_path, "rule_path")
    output_root = _plugin_workspace("suricata")
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="run-", dir=str(output_root)) as log_dir:
        args = [
            resolved_tool,
            "-c",
            str(resolved_config),
            "-r",
            str(capture),
            "-l",
            log_dir,
        ]
        if resolved_rules is not None:
            args.extend(["-S", str(resolved_rules)])
        command = _run_external(args, cwd=Path(log_dir), plugin_id="suricata")
        records, alerts, warnings, truncated = _read_suricata_logs(
            Path(log_dir), max_records=max_records
        )
    warnings.extend(_command_warnings(command))
    status = "completed" if command.returncode == 0 else "failed"
    return _result(
        "suricata",
        status=status,
        input_path=str(capture),
        records=records,
        alerts=alerts,
        warnings=warnings,
        truncated=truncated,
        error=(command.stderr.strip() or None) if status == "failed" else None,
        duration_seconds=time.monotonic() - started,
        tool_path=resolved_tool,
        config_path=str(resolved_config),
    )


def parse_suricata_eve(
    log_directory: str, *, max_records: int = DEFAULT_MAX_RECORDS
) -> Dict[str, Any]:
    """Parse existing Suricata EVE JSON files without executing Suricata."""
    _validate_record_limit(max_records)
    directory = _validate_directory(log_directory)
    records, alerts, warnings, truncated = _read_suricata_logs(
        directory, max_records=max_records
    )
    return _result(
        "suricata",
        status="completed",
        input_path=str(directory),
        records=records,
        alerts=alerts,
        warnings=warnings,
        truncated=truncated,
        tool_path=None,
    )


def run_yara(
    target_path: str,
    rules_path: str,
    *,
    recursive: bool = True,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_files: int = DEFAULT_MAX_FILES,
    tool_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Scan extracted artifacts with YARA using a bounded scan list."""
    target = _validate_directory_or_file(target_path)
    rules = _validate_rule_file(rules_path)
    _validate_record_limit(max_records)
    if max_files <= 0 or max_files > DEFAULT_MAX_FILES:
        raise ValidationError(f"max_files must be between 1 and {DEFAULT_MAX_FILES}")
    resolved_tool = _resolve_tool(tool_path, "YARA_PATH", "yara")
    if resolved_tool is None:
        return _unavailable("yara", "YARA_PATH")

    files, warnings = _collect_scan_files(
        target, recursive=recursive, max_files=max_files
    )
    output_root = _plugin_workspace("yara")
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="run-", dir=str(output_root)) as work_dir:
        scan_list = Path(work_dir) / "scan-list.txt"
        scan_list.write_text("\n".join(str(path) for path in files), encoding="utf-8")
        args = [
            resolved_tool,
            "-a",
            str(config.timeout_seconds),
            str(rules),
            "--scan-list",
            str(scan_list),
        ]
        command = _run_external(args, cwd=Path(work_dir), plugin_id="yara")
    matches, parse_warnings = _parse_yara_stdout(command.stdout, max_records)
    warnings.extend(parse_warnings)
    warnings.extend(_command_warnings(command))
    # YARA uses return code 1 for a successful scan with no matches.
    status = "completed" if command.returncode in (0, 1) else "failed"
    truncated = len(matches) >= max_records and command.returncode in (0, 1)
    return _result(
        "yara",
        status=status,
        input_path=str(target),
        records=matches,
        warnings=warnings,
        truncated=truncated,
        error=(command.stderr.strip() or None) if status == "failed" else None,
        duration_seconds=time.monotonic() - started,
        tool_path=resolved_tool,
        rules_path=str(rules),
        scanned_files=len(files),
    )


def parse_yara_output(
    output: str, *, max_records: int = DEFAULT_MAX_RECORDS
) -> List[Dict[str, Any]]:
    """Parse standard ``yara`` match lines for fixture and offline use."""
    _validate_record_limit(max_records)
    matches, _ = _parse_yara_stdout(output, max_records)
    return matches


def _read_zeek_logs(
    directory: Path, *, max_records: int
) -> Tuple[List[Dict[str, Any]], List[str], bool]:
    records: List[Dict[str, Any]] = []
    warnings: List[str] = []
    truncated = False
    total_bytes = 0
    for path in sorted(directory.glob("*.log")):
        if path.is_symlink() or not _is_relative_to(
            path.resolve(), directory.resolve()
        ):
            warnings.append(f"Skipped unsafe Zeek log path: {path.name}")
            continue
        try:
            stream = path.open("rb")
        except OSError as exc:
            warnings.append(f"Unable to read {path.name}: {exc}")
            continue
        with stream:
            for raw_line in stream:
                total_bytes += len(raw_line)
                if total_bytes > config.extraction_bytes_limit:
                    warnings.append("Zeek log bytes exceeded extraction budget")
                    truncated = True
                    return records, warnings, truncated
                if len(records) >= max_records:
                    truncated = True
                    return records, warnings, truncated
                line = raw_line.decode("utf-8", "replace").strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    warnings.append(f"Ignored malformed JSON in {path.name}")
                    continue
                if not isinstance(value, dict):
                    warnings.append(f"Ignored non-object JSON in {path.name}")
                    continue
                records.append(_normalize_zeek(path.stem, value))
    return records, warnings, truncated


def _read_suricata_logs(
    directory: Path, *, max_records: int
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str], bool]:
    records: List[Dict[str, Any]] = []
    alerts: List[Dict[str, Any]] = []
    warnings: List[str] = []
    truncated = False
    total_bytes = 0
    paths = sorted(directory.glob("eve*.json"))
    if not paths:
        warnings.append("No eve*.json file was produced")
    for path in paths:
        if path.is_symlink() or not _is_relative_to(
            path.resolve(), directory.resolve()
        ):
            warnings.append(f"Skipped unsafe Suricata log path: {path.name}")
            continue
        try:
            stream = path.open("rb")
        except OSError as exc:
            warnings.append(f"Unable to read {path.name}: {exc}")
            continue
        with stream:
            for raw_line in stream:
                total_bytes += len(raw_line)
                if total_bytes > config.extraction_bytes_limit:
                    warnings.append("Suricata EVE bytes exceeded extraction budget")
                    truncated = True
                    return records, alerts, warnings, truncated
                if len(records) >= max_records:
                    truncated = True
                    return records, alerts, warnings, truncated
                line = raw_line.decode("utf-8", "replace").strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    warnings.append(f"Ignored malformed JSON in {path.name}")
                    continue
                if not isinstance(value, dict):
                    warnings.append(f"Ignored non-object JSON in {path.name}")
                    continue
                record = _normalize_suricata(value)
                records.append(record)
                if record["event_type"] == "alert":
                    alerts.append(record)
    return records, alerts, warnings, truncated


def _normalize_zeek(log_name: str, value: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "source": "zeek",
        "log": log_name,
        "kind": log_name,
        "timestamp": _number(value.get("ts")),
        "uid": value.get("uid"),
        "src_ip": value.get("id.orig_h"),
        "dst_ip": value.get("id.resp_h"),
        "src_port": value.get("id.orig_p"),
        "dst_port": value.get("id.resp_p"),
        "proto": value.get("proto"),
        "service": value.get("service"),
        "domain": value.get("query") or value.get("host") or value.get("server_name"),
        "url": value.get("uri") or value.get("url"),
        "signature": value.get("note") or value.get("name"),
        "fields": value,
    }


def _normalize_suricata(value: Dict[str, Any]) -> Dict[str, Any]:
    alert = value.get("alert") if isinstance(value.get("alert"), dict) else {}
    return {
        "source": "suricata",
        "event_type": value.get("event_type"),
        "timestamp": value.get("timestamp"),
        "frame_number": value.get("pcap_cnt"),
        "src_ip": value.get("src_ip"),
        "dst_ip": value.get("dest_ip"),
        "src_port": value.get("src_port"),
        "dst_port": value.get("dest_port"),
        "proto": value.get("proto"),
        "flow_id": value.get("flow_id"),
        "signature": alert.get("signature"),
        "signature_id": alert.get("signature_id"),
        "category": alert.get("category"),
        "severity": alert.get("severity"),
        "action": alert.get("action"),
        "fields": value,
    }


def _parse_yara_stdout(
    output: str, max_records: int
) -> Tuple[List[Dict[str, Any]], List[str]]:
    matches: List[Dict[str, Any]] = []
    warnings: List[str] = []
    for line in output.splitlines():
        if len(matches) >= max_records:
            break
        value = line.strip()
        if not value:
            continue
        parts = value.split(maxsplit=1)
        if len(parts) != 2:
            warnings.append("Ignored malformed YARA output line")
            continue
        matches.append({"source": "yara", "rule": parts[0], "target_path": parts[1]})
    return matches, warnings


def _collect_scan_files(
    target: Path, *, recursive: bool, max_files: int
) -> Tuple[List[Path], List[str]]:
    warnings: List[str] = []
    if target.is_file():
        if target.stat().st_size > config.max_file_size:
            raise ValidationError("YARA target exceeds configured file-size limit")
        return [target], warnings
    files: List[Path] = []
    iterator: Iterable[Path]
    iterator = target.rglob("*") if recursive else target.glob("*")
    for path in sorted(iterator):
        if path.is_symlink():
            warnings.append(f"Skipped symlink artifact: {path}")
            continue
        if not path.is_file() or not _is_relative_to(path.resolve(), target.resolve()):
            continue
        if path.stat().st_size > config.max_file_size:
            warnings.append(f"Skipped oversized artifact: {path}")
            continue
        if len(files) >= max_files:
            warnings.append(f"Artifact file list truncated at {max_files} files")
            break
        files.append(path.resolve())
    return files, warnings


def _resolve_tool(
    explicit_path: Optional[str], env_name: str, executable: str
) -> Optional[str]:
    candidate = explicit_path or os.getenv(env_name)
    if candidate:
        value = Path(candidate).expanduser()
        if value.is_symlink():
            return None
        path = value.resolve()
        return str(path) if path.is_file() else None
    return shutil.which(executable)


def _optional_file(path: Optional[str], env_name: str) -> Optional[Path]:
    candidate = path or os.getenv(env_name)
    return _validate_optional_file(candidate, env_name) if candidate else None


def _validate_optional_file(path: Optional[str], label: str) -> Optional[Path]:
    if not path:
        return None
    value = Path(path).expanduser()
    if value.is_symlink():
        raise ValidationError(f"{label} must not be a symbolic link")
    resolved = value.resolve()
    if not resolved.is_file():
        raise ValidationError(f"{label} is not a file: {path}")
    if resolved.stat().st_size > config.max_file_size:
        raise ValidationError(f"{label} exceeds configured file-size limit")
    return resolved


def _validate_rule_file(path: str) -> Path:
    value = _validate_optional_file(path, "rules_path")
    if value is None:
        raise ValidationError("rules_path is required")
    return value


def _validate_directory(path: str) -> Path:
    value = Path(path).expanduser()
    resolved = value.resolve()
    if not resolved.is_dir():
        raise ValidationError(f"Directory not found: {path}")
    return resolved


def _validate_directory_or_file(path: str) -> Path:
    value = Path(path).expanduser()
    resolved = value.resolve()
    if not resolved.is_dir() and not resolved.is_file():
        raise ValidationError(f"Target not found: {path}")
    if value.is_symlink():
        raise ValidationError("YARA target must not be a symbolic link")
    return resolved


def _plugin_workspace(plugin_id: str) -> Path:
    root = config.case_root.expanduser().resolve() / "plugin-work" / plugin_id
    root.mkdir(parents=True, exist_ok=True)
    return root


def _run_external(command: Sequence[str], cwd: Path, plugin_id: str) -> _CommandResult:
    """Run a fixed adapter command with timeout and POSIX resource limits."""
    started = time.monotonic()
    stdout_file = tempfile.TemporaryFile()
    stderr_file = tempfile.TemporaryFile()
    process: Optional[subprocess.Popen[bytes]] = None
    budget_stop = threading.Event()
    budget_reason: List[str] = []
    budget_thread: Optional[threading.Thread] = None
    try:
        process = subprocess.Popen(
            list(command),
            stdin=subprocess.DEVNULL,
            stdout=stdout_file,
            stderr=stderr_file,
            cwd=str(cwd),
            env=_safe_environment(cwd),
            shell=False,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            preexec_fn=_resource_limits if os.name != "nt" else None,
        )
        budget_thread = threading.Thread(
            target=_watch_process_budget,
            args=(
                process,
                stdout_file,
                stderr_file,
                cwd,
                budget_stop,
                budget_reason,
            ),
            daemon=True,
        )
        budget_thread.start()
        try:
            process.wait(timeout=config.timeout_seconds)
        except subprocess.TimeoutExpired:
            _terminate(process)
            return _CommandResult(
                returncode=-1,
                stdout="",
                stderr=f"{plugin_id} timed out after {config.timeout_seconds}s",
                duration_seconds=time.monotonic() - started,
                timed_out=True,
            )
        finally:
            budget_stop.set()
            if budget_thread is not None:
                budget_thread.join(timeout=1)
        stdout_file.seek(0)
        stderr_file.seek(0)
        stdout = stdout_file.read(config.response_bytes_limit + 1)
        stderr = stderr_file.read(config.max_stderr_bytes)
        if budget_reason:
            return _CommandResult(
                returncode=-1,
                stdout=stdout[: config.response_bytes_limit].decode("utf-8", "replace"),
                stderr=budget_reason[0],
                duration_seconds=time.monotonic() - started,
            )
        if len(stdout) > config.response_bytes_limit:
            return _CommandResult(
                returncode=-1,
                stdout=stdout[: config.response_bytes_limit].decode("utf-8", "replace"),
                stderr="plugin stdout exceeded response budget",
                duration_seconds=time.monotonic() - started,
            )
        return _CommandResult(
            returncode=process.returncode or 0,
            stdout=stdout.decode("utf-8", "replace"),
            stderr=stderr.decode("utf-8", "replace"),
            duration_seconds=time.monotonic() - started,
        )
    except OSError as exc:
        raise JobError(f"Unable to execute {plugin_id}: {exc}") from exc
    finally:
        budget_stop.set()
        if budget_thread is not None:
            budget_thread.join(timeout=1)
        if process is not None and process.poll() is None:
            _terminate(process)
        stdout_file.close()
        stderr_file.close()


def _watch_process_budget(
    process: subprocess.Popen[bytes],
    stdout_file: Any,
    stderr_file: Any,
    output_dir: Path,
    stop_event: threading.Event,
    reason: List[str],
) -> None:
    """Terminate a child as soon as captured or managed output exceeds budget."""
    while not stop_event.wait(0.05):
        if process.poll() is not None:
            return
        stdout_size = _file_size(stdout_file)
        stderr_size = _file_size(stderr_file)
        if stdout_size > config.response_bytes_limit:
            reason.append("plugin stdout exceeded response budget")
        elif stderr_size > config.max_stderr_bytes:
            reason.append("plugin stderr exceeded stderr budget")
        elif (
            _directory_size(output_dir, config.extraction_bytes_limit)
            > config.extraction_bytes_limit
        ):
            reason.append("plugin managed output exceeded extraction budget")
        if reason:
            _terminate(process)
            return


def _file_size(stream: Any) -> int:
    try:
        return int(os.fstat(stream.fileno()).st_size)
    except (AttributeError, OSError, ValueError):
        return 0


def _directory_size(directory: Path, stop_at: int) -> int:
    total = 0
    try:
        for path in directory.rglob("*"):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                total += path.stat().st_size
            except OSError:
                continue
            if total > stop_at:
                return total
    except OSError:
        return stop_at + 1
    return total


def _safe_environment(cwd: Path) -> Dict[str, str]:
    path = os.environ.get("PATH", "")
    return {
        "PATH": path,
        "HOME": str(cwd),
        "TMPDIR": str(cwd),
        "LANG": "C",
        "LC_ALL": "C",
        "PYTHONUNBUFFERED": "1",
    }


def _resource_limits() -> None:
    import resource

    resource.setrlimit(
        resource.RLIMIT_CPU, (config.timeout_seconds, config.timeout_seconds)
    )
    resource.setrlimit(
        resource.RLIMIT_AS,
        (config.plugin_memory_bytes, config.plugin_memory_bytes),
    )
    resource.setrlimit(
        resource.RLIMIT_FSIZE,
        (config.extraction_bytes_limit, config.extraction_bytes_limit),
    )


def _terminate(process: subprocess.Popen[bytes]) -> None:
    try:
        if os.name != "nt":
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
            process.wait(timeout=1)
    except (OSError, subprocess.TimeoutExpired):
        try:
            process.kill()
        except OSError:
            pass


def _result(
    plugin_id: str,
    *,
    status: str,
    input_path: str,
    records: List[Dict[str, Any]],
    warnings: List[str],
    truncated: bool,
    tool_path: Optional[str],
    duration_seconds: float = 0.0,
    alerts: Optional[List[Dict[str, Any]]] = None,
    error: Optional[str] = None,
    **extra: Any,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "schema": PLUGIN_RESULT_SCHEMA,
        "plugin": plugin_id,
        "status": status,
        "input_path": input_path,
        "tool_path": tool_path,
        "records": records,
        "record_count": len(records),
        "warnings": warnings,
        "truncated": truncated,
        "duration_seconds": round(duration_seconds, 6),
        "network_access": False,
    }
    if alerts is not None:
        result["alerts"] = alerts
        result["alert_count"] = len(alerts)
    if error:
        result["error"] = error
    result.update(extra)
    return result


def _unavailable(
    plugin_id: str, env_name: str, reason: Optional[str] = None
) -> Dict[str, Any]:
    return _result(
        plugin_id,
        status="unavailable",
        input_path="",
        records=[],
        warnings=[reason or f"Install {plugin_id} or set {env_name}"],
        truncated=False,
        tool_path=None,
    )


def _tool_capability(executable: str, env_name: str) -> Dict[str, Any]:
    path = _resolve_tool(None, env_name, executable)
    return {"available": path is not None, "path": path, "env": env_name}


def _command_warnings(command: _CommandResult) -> List[str]:
    if command.stderr.strip():
        return [command.stderr.strip()[: config.max_stderr_bytes]]
    return []


def _validate_record_limit(value: int) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValidationError("max_records must be a positive integer")
    if value > config.max_packets_per_request:
        raise ValidationError(
            f"max_records exceeds configured maximum: {config.max_packets_per_request}"
        )


def _number(value: Any) -> Any:
    if isinstance(value, (int, float)):
        return value
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return value


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent.resolve())
        return True
    except ValueError:
        return False
