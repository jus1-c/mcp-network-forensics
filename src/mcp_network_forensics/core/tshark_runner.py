"""Bounded, deterministic execution of Wireshark command-line tools."""

from __future__ import annotations

import csv
import hashlib
import logging
import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence

from ..config import config
from ..exceptions import CaptureError, FilterError, TsharkNotFoundError

logger = logging.getLogger(__name__)


@dataclass
class CommandResult:
    """Bounded result from one external command."""

    stdout: str = ""
    stderr: str = ""
    returncode: int = 0
    duration_seconds: float = 0.0
    truncated: bool = False
    timed_out: bool = False
    command_fingerprint: str = ""
    warnings: List[str] = field(default_factory=list)


class TsharkRunner:
    """Run tshark without buffering unbounded output in the coordinator."""

    def __init__(
        self,
        tshark_path: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        max_output_bytes: Optional[int] = None,
    ) -> None:
        self.tshark_path = tshark_path or config.tshark_path or shutil.which("tshark")
        if not self.tshark_path or not Path(self.tshark_path).exists():
            raise TsharkNotFoundError(
                "tshark not found. Install Wireshark or set TSHARK_PATH."
            )
        self.timeout_seconds = timeout_seconds or config.timeout_seconds
        self.max_output_bytes = max_output_bytes or config.response_bytes_limit

    def version(self) -> str:
        result = self._run(
            ["--version"], timeout_seconds=20, max_output_bytes=64 * 1024
        )
        if result.returncode != 0:
            raise CaptureError(result.stderr or "Unable to determine tshark version")
        return result.stdout.splitlines()[0].strip() if result.stdout else "unknown"

    def run(
        self,
        args: Sequence[str],
        *,
        timeout_seconds: Optional[int] = None,
        max_output_bytes: Optional[int] = None,
    ) -> CommandResult:
        """Run an internal command with an explicit argument vector."""
        return self._run(
            list(args),
            timeout_seconds=timeout_seconds or self.timeout_seconds,
            max_output_bytes=max_output_bytes or self.max_output_bytes,
            include_read_file=False,
        )

    def command_fingerprint(self, args: Sequence[str]) -> str:
        payload = "\0".join([self.tshark_path, *args]).encode("utf-8", "replace")
        return hashlib.sha256(payload).hexdigest()[:16]

    def iter_lines(
        self,
        pcap_file: str,
        args: Sequence[str],
        *,
        timeout_seconds: Optional[int] = None,
        max_lines: Optional[int] = None,
        max_output_bytes: Optional[int] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Iterator[str]:
        """Yield stdout lines and terminate the process on any resource bound."""
        command = self._build_command(pcap_file, args)
        process = self._start(command)
        stderr_buffer: List[str] = []
        stderr_thread = threading.Thread(
            target=self._drain_stderr,
            args=(process.stderr, stderr_buffer),
            daemon=True,
        )
        stderr_thread.start()
        start = time.monotonic()
        output_bytes = 0
        lines = 0
        limit = max_output_bytes or self.max_output_bytes
        timeout = timeout_seconds or self.timeout_seconds
        timed_out = threading.Event()
        cancelled = threading.Event()

        def stop_on_timeout() -> None:
            timed_out.set()
            self._terminate(process)

        timeout_timer = threading.Timer(timeout, stop_on_timeout)
        timeout_timer.daemon = True
        timeout_timer.start()
        cancel_thread: Optional[threading.Thread] = None
        cancel_stop: Optional[threading.Event] = None
        if cancel_event is not None:
            cancel_stop = threading.Event()

            def stop_on_cancel() -> None:
                while not cancel_stop.is_set():
                    if cancel_event.is_set() and process.poll() is None:
                        cancelled.set()
                        self._terminate(process)
                        return
                    cancel_stop.wait(0.05)

            cancel_thread = threading.Thread(target=stop_on_cancel, daemon=True)
            cancel_thread.start()
        try:
            assert process.stdout is not None
            for raw_line in process.stdout:
                if cancelled.is_set() or (cancel_event and cancel_event.is_set()):
                    self._terminate(process)
                    raise CaptureError("tshark operation cancelled")
                if timed_out.is_set() or time.monotonic() - start > timeout:
                    self._terminate(process)
                    raise CaptureError(f"tshark command timed out after {timeout}s")
                output_bytes += len(raw_line.encode("utf-8", "replace"))
                if output_bytes > limit:
                    self._terminate(process)
                    raise CaptureError(
                        f"tshark output exceeded configured limit of {limit} bytes"
                    )
                if max_lines is not None and lines >= max_lines:
                    self._terminate(process)
                    return
                lines += 1
                yield raw_line.rstrip("\r\n")
            remaining = max(0.0, timeout - (time.monotonic() - start))
            if timed_out.is_set():
                raise CaptureError(f"tshark command timed out after {timeout}s")
            if cancelled.is_set() or (cancel_event and cancel_event.is_set()):
                raise CaptureError("tshark operation cancelled")
            try:
                returncode = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired as exc:
                self._terminate(process)
                raise CaptureError(
                    f"tshark command timed out after {timeout}s"
                ) from exc
            if returncode != 0:
                message = "\n".join(stderr_buffer).strip()
                raise FilterError(message or f"tshark exited with status {returncode}")
        finally:
            timeout_timer.cancel()
            if cancel_stop is not None:
                cancel_stop.set()
            if cancel_thread is not None:
                cancel_thread.join(timeout=0.1)
            if process.poll() is None:
                self._terminate(process)
            stderr_thread.join(timeout=1)

    def fields(
        self,
        pcap_file: str,
        fields: Sequence[str],
        *,
        display_filter: Optional[str] = None,
        packet_limit: Optional[int] = None,
        max_output_bytes: Optional[int] = None,
        timeout_seconds: Optional[int] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Iterator[Dict[str, Optional[str]]]:
        """Stream a stable TSV field projection using Python's CSV parser."""
        # TShark's default field separator is a literal tab.  Do not pass the
        # human-oriented ``separator=\\t`` spelling: recent Wireshark builds
        # interpret it as two characters and collapse all requested columns.
        args: List[str] = ["-n", "-T", "fields", "-E", "header=n"]
        args.extend(["-E", "quote=d", "-E", "occurrence=a", "-E", "aggregator=,"])
        for field_name in fields:
            args.extend(["-e", field_name])
        if display_filter:
            args.extend(["-Y", display_filter])
        if packet_limit and not display_filter:
            args.extend(["-c", str(packet_limit)])

        for line in self.iter_lines(
            pcap_file,
            args,
            timeout_seconds=timeout_seconds,
            max_lines=packet_limit,
            max_output_bytes=max_output_bytes,
            cancel_event=cancel_event,
        ):
            if not line:
                continue
            row = next(csv.reader([line], delimiter="\t", quotechar='"'), [])
            row.extend([""] * (len(fields) - len(row)))
            yield {
                field_name: value if value != "" else None
                for field_name, value in zip(fields, row[: len(fields)])
            }

    def json_packets(
        self,
        pcap_file: str,
        *,
        display_filter: Optional[str] = None,
        packet_limit: Optional[int] = None,
        protocols: Optional[str] = None,
        max_output_bytes: Optional[int] = None,
    ) -> object:
        args: List[str] = ["-n", "-T", "json"]
        if protocols:
            args.extend(["-J", protocols])
        if display_filter:
            args.extend(["-Y", display_filter])
        if packet_limit and not display_filter:
            args.extend(["-c", str(packet_limit)])
        result = self._run(
            ["-r", pcap_file, *args],
            timeout_seconds=self.timeout_seconds,
            max_output_bytes=max_output_bytes or self.max_output_bytes,
            include_read_file=False,
        )
        if result.returncode != 0:
            raise CaptureError(result.stderr or "tshark JSON export failed")
        import json

        try:
            return json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise CaptureError("tshark returned invalid JSON") from exc

    def validate_filter(self, pcap_file: str, display_filter: str) -> None:
        """Ask tshark to parse a filter; zero matching packets is still valid."""
        args = [
            "-n",
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-Y",
            display_filter,
            "-c",
            "1",
        ]
        result = self._run(
            ["-r", pcap_file, *args],
            timeout_seconds=self.timeout_seconds,
            max_output_bytes=32 * 1024,
            include_read_file=False,
        )
        if result.returncode != 0:
            raise FilterError(result.stderr.strip() or "Invalid display filter")

    def _build_command(self, pcap_file: str, args: Sequence[str]) -> List[str]:
        command = [self.tshark_path, "-r", pcap_file]
        command.extend(self._prepare_args(args))
        return command

    @staticmethod
    def _prepare_args(args: Sequence[str]) -> List[str]:
        """Apply deterministic Wireshark settings to every command path."""
        prepared = list(args)
        if "--version" not in prepared:
            if not config.name_resolution and "-n" not in prepared:
                prepared.insert(0, "-n")
            if config.wireshark_profile and "-C" not in prepared:
                prepared[0:0] = ["-C", config.wireshark_profile]
        return prepared

    def _start(self, command: Sequence[str]) -> subprocess.Popen[str]:
        logger.debug(
            "Starting tshark operation %s", self.command_fingerprint(command[2:])
        )
        kwargs: Dict[str, object] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
            "shell": False,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        else:
            kwargs["start_new_session"] = True
        return subprocess.Popen(list(command), **kwargs)  # type: ignore[arg-type]

    def _run(
        self,
        args: Sequence[str],
        *,
        timeout_seconds: int,
        max_output_bytes: int,
        include_read_file: bool = True,
    ) -> CommandResult:
        prepared_args = self._prepare_args(args)
        command = [self.tshark_path, *prepared_args]
        process = self._start(command)
        stderr_buffer: List[str] = []
        stderr_thread = threading.Thread(
            target=self._drain_stderr,
            args=(process.stderr, stderr_buffer),
            daemon=True,
        )
        stderr_thread.start()
        stdout_parts: List[str] = []
        output_bytes = 0
        start = time.monotonic()
        timed_out = threading.Event()

        def stop_on_timeout() -> None:
            timed_out.set()
            self._terminate(process)

        timeout_timer = threading.Timer(timeout_seconds, stop_on_timeout)
        timeout_timer.daemon = True
        timeout_timer.start()
        try:
            assert process.stdout is not None
            for raw_line in process.stdout:
                output_bytes += len(raw_line.encode("utf-8", "replace"))
                if output_bytes > max_output_bytes:
                    self._terminate(process)
                    return CommandResult(
                        stdout="".join(stdout_parts),
                        stderr="output limit exceeded",
                        returncode=-1,
                        duration_seconds=time.monotonic() - start,
                        truncated=True,
                        command_fingerprint=self.command_fingerprint(prepared_args),
                    )
                stdout_parts.append(raw_line)
                if timed_out.is_set() or time.monotonic() - start > timeout_seconds:
                    self._terminate(process)
                    return CommandResult(
                        stdout="".join(stdout_parts),
                        stderr="timeout",
                        returncode=-1,
                        duration_seconds=time.monotonic() - start,
                        timed_out=True,
                        command_fingerprint=self.command_fingerprint(prepared_args),
                    )
            try:
                returncode = process.wait(
                    timeout=max(0.1, timeout_seconds - (time.monotonic() - start))
                )
            except subprocess.TimeoutExpired:
                self._terminate(process)
                returncode = -1
            return CommandResult(
                stdout="".join(stdout_parts),
                stderr="\n".join(stderr_buffer)[: config.max_stderr_bytes],
                returncode=returncode,
                duration_seconds=time.monotonic() - start,
                command_fingerprint=self.command_fingerprint(prepared_args),
                timed_out=timed_out.is_set(),
                warnings=list(stderr_buffer),
            )
        finally:
            timeout_timer.cancel()
            if process.poll() is None:
                self._terminate(process)
            stderr_thread.join(timeout=1)

    @staticmethod
    def _drain_stderr(stream: Optional[object], buffer: List[str]) -> None:
        if stream is None:
            return
        for line in stream:  # type: ignore[union-attr]
            if sum(len(item) for item in buffer) < config.max_stderr_bytes:
                buffer.append(str(line).rstrip())

    @staticmethod
    def _terminate(process: subprocess.Popen[str]) -> None:
        try:
            if os.name != "nt":
                import signal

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


def get_runner() -> TsharkRunner:
    """Create a runner using current application configuration."""
    return TsharkRunner()
