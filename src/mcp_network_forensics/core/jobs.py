"""Bounded background analysis jobs."""

from __future__ import annotations

import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional

from ..config import config
from ..models.forensics import JobStatus


@dataclass
class _Job:
    status: JobStatus
    future: Optional[Future] = None
    cancel_event: threading.Event = field(default_factory=threading.Event)


class JobManager:
    """Run at most the configured number of disk-heavy jobs."""

    def __init__(self, max_workers: Optional[int] = None) -> None:
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers or config.max_concurrent_jobs
        )
        self._jobs: Dict[str, _Job] = {}
        self._lock = threading.Lock()

    def submit(
        self,
        capture_id: str,
        operation: str,
        task: Callable[[threading.Event, str], object],
    ) -> JobStatus:
        job_id = f"job_{uuid.uuid4().hex[:16]}"
        event = threading.Event()
        status = JobStatus(
            job_id=job_id, capture_id=capture_id, operation=operation, status="queued"
        )
        job = _Job(status=status, cancel_event=event)
        with self._lock:
            self._jobs[job_id] = job
        job.future = self._executor.submit(self._run, job, task)
        return status

    def update_progress(
        self,
        job_id: str,
        progress: float,
        message: Optional[str] = None,
        rows: Optional[int] = None,
    ) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job.status.progress = max(0.0, min(1.0, progress))
            if message is not None:
                job.status.message = message
            if rows is not None:
                job.status.rows_processed = rows

    def finish_message(self, job_id: str, message: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job:
                job.status.message = message

    def get(self, job_id: str) -> JobStatus:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                raise KeyError(job_id)
            return job.status.model_copy(deep=True)

    def cancel(self, job_id: str) -> JobStatus:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                raise KeyError(job_id)
            job.cancel_event.set()
            if job.future and job.future.cancel():
                job.status.status = "cancelled"
            elif job.status.status in {"queued", "running"}:
                job.status.status = "cancelling"
            return job.status.model_copy(deep=True)

    def _run(self, job: _Job, task: Callable[[threading.Event, str], object]) -> None:
        with self._lock:
            job.status.status = "running"
            job.status.message = "Analysis started"
        try:
            task(job.cancel_event, job.status.job_id)
            with self._lock:
                job.status.status = (
                    "cancelled" if job.cancel_event.is_set() else "completed"
                )
                job.status.progress = 1.0
                job.status.message = "Analysis completed"
        except Exception as exc:
            with self._lock:
                job.status.status = (
                    "cancelled" if job.cancel_event.is_set() else "failed"
                )
                job.status.error = str(exc)
                job.status.message = "Analysis failed"


jobs = JobManager()
