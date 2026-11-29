"""In-memory tracker for background AI analyses (the Slow Path of the two-track pipeline).

Finished briefings live in the persistent cache; this only remembers which analyses are running, so that
duplicate requests do not start a second Gemini call and a polling client can learn the outcome.
"""

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Literal

JobStatus = Literal["pending", "done", "failed"]
StartResult = Literal["started", "already_pending", "full"]

MAX_PENDING_JOBS = 8
PENDING_TIMEOUT_SECONDS = 120.0
RETENTION_SECONDS = 300.0
MAX_TRACKED_JOBS = 256
TIMEOUT_MESSAGE = "AI 분석 시간이 초과되었습니다. 다시 시도하세요."


@dataclass(frozen=True)
class AnalysisJob:
    payload_hash: str
    status: JobStatus
    started_at: float
    finished_at: float | None = None
    error_status: int | None = None
    error_message: str | None = None
    response: dict | None = None
    pending_timeout: float | None = None  # per-job override for slow engines (e.g. hybrid); None = tracker default


class AnalysisJobTracker:
    def __init__(
        self,
        max_pending: int = MAX_PENDING_JOBS,
        pending_timeout: float = PENDING_TIMEOUT_SECONDS,
        retention: float = RETENTION_SECONDS,
        max_tracked: int = MAX_TRACKED_JOBS,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._max_pending = max_pending
        self._pending_timeout = pending_timeout
        self._retention = retention
        self._max_tracked = max_tracked
        self._clock = clock
        self._lock = threading.Lock()
        self._jobs: dict[str, AnalysisJob] = {}

    def try_start(self, payload_hash: str, pending_timeout: float | None = None) -> StartResult:
        with self._lock:
            self._expire_locked()
            existing = self._jobs.get(payload_hash)
            if existing and existing.status == "pending":
                return "already_pending"
            if sum(job.status == "pending" for job in self._jobs.values()) >= self._max_pending:
                return "full"
            self._jobs.pop(payload_hash, None)
            self._jobs[payload_hash] = AnalysisJob(payload_hash, "pending", self._clock(), pending_timeout=pending_timeout)
            return "started"

    def mark_done(self, payload_hash: str, response: dict | None = None) -> None:
        self._finish(payload_hash, status="done", response=response)

    def mark_failed(self, payload_hash: str, error_status: int, error_message: str) -> None:
        self._finish(payload_hash, status="failed", error_status=error_status, error_message=error_message)

    def fail_if_pending(self, payload_hash: str, error_status: int, error_message: str) -> bool:
        """Safety net for workers: closes a job that is still pending. Returns whether it had to."""
        with self._lock:
            job = self._jobs.get(payload_hash)
            if job is None or job.status != "pending":
                return False
            self._jobs[payload_hash] = replace(
                job, status="failed", finished_at=self._clock(), error_status=error_status, error_message=error_message
            )
            return True

    def get(self, payload_hash: str) -> AnalysisJob | None:
        with self._lock:
            self._expire_locked()
            return self._jobs.get(payload_hash)

    def _finish(self, payload_hash: str, **changes) -> None:
        with self._lock:
            job = self._jobs.get(payload_hash)
            if job is None:
                return
            self._jobs[payload_hash] = replace(job, finished_at=self._clock(), **changes)

    def _expire_locked(self) -> None:
        now = self._clock()
        for payload_hash, job in list(self._jobs.items()):
            if job.status == "pending" and now - job.started_at > (job.pending_timeout or self._pending_timeout):
                self._jobs[payload_hash] = replace(
                    job, status="failed", finished_at=now, error_status=504, error_message=TIMEOUT_MESSAGE
                )
            elif job.finished_at is not None and now - job.finished_at > self._retention:
                del self._jobs[payload_hash]
        while len(self._jobs) > self._max_tracked:
            oldest_finished = next((key for key, job in self._jobs.items() if job.status != "pending"), None)
            if oldest_finished is None:
                break
            del self._jobs[oldest_finished]
