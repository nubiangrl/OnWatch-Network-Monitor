"""
On Watch Network Monitor
Phase 33.2F - Validation Scheduler

File:
    services/validation_scheduler.py

Purpose:
    Schedule recurring validation runs without coupling scheduling logic to
    Flask, the Validation Matrix catalog, or provider implementation details.

Responsibilities:
    - Register recurring validation jobs
    - Support full-platform and module-specific schedules
    - Start, stop, pause, and resume the scheduler
    - Prevent overlapping executions
    - Run jobs immediately on demand
    - Track last-run, next-run, duration, outcome, and errors
    - Support optional post-run callbacks
    - Shut down gracefully
    - Remain disabled by default until explicitly started

Non-responsibilities:
    - Does not execute providers directly
    - Does not persist validation history
    - Does not calculate statistics or readiness
    - Does not expose Flask routes
    - Does not modify network devices, topology, or configuration

Integration model:
    The future Validation Matrix Orchestrator will provide a callable such as:

        def run_validation(module_id=None):
            return validation_matrix_service.run_all(module_id=module_id)

    The scheduler invokes that callable on the configured interval.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence


LOGGER = logging.getLogger(__name__)

ValidationRunCallable = Callable[..., Any]
PostRunCallable = Callable[["ValidationScheduledRun"], Any]


def utc_now() -> datetime:
    """Return the current UTC datetime."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return the current UTC time in RFC 3339 form."""
    return utc_now().isoformat().replace("+00:00", "Z")


def datetime_to_iso(value: Optional[datetime]) -> str:
    """Convert a datetime to a UTC RFC 3339 string."""
    if value is None:
        return ""

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class SchedulerState(str, Enum):
    """Lifecycle state of the scheduler service."""

    STOPPED = "STOPPED"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    SHUTDOWN = "SHUTDOWN"


class ScheduledJobState(str, Enum):
    """Current operational state of one validation job."""

    IDLE = "IDLE"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    DISABLED = "DISABLED"
    ERROR = "ERROR"


class ScheduledRunOutcome(str, Enum):
    """Outcome of one scheduled or manual job execution."""

    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    CANCELLED = "CANCELLED"


@dataclass
class ValidationSchedule:
    """Configuration and live state for one validation schedule."""

    job_id: str
    name: str
    interval_seconds: float
    module_id: str = ""
    enabled: bool = True
    run_immediately: bool = False
    prevent_overlap: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)
    next_run_at: str = ""
    last_run_at: str = ""
    last_completed_at: str = ""
    last_duration_ms: float = 0.0
    last_outcome: str = ""
    last_error: str = ""
    run_count: int = 0
    success_count: int = 0
    failure_count: int = 0
    skipped_count: int = 0
    state: ScheduledJobState = ScheduledJobState.IDLE

    def __post_init__(self) -> None:
        if not str(self.job_id).strip():
            raise ValueError("job_id is required")
        if not str(self.name).strip():
            raise ValueError("name is required")
        if float(self.interval_seconds) <= 0:
            raise ValueError("interval_seconds must be positive")

        self.interval_seconds = float(self.interval_seconds)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["state"] = self.state.value
        payload["metadata"] = dict(self.metadata)
        return payload


@dataclass(frozen=True)
class ValidationScheduledRun:
    """Immutable record of one scheduler-triggered validation run."""

    scheduled_run_id: str
    job_id: str
    job_name: str
    module_id: str
    triggered_by: str
    started_at: str
    completed_at: str
    duration_ms: float
    outcome: ScheduledRunOutcome
    result: Any = None
    error: str = ""
    exception_type: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["outcome"] = self.outcome.value
        payload["metadata"] = dict(self.metadata)
        return payload


class ValidationScheduler:
    """
    Thread-safe recurring scheduler for validation runs.

    The scheduler is disabled until start() is called. Jobs may be registered
    before or after the scheduler starts.
    """

    def __init__(
        self,
        run_callable: ValidationRunCallable,
        *,
        poll_interval_seconds: float = 1.0,
        post_run_callbacks: Optional[Iterable[PostRunCallable]] = None,
        history_limit: int = 500,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        if not callable(run_callable):
            raise TypeError("run_callable must be callable")
        if float(poll_interval_seconds) <= 0:
            raise ValueError("poll_interval_seconds must be positive")
        if history_limit < 1:
            raise ValueError("history_limit must be at least 1")

        self._run_callable = run_callable
        self._poll_interval_seconds = float(poll_interval_seconds)
        self._history_limit = int(history_limit)
        self._logger = logger or LOGGER

        self._lock = threading.RLock()
        self._wake_event = threading.Event()
        self._shutdown_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._state = SchedulerState.STOPPED
        self._jobs: Dict[str, ValidationSchedule] = {}
        self._active_job_ids: set[str] = set()
        self._history: List[ValidationScheduledRun] = []
        self._post_run_callbacks: List[PostRunCallable] = []

        for callback in post_run_callbacks or ():
            self.add_post_run_callback(callback)

    @property
    def state(self) -> SchedulerState:
        with self._lock:
            return self._state

    @property
    def poll_interval_seconds(self) -> float:
        return self._poll_interval_seconds

    def is_running(self) -> bool:
        with self._lock:
            return (
                self._state == SchedulerState.RUNNING
                and self._thread is not None
                and self._thread.is_alive()
            )

    # ------------------------------------------------------------------
    # Scheduler lifecycle
    # ------------------------------------------------------------------

    def start(self) -> Dict[str, Any]:
        """Start or resume the scheduler worker."""
        with self._lock:
            if self._state == SchedulerState.SHUTDOWN:
                raise RuntimeError(
                    "ValidationScheduler has been shut down and cannot restart"
                )

            if self._thread is not None and self._thread.is_alive():
                self._state = SchedulerState.RUNNING
                self._initialize_missing_next_runs()
                self._wake_event.set()
                return self.status()

            self._shutdown_event.clear()
            self._state = SchedulerState.RUNNING
            self._initialize_missing_next_runs()

            self._thread = threading.Thread(
                target=self._worker_loop,
                name="validation-scheduler",
                daemon=True,
            )
            self._thread.start()

        self._wake_event.set()
        return self.status()

    def pause(self) -> Dict[str, Any]:
        """Pause automatic execution without destroying jobs."""
        with self._lock:
            if self._state == SchedulerState.SHUTDOWN:
                raise RuntimeError("ValidationScheduler is shut down")
            self._state = SchedulerState.PAUSED

        self._wake_event.set()
        return self.status()

    def resume(self) -> Dict[str, Any]:
        """Resume automatic execution."""
        return self.start()

    def stop(
        self,
        *,
        wait: bool = True,
        timeout: Optional[float] = 10.0,
    ) -> Dict[str, Any]:
        """Stop the worker thread while preserving registered jobs."""
        with self._lock:
            if self._state == SchedulerState.SHUTDOWN:
                return self.status()

            thread = self._thread
            self._state = SchedulerState.STOPPED
            self._shutdown_event.set()
            self._wake_event.set()

        if wait and thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

        with self._lock:
            if self._thread is thread and (
                thread is None or not thread.is_alive()
            ):
                self._thread = None
            self._shutdown_event.clear()

        return self.status()

    def shutdown(
        self,
        *,
        wait: bool = True,
        timeout: Optional[float] = 10.0,
    ) -> Dict[str, Any]:
        """Permanently shut down this scheduler instance."""
        with self._lock:
            thread = self._thread
            self._state = SchedulerState.SHUTDOWN
            self._shutdown_event.set()
            self._wake_event.set()

        if wait and thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

        with self._lock:
            if self._thread is thread and (
                thread is None or not thread.is_alive()
            ):
                self._thread = None

        return self.status()

    # ------------------------------------------------------------------
    # Job management
    # ------------------------------------------------------------------

    def add_job(
        self,
        *,
        name: str,
        interval_seconds: float,
        module_id: Optional[str] = None,
        job_id: Optional[str] = None,
        enabled: bool = True,
        run_immediately: bool = False,
        prevent_overlap: bool = True,
        metadata: Optional[Mapping[str, Any]] = None,
        replace: bool = False,
    ) -> ValidationSchedule:
        """Register one recurring validation schedule."""
        resolved_job_id = (
            str(job_id).strip()
            if job_id
            else self._new_job_id(name)
        )

        schedule = ValidationSchedule(
            job_id=resolved_job_id,
            name=str(name).strip(),
            interval_seconds=float(interval_seconds),
            module_id=str(module_id or "").strip(),
            enabled=bool(enabled),
            run_immediately=bool(run_immediately),
            prevent_overlap=bool(prevent_overlap),
            metadata=dict(metadata or {}),
        )

        with self._lock:
            if (
                resolved_job_id in self._jobs
                and not replace
            ):
                raise ValueError(
                    f"Validation schedule already exists: {resolved_job_id}"
                )

            schedule.next_run_at = self._calculate_next_run(
                schedule,
                immediate=schedule.run_immediately,
            )
            schedule.state = (
                ScheduledJobState.IDLE
                if schedule.enabled
                else ScheduledJobState.DISABLED
            )
            self._jobs[resolved_job_id] = schedule

        self._wake_event.set()
        return schedule

    def update_job(
        self,
        job_id: str,
        *,
        name: Optional[str] = None,
        interval_seconds: Optional[float] = None,
        module_id: Optional[str] = None,
        enabled: Optional[bool] = None,
        run_immediately: Optional[bool] = None,
        prevent_overlap: Optional[bool] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> ValidationSchedule:
        """Update one existing validation schedule."""
        with self._lock:
            schedule = self._require_job(job_id)

            if name is not None:
                if not str(name).strip():
                    raise ValueError("name cannot be empty")
                schedule.name = str(name).strip()

            if interval_seconds is not None:
                if float(interval_seconds) <= 0:
                    raise ValueError(
                        "interval_seconds must be positive"
                    )
                schedule.interval_seconds = float(
                    interval_seconds
                )

            if module_id is not None:
                schedule.module_id = str(module_id).strip()

            if enabled is not None:
                schedule.enabled = bool(enabled)

            if run_immediately is not None:
                schedule.run_immediately = bool(run_immediately)

            if prevent_overlap is not None:
                schedule.prevent_overlap = bool(prevent_overlap)

            if metadata is not None:
                schedule.metadata = dict(metadata)

            schedule.updated_at = utc_now_iso()
            schedule.state = (
                ScheduledJobState.IDLE
                if schedule.enabled
                else ScheduledJobState.DISABLED
            )
            schedule.next_run_at = self._calculate_next_run(
                schedule,
                immediate=bool(
                    run_immediately
                    and schedule.run_immediately
                ),
            )

        self._wake_event.set()
        return schedule

    def remove_job(self, job_id: str) -> bool:
        """Remove one schedule if it is not currently running."""
        with self._lock:
            if job_id in self._active_job_ids:
                raise RuntimeError(
                    f"Cannot remove running validation job: {job_id}"
                )
            removed = self._jobs.pop(job_id, None)

        self._wake_event.set()
        return removed is not None

    def enable_job(self, job_id: str) -> ValidationSchedule:
        """Enable a schedule."""
        return self.update_job(job_id, enabled=True)

    def disable_job(self, job_id: str) -> ValidationSchedule:
        """Disable a schedule."""
        return self.update_job(job_id, enabled=False)

    def pause_job(self, job_id: str) -> ValidationSchedule:
        """Pause one job while keeping it registered."""
        with self._lock:
            schedule = self._require_job(job_id)
            schedule.enabled = False
            schedule.state = ScheduledJobState.PAUSED
            schedule.updated_at = utc_now_iso()
            schedule.next_run_at = ""

        self._wake_event.set()
        return schedule

    def resume_job(
        self,
        job_id: str,
        *,
        run_immediately: bool = False,
    ) -> ValidationSchedule:
        """Resume one paused or disabled job."""
        with self._lock:
            schedule = self._require_job(job_id)
            schedule.enabled = True
            schedule.state = ScheduledJobState.IDLE
            schedule.updated_at = utc_now_iso()
            schedule.next_run_at = self._calculate_next_run(
                schedule,
                immediate=run_immediately,
            )

        self._wake_event.set()
        return schedule

    def get_job(self, job_id: str) -> Optional[ValidationSchedule]:
        with self._lock:
            return self._jobs.get(job_id)

    def list_jobs(self) -> List[Dict[str, Any]]:
        """Return all registered jobs sorted by name and job ID."""
        with self._lock:
            schedules = list(self._jobs.values())

        schedules.sort(
            key=lambda value: (
                value.name.lower(),
                value.job_id,
            )
        )
        return [schedule.to_dict() for schedule in schedules]

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    def run_job_now(
        self,
        job_id: str,
        *,
        wait: bool = True,
        triggered_by: str = "manual",
    ) -> ValidationScheduledRun | threading.Thread:
        """
        Execute one registered job immediately.

        When wait=False, a daemon thread is returned.
        """
        with self._lock:
            schedule = self._require_job(job_id)

        if wait:
            return self._execute_job(
                schedule,
                triggered_by=triggered_by,
            )

        thread = threading.Thread(
            target=self._execute_job,
            kwargs={
                "schedule": schedule,
                "triggered_by": triggered_by,
            },
            name=f"validation-job-{job_id}",
            daemon=True,
        )
        thread.start()
        return thread

    def run_all_now(
        self,
        *,
        wait: bool = True,
        triggered_by: str = "manual_all",
    ) -> List[ValidationScheduledRun] | List[threading.Thread]:
        """Execute all enabled registered jobs immediately."""
        with self._lock:
            schedules = [
                schedule
                for schedule in self._jobs.values()
                if schedule.enabled
            ]

        schedules.sort(key=lambda value: value.job_id)

        if wait:
            return [
                self._execute_job(
                    schedule,
                    triggered_by=triggered_by,
                )
                for schedule in schedules
            ]

        threads: List[threading.Thread] = []

        for schedule in schedules:
            thread = self.run_job_now(
                schedule.job_id,
                wait=False,
                triggered_by=triggered_by,
            )
            assert isinstance(thread, threading.Thread)
            threads.append(thread)

        return threads

    def add_post_run_callback(
        self,
        callback: PostRunCallable,
    ) -> None:
        """Register a callback invoked after each completed run."""
        if not callable(callback):
            raise TypeError(
                "post-run callback must be callable"
            )

        with self._lock:
            if callback not in self._post_run_callbacks:
                self._post_run_callbacks.append(callback)

    def remove_post_run_callback(
        self,
        callback: PostRunCallable,
    ) -> bool:
        with self._lock:
            if callback not in self._post_run_callbacks:
                return False
            self._post_run_callbacks.remove(callback)
            return True

    # ------------------------------------------------------------------
    # Status and history
    # ------------------------------------------------------------------

    def status(self) -> Dict[str, Any]:
        """Return scheduler health and lifecycle status."""
        with self._lock:
            thread_alive = (
                self._thread is not None
                and self._thread.is_alive()
            )
            next_runs = [
                schedule.next_run_at
                for schedule in self._jobs.values()
                if schedule.enabled
                and schedule.next_run_at
            ]

            return {
                "state": self._state.value,
                "thread_alive": thread_alive,
                "poll_interval_seconds": (
                    self._poll_interval_seconds
                ),
                "jobs": len(self._jobs),
                "enabled_jobs": sum(
                    1
                    for schedule in self._jobs.values()
                    if schedule.enabled
                ),
                "active_jobs": sorted(
                    self._active_job_ids
                ),
                "history_entries": len(self._history),
                "next_run_at": min(next_runs)
                if next_runs
                else "",
                "generated_at": utc_now_iso(),
            }

    def history(
        self,
        *,
        job_id: Optional[str] = None,
        module_id: Optional[str] = None,
        outcome: Optional[
            ScheduledRunOutcome | str
        ] = None,
        limit: Optional[int] = None,
        newest_first: bool = True,
    ) -> List[Dict[str, Any]]:
        """Return scheduler-run history."""
        with self._lock:
            values = list(self._history)

        if job_id:
            values = [
                value
                for value in values
                if value.job_id == job_id
            ]

        if module_id:
            values = [
                value
                for value in values
                if value.module_id == module_id
            ]

        if outcome:
            normalized = (
                outcome.value
                if isinstance(
                    outcome,
                    ScheduledRunOutcome,
                )
                else str(outcome).upper()
            )
            values = [
                value
                for value in values
                if value.outcome.value == normalized
            ]

        values.sort(
            key=lambda value: value.started_at,
            reverse=newest_first,
        )

        if limit is not None:
            if limit < 0:
                raise ValueError("limit cannot be negative")
            values = values[:limit]

        return [value.to_dict() for value in values]

    # ------------------------------------------------------------------
    # Worker internals
    # ------------------------------------------------------------------

    def _worker_loop(self) -> None:
        self._logger.info(
            "Validation scheduler worker started"
        )

        try:
            while not self._shutdown_event.is_set():
                if self.state != SchedulerState.RUNNING:
                    self._wait_for_wake()
                    continue

                due_jobs = self._due_jobs()

                for schedule in due_jobs:
                    if self._shutdown_event.is_set():
                        break

                    worker = threading.Thread(
                        target=self._execute_job,
                        kwargs={
                            "schedule": schedule,
                            "triggered_by": "schedule",
                        },
                        name=(
                            f"validation-scheduled-"
                            f"{schedule.job_id}"
                        ),
                        daemon=True,
                    )
                    worker.start()

                self._wait_for_wake()
        finally:
            self._logger.info(
                "Validation scheduler worker stopped"
            )

    def _due_jobs(self) -> List[ValidationSchedule]:
        now = utc_now()
        due: List[ValidationSchedule] = []

        with self._lock:
            for schedule in self._jobs.values():
                if not schedule.enabled:
                    continue
                if schedule.job_id in self._active_job_ids:
                    continue

                next_run = self._parse_iso(
                    schedule.next_run_at
                )
                if next_run is None:
                    schedule.next_run_at = (
                        self._calculate_next_run(
                            schedule,
                            immediate=False,
                        )
                    )
                    continue

                if next_run <= now:
                    due.append(schedule)
                    schedule.next_run_at = (
                        self._calculate_next_run(
                            schedule,
                            immediate=False,
                            base_time=now,
                        )
                    )

        return due

    def _execute_job(
        self,
        schedule: ValidationSchedule,
        *,
        triggered_by: str,
    ) -> ValidationScheduledRun:
        job_id = schedule.job_id

        with self._lock:
            current = self._require_job(job_id)

            if (
                current.prevent_overlap
                and job_id in self._active_job_ids
            ):
                return self._record_skipped_overlap(
                    current,
                    triggered_by=triggered_by,
                )

            self._active_job_ids.add(job_id)
            current.state = ScheduledJobState.RUNNING
            current.last_run_at = utc_now_iso()
            current.last_error = ""

        scheduled_run_id = (
            f"scheduled-validation-"
            f"{uuid.uuid4().hex}"
        )
        started_at = utc_now_iso()
        started = time.perf_counter()

        try:
            kwargs: Dict[str, Any] = {}

            if current.module_id:
                kwargs["module_id"] = current.module_id

            result = self._run_callable(**kwargs)

            run = ValidationScheduledRun(
                scheduled_run_id=scheduled_run_id,
                job_id=current.job_id,
                job_name=current.name,
                module_id=current.module_id,
                triggered_by=str(triggered_by),
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=round(
                    (
                        time.perf_counter()
                        - started
                    )
                    * 1000.0,
                    3,
                ),
                outcome=ScheduledRunOutcome.SUCCESS,
                result=result,
                metadata=dict(current.metadata),
            )
        except Exception as exc:  # noqa: BLE001
            self._logger.exception(
                "Scheduled validation job '%s' failed",
                current.job_id,
            )
            run = ValidationScheduledRun(
                scheduled_run_id=scheduled_run_id,
                job_id=current.job_id,
                job_name=current.name,
                module_id=current.module_id,
                triggered_by=str(triggered_by),
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=round(
                    (
                        time.perf_counter()
                        - started
                    )
                    * 1000.0,
                    3,
                ),
                outcome=ScheduledRunOutcome.FAILED,
                result=None,
                error=f"{type(exc).__name__}: {exc}",
                exception_type=type(exc).__name__,
                metadata=dict(current.metadata),
            )

        self._finalize_run(run)
        return run

    def _record_skipped_overlap(
        self,
        schedule: ValidationSchedule,
        *,
        triggered_by: str,
    ) -> ValidationScheduledRun:
        now = utc_now_iso()

        run = ValidationScheduledRun(
            scheduled_run_id=(
                f"scheduled-validation-"
                f"{uuid.uuid4().hex}"
            ),
            job_id=schedule.job_id,
            job_name=schedule.name,
            module_id=schedule.module_id,
            triggered_by=str(triggered_by),
            started_at=now,
            completed_at=now,
            duration_ms=0.0,
            outcome=ScheduledRunOutcome.SKIPPED,
            result=None,
            error=(
                "Execution skipped because the previous "
                "run is still active."
            ),
            metadata=dict(schedule.metadata),
        )

        self._finalize_run(
            run,
            remove_active=False,
        )
        return run

    def _finalize_run(
        self,
        run: ValidationScheduledRun,
        *,
        remove_active: bool = True,
    ) -> None:
        with self._lock:
            schedule = self._jobs.get(run.job_id)

            if schedule is not None:
                schedule.last_completed_at = (
                    run.completed_at
                )
                schedule.last_duration_ms = (
                    run.duration_ms
                )
                schedule.last_outcome = (
                    run.outcome.value
                )
                schedule.run_count += 1

                if (
                    run.outcome
                    == ScheduledRunOutcome.SUCCESS
                ):
                    schedule.success_count += 1
                    schedule.state = (
                        ScheduledJobState.IDLE
                        if schedule.enabled
                        else ScheduledJobState.DISABLED
                    )
                    schedule.last_error = ""
                elif (
                    run.outcome
                    == ScheduledRunOutcome.SKIPPED
                ):
                    schedule.skipped_count += 1
                    schedule.state = (
                        ScheduledJobState.IDLE
                        if schedule.enabled
                        else ScheduledJobState.DISABLED
                    )
                    schedule.last_error = run.error
                else:
                    schedule.failure_count += 1
                    schedule.state = (
                        ScheduledJobState.ERROR
                    )
                    schedule.last_error = run.error

                schedule.updated_at = utc_now_iso()

                if (
                    schedule.enabled
                    and not schedule.next_run_at
                ):
                    schedule.next_run_at = (
                        self._calculate_next_run(
                            schedule,
                            immediate=False,
                        )
                    )

            if remove_active:
                self._active_job_ids.discard(
                    run.job_id
                )

            self._history.append(run)

            if len(self._history) > self._history_limit:
                self._history = self._history[
                    -self._history_limit:
                ]

            callbacks = list(
                self._post_run_callbacks
            )

        for callback in callbacks:
            try:
                callback(run)
            except Exception:  # noqa: BLE001
                self._logger.exception(
                    "Validation scheduler post-run "
                    "callback failed"
                )

    def _wait_for_wake(self) -> None:
        self._wake_event.wait(
            timeout=self._poll_interval_seconds
        )
        self._wake_event.clear()

    def _initialize_missing_next_runs(self) -> None:
        for schedule in self._jobs.values():
            if schedule.enabled and not schedule.next_run_at:
                schedule.next_run_at = (
                    self._calculate_next_run(
                        schedule,
                        immediate=schedule.run_immediately,
                    )
                )

    @staticmethod
    def _calculate_next_run(
        schedule: ValidationSchedule,
        *,
        immediate: bool,
        base_time: Optional[datetime] = None,
    ) -> str:
        base = base_time or utc_now()
        next_run = (
            base
            if immediate
            else base
            + timedelta(
                seconds=schedule.interval_seconds
            )
        )
        return datetime_to_iso(next_run)

    @staticmethod
    def _parse_iso(
        value: str,
    ) -> Optional[datetime]:
        text = str(value or "").strip()
        if not text:
            return None

        try:
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None

        if parsed.tzinfo is None:
            parsed = parsed.replace(
                tzinfo=timezone.utc
            )

        return parsed.astimezone(timezone.utc)

    def _require_job(
        self,
        job_id: str,
    ) -> ValidationSchedule:
        schedule = self._jobs.get(job_id)

        if schedule is None:
            raise KeyError(
                f"Unknown validation schedule: {job_id}"
            )

        return schedule

    @staticmethod
    def _new_job_id(name: str) -> str:
        normalized = "".join(
            character
            if character.isalnum()
            else "_"
            for character in str(name).strip().lower()
        )
        normalized = "_".join(
            part
            for part in normalized.split("_")
            if part
        )
        prefix = normalized or "validation_job"
        return (
            f"{prefix}-"
            f"{uuid.uuid4().hex[:10]}"
        )


__all__ = [
    "ScheduledJobState",
    "ScheduledRunOutcome",
    "SchedulerState",
    "ValidationSchedule",
    "ValidationScheduledRun",
    "ValidationScheduler",
]
