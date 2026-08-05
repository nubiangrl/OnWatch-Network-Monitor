"""
On Watch Network Monitor
Phase 33.2B - Validation Execution Engine

File:
    services/validation_execution_engine.py

Purpose:
    Execute validation providers safely and consistently.

Responsibilities:
    - Execute one provider
    - Execute multiple validation requests
    - Normalize provider return values
    - Measure execution duration
    - Isolate provider exceptions
    - Produce immutable execution records
    - Support cancellation signals
    - Support sequential and bounded parallel execution
    - Produce run-level summaries

Non-responsibilities:
    - Does not own the validation catalog
    - Does not persist history
    - Does not calculate enterprise readiness
    - Does not expose Flask routes
    - Does not modify monitored network state

The Validation Matrix Orchestrator will later use this engine while preserving
the existing public API:
    validation_matrix_service.run_item(...)
    validation_matrix_service.run_all(...)
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence

from services.validation_matrix_service import (
    ValidationResult,
    ValidationStatus,
)


LOGGER = logging.getLogger(__name__)

ValidationProvider = Callable[[], Any]


def utc_now_iso() -> str:
    """Return a UTC RFC 3339 timestamp."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_identifier(value: Any) -> str:
    """Normalize a value for stable IDs and dictionary keys."""
    cleaned: List[str] = []
    previous_separator = False

    for character in str(value or "").strip().lower():
        if character.isalnum():
            cleaned.append(character)
            previous_separator = False
        elif not previous_separator:
            cleaned.append("_")
            previous_separator = True

    return "".join(cleaned).strip("_")


@dataclass(frozen=True)
class ValidationExecutionRequest:
    """One provider execution request."""

    item_id: str
    module_id: str
    provider_name: str
    provider: Optional[ValidationProvider]
    enabled: bool = True
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not str(self.item_id).strip():
            raise ValueError("item_id is required")
        if not str(self.module_id).strip():
            raise ValueError("module_id is required")

        if self.provider is not None and not callable(self.provider):
            raise TypeError("provider must be callable or None")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "item_id": self.item_id,
            "module_id": self.module_id,
            "provider_name": self.provider_name,
            "provider_available": self.provider is not None,
            "enabled": self.enabled,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class ValidationExecutionRecord:
    """Immutable output from one provider execution."""

    execution_id: str
    run_id: str
    item_id: str
    module_id: str
    provider_name: str
    status: ValidationStatus
    started_at: str
    completed_at: str
    duration_ms: float
    notes: str = ""
    evidence: Mapping[str, Any] = field(default_factory=dict)
    exception_type: str = ""
    cancelled: bool = False
    skipped: bool = False

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["status"] = self.status.value
        payload["evidence"] = dict(self.evidence)
        return payload


@dataclass(frozen=True)
class ValidationExecutionRun:
    """Immutable summary for one execution run."""

    run_id: str
    started_at: str
    completed_at: str
    duration_ms: float
    requested: int
    executed: int
    skipped: int
    cancelled: int
    counts: Mapping[str, int]
    records: Sequence[ValidationExecutionRecord]
    parallel: bool
    max_workers: int

    def to_dict(self, *, include_records: bool = True) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "run_id": self.run_id,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_ms": self.duration_ms,
            "requested": self.requested,
            "executed": self.executed,
            "skipped": self.skipped,
            "cancelled": self.cancelled,
            "counts": dict(self.counts),
            "parallel": self.parallel,
            "max_workers": self.max_workers,
        }

        if include_records:
            payload["records"] = [record.to_dict() for record in self.records]

        return payload


class ValidationExecutionEngine:
    """
    Thread-safe provider execution engine.

    The engine can be reused by the Validation Matrix service, scheduled
    validation, API-triggered runs, and future CI/CD integrations.
    """

    def __init__(
        self,
        *,
        default_max_workers: int = 4,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        if default_max_workers < 1:
            raise ValueError("default_max_workers must be at least 1")
        if default_max_workers > 32:
            raise ValueError("default_max_workers cannot exceed 32")

        self._default_max_workers = int(default_max_workers)
        self._logger = logger or LOGGER
        self._lock = threading.RLock()
        self._active_runs: Dict[str, threading.Event] = {}
        self._last_run: Optional[ValidationExecutionRun] = None

    @property
    def default_max_workers(self) -> int:
        return self._default_max_workers

    @property
    def last_run(self) -> Optional[ValidationExecutionRun]:
        with self._lock:
            return self._last_run

    def active_run_ids(self) -> List[str]:
        with self._lock:
            return sorted(self._active_runs)

    def cancel_run(self, run_id: str) -> bool:
        """
        Signal an active run to stop scheduling or executing remaining work.

        Providers already running cannot be forcibly terminated safely. Their
        completed results are preserved.
        """
        with self._lock:
            cancel_event = self._active_runs.get(run_id)

        if cancel_event is None:
            return False

        cancel_event.set()
        return True

    def execute_one(
        self,
        request: ValidationExecutionRequest,
        *,
        run_id: Optional[str] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> ValidationExecutionRecord:
        """Execute one provider request and return a normalized record."""
        if not isinstance(request, ValidationExecutionRequest):
            raise TypeError("request must be a ValidationExecutionRequest")

        resolved_run_id = run_id or self._new_run_id()
        resolved_cancel_event = cancel_event or threading.Event()
        execution_id = self._new_execution_id()
        started_at = utc_now_iso()
        started = time.perf_counter()

        if resolved_cancel_event.is_set():
            return self._build_record(
                execution_id=execution_id,
                run_id=resolved_run_id,
                request=request,
                result=ValidationResult(
                    status=ValidationStatus.BLOCKED,
                    notes="Validation execution was cancelled before provider start.",
                    evidence={"cancelled": True},
                ),
                started_at=started_at,
                started=started,
                cancelled=True,
            )

        if not request.enabled:
            return self._build_record(
                execution_id=execution_id,
                run_id=resolved_run_id,
                request=request,
                result=ValidationResult(
                    status=ValidationStatus.NOT_TESTED,
                    notes="Validation item is disabled.",
                    evidence={"enabled": False},
                ),
                started_at=started_at,
                started=started,
                skipped=True,
            )

        provider_name = normalize_identifier(request.provider_name)

        if not provider_name:
            return self._build_record(
                execution_id=execution_id,
                run_id=resolved_run_id,
                request=request,
                result=ValidationResult(
                    status=ValidationStatus.NOT_TESTED,
                    notes="No validation provider has been assigned.",
                    evidence={"provider_name": ""},
                ),
                started_at=started_at,
                started=started,
                skipped=True,
            )

        if request.provider is None:
            return self._build_record(
                execution_id=execution_id,
                run_id=resolved_run_id,
                request=request,
                result=ValidationResult(
                    status=ValidationStatus.BLOCKED,
                    notes=f"Assigned provider is not registered: {provider_name}",
                    evidence={"provider_name": provider_name},
                ),
                started_at=started_at,
                started=started,
                skipped=True,
            )

        try:
            raw_result = request.provider()
            result = ValidationResult.from_value(raw_result)
        except Exception as exc:  # noqa: BLE001
            self._logger.exception(
                "Validation provider '%s' failed for item '%s'",
                provider_name,
                request.item_id,
            )
            result = ValidationResult(
                status=ValidationStatus.FAIL,
                notes=f"{type(exc).__name__}: {exc}",
                evidence={
                    "provider_name": provider_name,
                    "exception_type": type(exc).__name__,
                    "exception_message": str(exc),
                },
            )
            return self._build_record(
                execution_id=execution_id,
                run_id=resolved_run_id,
                request=request,
                result=result,
                started_at=started_at,
                started=started,
                exception_type=type(exc).__name__,
            )

        return self._build_record(
            execution_id=execution_id,
            run_id=resolved_run_id,
            request=request,
            result=result,
            started_at=started_at,
            started=started,
        )

    def execute_many(
        self,
        requests: Iterable[ValidationExecutionRequest],
        *,
        parallel: bool = False,
        max_workers: Optional[int] = None,
        run_id: Optional[str] = None,
    ) -> ValidationExecutionRun:
        """
        Execute multiple requests sequentially or with bounded concurrency.

        Result ordering always follows request ordering, even when providers are
        executed in parallel.
        """
        request_list = list(requests)

        for request in request_list:
            if not isinstance(request, ValidationExecutionRequest):
                raise TypeError(
                    "All requests must be ValidationExecutionRequest instances"
                )

        resolved_run_id = run_id or self._new_run_id()
        workers = self._resolve_worker_count(max_workers, len(request_list))
        cancel_event = threading.Event()
        started_at = utc_now_iso()
        started = time.perf_counter()

        with self._lock:
            if resolved_run_id in self._active_runs:
                raise ValueError(f"Execution run already exists: {resolved_run_id}")
            self._active_runs[resolved_run_id] = cancel_event

        try:
            if parallel and len(request_list) > 1:
                records = self._execute_parallel(
                    request_list,
                    run_id=resolved_run_id,
                    cancel_event=cancel_event,
                    max_workers=workers,
                )
            else:
                records = self._execute_sequential(
                    request_list,
                    run_id=resolved_run_id,
                    cancel_event=cancel_event,
                )

            completed_at = utc_now_iso()
            duration_ms = round(
                (time.perf_counter() - started) * 1000.0,
                3,
            )
            counts = self._status_counts(records)
            execution_run = ValidationExecutionRun(
                run_id=resolved_run_id,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
                requested=len(request_list),
                executed=sum(
                    1 for record in records
                    if not record.skipped and not record.cancelled
                ),
                skipped=sum(1 for record in records if record.skipped),
                cancelled=sum(1 for record in records if record.cancelled),
                counts=counts,
                records=tuple(records),
                parallel=bool(parallel and len(request_list) > 1),
                max_workers=workers if parallel else 1,
            )

            with self._lock:
                self._last_run = execution_run

            return execution_run
        finally:
            with self._lock:
                self._active_runs.pop(resolved_run_id, None)

    def _execute_sequential(
        self,
        requests: Sequence[ValidationExecutionRequest],
        *,
        run_id: str,
        cancel_event: threading.Event,
    ) -> List[ValidationExecutionRecord]:
        records: List[ValidationExecutionRecord] = []

        for request in requests:
            records.append(
                self.execute_one(
                    request,
                    run_id=run_id,
                    cancel_event=cancel_event,
                )
            )

        return records

    def _execute_parallel(
        self,
        requests: Sequence[ValidationExecutionRequest],
        *,
        run_id: str,
        cancel_event: threading.Event,
        max_workers: int,
    ) -> List[ValidationExecutionRecord]:
        indexed_records: Dict[int, ValidationExecutionRecord] = {}

        with ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="validation-provider",
        ) as executor:
            futures: Dict[Future[ValidationExecutionRecord], int] = {
                executor.submit(
                    self.execute_one,
                    request,
                    run_id=run_id,
                    cancel_event=cancel_event,
                ): index
                for index, request in enumerate(requests)
            }

            for future in as_completed(futures):
                index = futures[future]
                request = requests[index]

                try:
                    indexed_records[index] = future.result()
                except Exception as exc:  # defensive boundary
                    self._logger.exception(
                        "Unexpected validation execution future failure"
                    )
                    now = utc_now_iso()
                    indexed_records[index] = ValidationExecutionRecord(
                        execution_id=self._new_execution_id(),
                        run_id=run_id,
                        item_id=request.item_id,
                        module_id=request.module_id,
                        provider_name=normalize_identifier(
                            request.provider_name
                        ),
                        status=ValidationStatus.FAIL,
                        started_at=now,
                        completed_at=now,
                        duration_ms=0.0,
                        notes=f"{type(exc).__name__}: {exc}",
                        evidence={
                            "exception_type": type(exc).__name__,
                            "exception_message": str(exc),
                        },
                        exception_type=type(exc).__name__,
                    )

        return [
            indexed_records[index]
            for index in range(len(requests))
        ]

    def _build_record(
        self,
        *,
        execution_id: str,
        run_id: str,
        request: ValidationExecutionRequest,
        result: ValidationResult,
        started_at: str,
        started: float,
        exception_type: str = "",
        cancelled: bool = False,
        skipped: bool = False,
    ) -> ValidationExecutionRecord:
        completed_at = utc_now_iso()
        duration_ms = round(
            (time.perf_counter() - started) * 1000.0,
            3,
        )

        return ValidationExecutionRecord(
            execution_id=execution_id,
            run_id=run_id,
            item_id=request.item_id,
            module_id=request.module_id,
            provider_name=normalize_identifier(request.provider_name),
            status=result.status,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            notes=str(result.notes),
            evidence=dict(result.evidence),
            exception_type=exception_type,
            cancelled=cancelled,
            skipped=skipped,
        )

    def _resolve_worker_count(
        self,
        max_workers: Optional[int],
        request_count: int,
    ) -> int:
        resolved = (
            self._default_max_workers
            if max_workers is None
            else int(max_workers)
        )

        if resolved < 1:
            raise ValueError("max_workers must be at least 1")
        if resolved > 32:
            raise ValueError("max_workers cannot exceed 32")

        if request_count < 1:
            return 1

        return min(resolved, request_count)

    @staticmethod
    def _status_counts(
        records: Iterable[ValidationExecutionRecord],
    ) -> Dict[str, int]:
        counts = {status.value: 0 for status in ValidationStatus}

        for record in records:
            counts[record.status.value] += 1

        return counts

    @staticmethod
    def _new_run_id() -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        return f"validation-run-{timestamp}-{uuid.uuid4().hex[:10]}"

    @staticmethod
    def _new_execution_id() -> str:
        return f"validation-execution-{uuid.uuid4().hex}"


__all__ = [
    "ValidationExecutionEngine",
    "ValidationExecutionRecord",
    "ValidationExecutionRequest",
    "ValidationExecutionRun",
    "normalize_identifier",
    "utc_now_iso",
]
