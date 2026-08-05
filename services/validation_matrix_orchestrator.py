"""
On Watch Network Monitor
Phase 33.2H - Validation Matrix Orchestrator

File:
    services/validation_matrix_orchestrator.py

Purpose:
    Coordinate every component of the Enterprise Validation Framework through
    one stable application-facing service.

Components coordinated:
    - Validation Matrix Service
    - Validation Provider Service
    - Validation Execution Engine
    - Validation History Engine
    - Validation Statistics Engine
    - Validation Readiness Engine
    - Validation Scheduler
    - Validation Serializer

Responsibilities:
    - Execute one validation item
    - Execute one module
    - Execute the complete platform
    - Apply execution results to the live Validation Matrix
    - Persist execution history
    - Produce statistics and readiness assessments
    - Expose scheduler controls
    - Produce versioned dashboard and API payloads
    - Preserve the current Validation Matrix public behavior
    - Provide a migration boundary for later replacement of direct matrix calls

Non-responsibilities:
    - Does not define application-specific validation providers
    - Does not expose Flask routes directly
    - Does not modify monitored network devices or topology
    - Does not automatically start scheduled validation
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from services.validation_execution_engine import (
    ValidationExecutionEngine,
    ValidationExecutionRecord,
    ValidationExecutionRequest,
    ValidationExecutionRun,
)
from services.validation_history_engine import ValidationHistoryEngine
from services.validation_matrix_service import (
    ValidationCategory,
    ValidationItem,
    ValidationMatrixService,
    ValidationPriority,
    ValidationStatus,
)
from services.validation_readiness_engine import (
    ReadinessAssessment,
    ReadinessPolicy,
    ValidationReadinessEngine,
)
from services.validation_scheduler import (
    ValidationSchedule,
    ValidationScheduledRun,
    ValidationScheduler,
)
from services.validation_serializer import ValidationSerializer
from services.validation_statistics_engine import (
    ValidationStatisticsEngine,
    ValidationStatisticsSnapshot,
)


LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class ValidationOrchestratorConfiguration:
    """Runtime configuration for the Validation Matrix Orchestrator."""

    parallel_execution: bool = False
    max_workers: int = 4
    readiness_window_hours: float = 24.0
    scheduler_poll_interval_seconds: float = 1.0
    history_file: str = "history/validation_history.json"
    history_backup_file: str = "history/validation_history.backup.json"
    history_max_runs: int = 500
    history_max_records: int = 10000
    history_max_transitions: int = 5000
    history_auto_persist: bool = True

    def __post_init__(self) -> None:
        if self.max_workers < 1 or self.max_workers > 32:
            raise ValueError("max_workers must be between 1 and 32")
        if self.readiness_window_hours <= 0:
            raise ValueError(
                "readiness_window_hours must be positive"
            )
        if self.scheduler_poll_interval_seconds <= 0:
            raise ValueError(
                "scheduler_poll_interval_seconds must be positive"
            )
        if self.history_max_runs < 1:
            raise ValueError("history_max_runs must be at least 1")
        if self.history_max_records < 1:
            raise ValueError(
                "history_max_records must be at least 1"
            )
        if self.history_max_transitions < 1:
            raise ValueError(
                "history_max_transitions must be at least 1"
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "parallel_execution": self.parallel_execution,
            "max_workers": self.max_workers,
            "readiness_window_hours": (
                self.readiness_window_hours
            ),
            "scheduler_poll_interval_seconds": (
                self.scheduler_poll_interval_seconds
            ),
            "history_file": self.history_file,
            "history_backup_file": self.history_backup_file,
            "history_max_runs": self.history_max_runs,
            "history_max_records": self.history_max_records,
            "history_max_transitions": (
                self.history_max_transitions
            ),
            "history_auto_persist": (
                self.history_auto_persist
            ),
        }


class ValidationMatrixOrchestrator:
    """
    Master controller for the Enterprise Validation Framework.

    The orchestrator is thread-safe and keeps automatic scheduling disabled
    until start_scheduler() is explicitly called.
    """

    def __init__(
        self,
        matrix_service: ValidationMatrixService,
        *,
        configuration: Optional[
            ValidationOrchestratorConfiguration
        ] = None,
        readiness_policy: Optional[ReadinessPolicy] = None,
        execution_engine: Optional[
            ValidationExecutionEngine
        ] = None,
        history_engine: Optional[
            ValidationHistoryEngine
        ] = None,
        statistics_engine: Optional[
            ValidationStatisticsEngine
        ] = None,
        readiness_engine: Optional[
            ValidationReadinessEngine
        ] = None,
        serializer: Optional[ValidationSerializer] = None,
        scheduler: Optional[ValidationScheduler] = None,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        if not isinstance(
            matrix_service,
            ValidationMatrixService,
        ):
            raise TypeError(
                "matrix_service must be a ValidationMatrixService"
            )

        self._matrix = matrix_service
        self._configuration = (
            configuration
            or ValidationOrchestratorConfiguration()
        )
        self._logger = logger or LOGGER
        self._lock = threading.RLock()
        self._run_lock = threading.Lock()

        self._execution = (
            execution_engine
            or ValidationExecutionEngine(
                default_max_workers=(
                    self._configuration.max_workers
                ),
                logger=self._logger,
            )
        )

        self._history = (
            history_engine
            or ValidationHistoryEngine(
                history_file=(
                    self._configuration.history_file
                ),
                backup_file=(
                    self._configuration.history_backup_file
                ),
                max_runs=(
                    self._configuration.history_max_runs
                ),
                max_records=(
                    self._configuration.history_max_records
                ),
                max_transitions=(
                    self._configuration
                    .history_max_transitions
                ),
                auto_persist=(
                    self._configuration
                    .history_auto_persist
                ),
                logger=self._logger,
            )
        )

        self._statistics = (
            statistics_engine
            or ValidationStatisticsEngine(self._history)
        )

        self._readiness = (
            readiness_engine
            or ValidationReadinessEngine(
                self._statistics,
                policy=readiness_policy,
            )
        )

        self._serializer = (
            serializer or ValidationSerializer()
        )

        self._scheduler = (
            scheduler
            or ValidationScheduler(
                self._scheduled_run,
                poll_interval_seconds=(
                    self._configuration
                    .scheduler_poll_interval_seconds
                ),
                logger=self._logger,
            )
        )

        self._last_execution_run: Optional[
            ValidationExecutionRun
        ] = None
        self._last_readiness_assessment: Optional[
            ReadinessAssessment
        ] = None

    # ------------------------------------------------------------------
    # Component access
    # ------------------------------------------------------------------

    @property
    def matrix_service(self) -> ValidationMatrixService:
        return self._matrix

    @property
    def execution_engine(
        self,
    ) -> ValidationExecutionEngine:
        return self._execution

    @property
    def history_engine(self) -> ValidationHistoryEngine:
        return self._history

    @property
    def statistics_engine(
        self,
    ) -> ValidationStatisticsEngine:
        return self._statistics

    @property
    def readiness_engine(
        self,
    ) -> ValidationReadinessEngine:
        return self._readiness

    @property
    def serializer(self) -> ValidationSerializer:
        return self._serializer

    @property
    def scheduler(self) -> ValidationScheduler:
        return self._scheduler

    @property
    def configuration(
        self,
    ) -> ValidationOrchestratorConfiguration:
        return self._configuration

    @property
    def last_execution_run(
        self,
    ) -> Optional[ValidationExecutionRun]:
        with self._lock:
            return self._last_execution_run

    @property
    def last_readiness_assessment(
        self,
    ) -> Optional[ReadinessAssessment]:
        with self._lock:
            return self._last_readiness_assessment

    # ------------------------------------------------------------------
    # Validation execution
    # ------------------------------------------------------------------

    def run_item(
        self,
        item_id: str,
        *,
        source: str = "manual",
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Execute one validation item through the full framework."""
        item_id = str(item_id).strip()
        if not item_id:
            raise ValueError("item_id is required")

        request = self._build_request(item_id)
        execution_run = self._execute_requests(
            [request],
            source=source,
            metadata=metadata,
            module_id=request.module_id,
        )

        record = execution_run.records[0]
        return {
            "run": execution_run.to_dict(),
            "result": self._matrix_item_dict(
                record.item_id
            ),
            "readiness": (
                self._last_readiness_assessment.to_dict()
                if self._last_readiness_assessment
                else {}
            ),
        }

    def run_module(
        self,
        module_id: str,
        *,
        source: str = "manual",
        metadata: Optional[Mapping[str, Any]] = None,
        parallel: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Execute every enabled validation item in one module."""
        module_id = str(module_id).strip()
        if not module_id:
            raise ValueError("module_id is required")

        requests = self._build_requests(
            module_id=module_id
        )

        if not requests:
            raise KeyError(
                f"No enabled validation items for module: {module_id}"
            )

        execution_run = self._execute_requests(
            requests,
            source=source,
            metadata=metadata,
            module_id=module_id,
            parallel=parallel,
        )
        return self._run_response(
            execution_run,
            module_id=module_id,
        )

    def run_all(
        self,
        *,
        module_id: Optional[str] = None,
        source: str = "manual",
        metadata: Optional[Mapping[str, Any]] = None,
        parallel: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Execute all enabled validations or one selected module.

        The module_id argument preserves compatibility with the existing
        ValidationMatrixService.run_all(module_id=...) API.
        """
        if module_id:
            return self.run_module(
                module_id,
                source=source,
                metadata=metadata,
                parallel=parallel,
            )

        requests = self._build_requests()

        if not requests:
            raise RuntimeError(
                "No enabled validation items are registered"
            )

        execution_run = self._execute_requests(
            requests,
            source=source,
            metadata=metadata,
            module_id="",
            parallel=parallel,
        )
        return self._run_response(execution_run)

    def _execute_requests(
        self,
        requests: Sequence[ValidationExecutionRequest],
        *,
        source: str,
        metadata: Optional[Mapping[str, Any]],
        module_id: str,
        parallel: Optional[bool] = None,
    ) -> ValidationExecutionRun:
        """
        Execute requests, update the matrix, persist history, and assess
        readiness as one orchestrated transaction boundary.
        """
        acquired = self._run_lock.acquire(blocking=False)
        if not acquired:
            raise RuntimeError(
                "A Validation Matrix run is already active"
            )

        try:
            execution_run = self._execution.execute_many(
                requests,
                parallel=(
                    self._configuration.parallel_execution
                    if parallel is None
                    else bool(parallel)
                ),
                max_workers=self._configuration.max_workers,
            )

            self._apply_execution_run(execution_run)
            self._history.record_run(
                execution_run,
                source=source,
                metadata={
                    **dict(metadata or {}),
                    "module_id": module_id,
                },
            )

            assessment = self.assess_readiness()

            with self._lock:
                self._last_execution_run = execution_run
                self._last_readiness_assessment = assessment

            return execution_run
        finally:
            self._run_lock.release()

    def _apply_execution_run(
        self,
        execution_run: ValidationExecutionRun,
    ) -> None:
        """Apply immutable execution records to live Matrix items."""
        for record in execution_run.records:
            self._matrix.set_result(
                record.item_id,
                record.status,
                notes=record.notes,
                evidence={
                    **dict(record.evidence),
                    "execution_id": record.execution_id,
                    "run_id": record.run_id,
                    "provider_name": record.provider_name,
                    "started_at": record.started_at,
                    "completed_at": record.completed_at,
                    "cancelled": record.cancelled,
                    "skipped": record.skipped,
                    "exception_type": (
                        record.exception_type
                    ),
                },
                duration_ms=record.duration_ms,
            )

        self._set_matrix_last_run(execution_run)

    # ------------------------------------------------------------------
    # Catalog and provider compatibility
    # ------------------------------------------------------------------

    def list_modules(
        self,
        *,
        enabled_only: bool = True,
    ) -> List[Dict[str, Any]]:
        return self._matrix.list_modules(
            enabled_only=enabled_only
        )

    def list_items(
        self,
        *,
        module_id: Optional[str] = None,
        status: Optional[ValidationStatus] = None,
        category: Optional[
            ValidationCategory
        ] = None,
        priority: Optional[
            ValidationPriority
        ] = None,
        enabled_only: bool = True,
    ) -> List[Dict[str, Any]]:
        return self._matrix.list_items(
            module_id=module_id,
            status=status,
            category=category,
            priority=priority,
            enabled_only=enabled_only,
        )

    def get_item(
        self,
        item_id: str,
    ) -> Optional[ValidationItem]:
        return self._matrix.get_item(item_id)

    def register_provider(
        self,
        name: str,
        provider: Any,
        *,
        replace: bool = False,
    ) -> None:
        self._matrix.register_provider(
            name,
            provider,
            replace=replace,
        )

    def bind_provider(
        self,
        item_id: str,
        provider_name: str,
    ) -> None:
        self._matrix.bind_provider(
            item_id,
            provider_name,
        )

    def reset_results(
        self,
        *,
        module_id: Optional[str] = None,
    ) -> int:
        return self._matrix.reset_results(
            module_id=module_id
        )

    # ------------------------------------------------------------------
    # Statistics, readiness, and history
    # ------------------------------------------------------------------

    def statistics(
        self,
        *,
        hours: Optional[float] = None,
        days: Optional[float] = None,
        module_id: Optional[str] = None,
        item_id: Optional[str] = None,
    ) -> ValidationStatisticsSnapshot:
        return self._statistics.snapshot(
            hours=hours,
            days=days,
            module_id=module_id,
            item_id=item_id,
        )

    def assess_readiness(
        self,
        *,
        hours: Optional[float] = None,
    ) -> ReadinessAssessment:
        window = (
            self._configuration.readiness_window_hours
            if hours is None
            else float(hours)
        )

        critical_items = [
            item
            for item in self._matrix.list_items()
            if item.get("priority")
            == ValidationPriority.CRITICAL.value
        ]

        assessment = self._readiness.assess(
            hours=window,
            expected_item_count=len(
                self._matrix.list_items()
            ),
            critical_items=critical_items,
        )

        with self._lock:
            self._last_readiness_assessment = assessment

        return assessment

    def history(
        self,
        *,
        item_id: Optional[str] = None,
        module_id: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        return self._history.list_records(
            item_id=item_id,
            module_id=module_id,
            limit=limit,
            newest_first=True,
        )

    def timeline(
        self,
        *,
        module_id: Optional[str] = None,
        item_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        return self._history.timeline(
            module_id=module_id,
            item_id=item_id,
            limit=limit,
        )

    # ------------------------------------------------------------------
    # Scheduler controls
    # ------------------------------------------------------------------

    def add_schedule(
        self,
        *,
        name: str,
        interval_seconds: float,
        module_id: Optional[str] = None,
        job_id: Optional[str] = None,
        enabled: bool = True,
        run_immediately: bool = False,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> ValidationSchedule:
        return self._scheduler.add_job(
            name=name,
            interval_seconds=interval_seconds,
            module_id=module_id,
            job_id=job_id,
            enabled=enabled,
            run_immediately=run_immediately,
            metadata=metadata,
        )

    def start_scheduler(self) -> Dict[str, Any]:
        return self._scheduler.start()

    def pause_scheduler(self) -> Dict[str, Any]:
        return self._scheduler.pause()

    def resume_scheduler(self) -> Dict[str, Any]:
        return self._scheduler.resume()

    def stop_scheduler(
        self,
        *,
        wait: bool = True,
    ) -> Dict[str, Any]:
        return self._scheduler.stop(wait=wait)

    def scheduler_status(self) -> Dict[str, Any]:
        return self._scheduler.status()

    def run_schedule_now(
        self,
        job_id: str,
        *,
        wait: bool = True,
    ) -> ValidationScheduledRun | threading.Thread:
        return self._scheduler.run_job_now(
            job_id,
            wait=wait,
            triggered_by="orchestrator_manual",
        )

    def _scheduled_run(
        self,
        module_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.run_all(
            module_id=module_id,
            source="scheduler",
            metadata={"scheduled": True},
        )

    # ------------------------------------------------------------------
    # Dashboard, export, and API payloads
    # ------------------------------------------------------------------

    def summary(self) -> Dict[str, Any]:
        """
        Return a compatibility summary plus enterprise framework state.

        The original summary keys remain at the top level.
        """
        matrix_summary = self._matrix.summary()

        try:
            statistics = self._statistics.dashboard_kpis(
                hours=(
                    self._configuration
                    .readiness_window_hours
                )
            )
        except Exception as exc:  # defensive dashboard boundary
            self._logger.exception(
                "Unable to build validation statistics summary"
            )
            statistics = {
                "error": f"{type(exc).__name__}: {exc}"
            }

        try:
            readiness = self.assess_readiness().to_dict()
        except Exception as exc:
            self._logger.exception(
                "Unable to build validation readiness summary"
            )
            readiness = {
                "decision": "INSUFFICIENT_DATA",
                "error": f"{type(exc).__name__}: {exc}",
            }

        return {
            **matrix_summary,
            "framework": {
                "statistics": statistics,
                "readiness": readiness,
                "history": self._history.summary(),
                "scheduler": self._scheduler.status(),
                "configuration": (
                    self._configuration.to_dict()
                ),
            },
        }

    def dashboard_data(self) -> Dict[str, Any]:
        return {
            "summary": self.summary(),
            "modules": self._matrix.module_summaries(),
            "items": self._matrix.list_items(),
            "timeline": self._history.timeline(limit=100),
            "statistics": self._statistics.dashboard_kpis(
                hours=(
                    self._configuration
                    .readiness_window_hours
                )
            ),
            "readiness": self.assess_readiness().to_dict(),
            "scheduler": {
                "status": self._scheduler.status(),
                "jobs": self._scheduler.list_jobs(),
                "history": self._scheduler.history(
                    limit=50
                ),
            },
            "history_summary": self._history.summary(),
        }

    def export(
        self,
        *,
        include_history: bool = False,
    ) -> Dict[str, Any]:
        payload = self.dashboard_data()

        if include_history:
            payload["history"] = (
                self._history.export()
            )

        return payload

    def serialized_dashboard(self) -> Dict[str, Any]:
        return self._serializer.envelope(
            "validation_dashboard",
            self.dashboard_data(),
        )

    def api_success(
        self,
        data: Any,
        *,
        message: str = "",
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        return self._serializer.api_success(
            data,
            message=message,
            metadata=metadata,
        )

    def health(self) -> Dict[str, Any]:
        """Return orchestration and component health."""
        return {
            "ok": True,
            "matrix": {
                "modules": len(
                    self._matrix.list_modules()
                ),
                "items": len(
                    self._matrix.list_items()
                ),
            },
            "execution": {
                "active_run_ids": (
                    self._execution.active_run_ids()
                ),
                "last_run_id": (
                    self._last_execution_run.run_id
                    if self._last_execution_run
                    else ""
                ),
            },
            "history": self._history.summary(),
            "scheduler": self._scheduler.status(),
            "readiness_decision": (
                self._last_readiness_assessment
                .decision.value
                if self._last_readiness_assessment
                else ""
            ),
            "configuration": (
                self._configuration.to_dict()
            ),
        }

    # ------------------------------------------------------------------
    # Internal Matrix adapters
    # ------------------------------------------------------------------

    def _build_requests(
        self,
        *,
        module_id: Optional[str] = None,
    ) -> List[ValidationExecutionRequest]:
        item_dicts = self._matrix.list_items(
            module_id=module_id,
            enabled_only=True,
        )

        return [
            self._build_request(
                str(item["id"])
            )
            for item in item_dicts
        ]

    def _build_request(
        self,
        item_id: str,
    ) -> ValidationExecutionRequest:
        """
        Build an execution request using the current Matrix provider registry.

        ValidationMatrixService Phase 33.1A did not expose a public provider
        lookup method. This compatibility adapter uses its protected state under
        the Matrix lock. A later cleanup phase can replace this with a public
        provider-resolution method without changing orchestrator callers.
        """
        lock = getattr(self._matrix, "_lock", None)

        if lock is None:
            raise RuntimeError(
                "Validation Matrix does not expose its synchronization lock"
            )

        with lock:
            items = getattr(self._matrix, "_items", {})
            providers = getattr(
                self._matrix,
                "_providers",
                {},
            )
            item = items.get(item_id)

            if item is None:
                raise KeyError(
                    f"Unknown validation item: {item_id}"
                )

            provider_name = str(
                item.provider_name or ""
            )
            provider = (
                providers.get(provider_name)
                if provider_name
                else None
            )

            return ValidationExecutionRequest(
                item_id=item.id,
                module_id=item.module_id,
                provider_name=provider_name,
                provider=provider,
                enabled=bool(item.enabled),
                metadata={
                    "feature": item.feature,
                    "category": item.category.value,
                    "priority": item.priority.value,
                },
            )

    def _matrix_item_dict(
        self,
        item_id: str,
    ) -> Dict[str, Any]:
        item = self._matrix.get_item(item_id)
        if item is None:
            raise KeyError(
                f"Unknown validation item: {item_id}"
            )
        return item.to_dict()

    def _set_matrix_last_run(
        self,
        execution_run: ValidationExecutionRun,
    ) -> None:
        lock = getattr(self._matrix, "_lock", None)

        if lock is None:
            return

        with lock:
            if hasattr(
                self._matrix,
                "_last_run_started",
            ):
                self._matrix._last_run_started = (  # type: ignore[attr-defined]
                    execution_run.started_at
                )
            if hasattr(
                self._matrix,
                "_last_run_completed",
            ):
                self._matrix._last_run_completed = (  # type: ignore[attr-defined]
                    execution_run.completed_at
                )
            if hasattr(
                self._matrix,
                "_last_run_duration_ms",
            ):
                self._matrix._last_run_duration_ms = (  # type: ignore[attr-defined]
                    execution_run.duration_ms
                )

    def _run_response(
        self,
        execution_run: ValidationExecutionRun,
        *,
        module_id: str = "",
    ) -> Dict[str, Any]:
        assessment = self._last_readiness_assessment

        return {
            "started_at": execution_run.started_at,
            "completed_at": execution_run.completed_at,
            "duration_ms": execution_run.duration_ms,
            "module_id": module_id or None,
            "executed": execution_run.executed,
            "skipped": execution_run.skipped,
            "cancelled": execution_run.cancelled,
            "counts": dict(execution_run.counts),
            "results": [
                self._matrix_item_dict(
                    record.item_id
                )
                for record in execution_run.records
            ],
            "execution": execution_run.to_dict(),
            "summary": self.summary(),
            "readiness": (
                assessment.to_dict()
                if assessment
                else {}
            ),
        }


def create_validation_matrix_orchestrator(
    matrix_service: ValidationMatrixService,
    *,
    configuration: Optional[
        ValidationOrchestratorConfiguration
    ] = None,
    readiness_policy: Optional[ReadinessPolicy] = None,
) -> ValidationMatrixOrchestrator:
    """Create the standard application Validation Matrix Orchestrator."""
    return ValidationMatrixOrchestrator(
        matrix_service,
        configuration=configuration,
        readiness_policy=readiness_policy,
    )


__all__ = [
    "ValidationMatrixOrchestrator",
    "ValidationOrchestratorConfiguration",
    "create_validation_matrix_orchestrator",
]
