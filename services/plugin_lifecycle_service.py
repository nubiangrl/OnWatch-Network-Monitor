"""Phase 31.6 plugin lifecycle management service."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from services.plugin_dependency_resolution_service import (
    PluginDependencyResolutionReport,
)
from services.plugin_loader_service import PluginLoadReport, PluginLoaderService
from services.plugin_manager_service import (
    PluginManagerService,
    PluginOperationResult,
)
from services.plugin_registry_service import (
    PluginRegistryService,
    PluginState,
)
from services.service_registry import ServiceRegistry


LOGGER = logging.getLogger(__name__)


class PluginLifecycleServiceError(RuntimeError):
    """Base exception for lifecycle coordination failures."""


class PluginLifecycleAction(str, Enum):
    INITIALIZE = "initialize"
    START = "start"
    STOP = "stop"
    UNLOAD = "unload"
    RELOAD = "reload"
    START_ALL = "start_all"
    STOP_ALL = "stop_all"
    RELOAD_ALL = "reload_all"


class PluginLifecycleResultStatus(str, Enum):
    SUCCESS = "success"
    FAILED = "failed"
    SKIPPED = "skipped"
    ROLLED_BACK = "rolled_back"


@dataclass(frozen=True)
class PluginLifecycleResult:
    plugin_id: str
    action: PluginLifecycleAction
    status: PluginLifecycleResultStatus
    started_at: datetime
    completed_at: datetime
    state_before: Optional[str]
    state_after: Optional[str]
    manager_result: Optional[PluginOperationResult] = None
    error: Optional[str] = None
    warnings: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def success(self) -> bool:
        return self.status == PluginLifecycleResultStatus.SUCCESS

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "action": self.action.value,
            "status": self.status.value,
            "success": self.success,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "state_before": self.state_before,
            "state_after": self.state_after,
            "error": self.error,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class PluginLifecycleReport:
    action: PluginLifecycleAction
    started_at: datetime
    completed_at: datetime
    requested_order: Tuple[str, ...]
    results: Tuple[PluginLifecycleResult, ...]
    rolled_back_plugins: Tuple[str, ...] = field(default_factory=tuple)
    errors: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def successful_results(self) -> Tuple[PluginLifecycleResult, ...]:
        return tuple(result for result in self.results if result.success)

    @property
    def failed_results(self) -> Tuple[PluginLifecycleResult, ...]:
        return tuple(
            result
            for result in self.results
            if result.status == PluginLifecycleResultStatus.FAILED
        )

    @property
    def skipped_results(self) -> Tuple[PluginLifecycleResult, ...]:
        return tuple(
            result
            for result in self.results
            if result.status == PluginLifecycleResultStatus.SKIPPED
        )

    @property
    def success(self) -> bool:
        return not self.errors and not self.failed_results

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action.value,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "requested_order": list(self.requested_order),
            "success": self.success,
            "rolled_back_plugins": list(self.rolled_back_plugins),
            "errors": list(self.errors),
            "results": [result.to_dict() for result in self.results],
        }


@dataclass(frozen=True)
class PluginLifecycleSnapshot:
    plugin_id: str
    state: str
    enabled: bool
    loaded_instance: bool
    last_error: Optional[str]
    failure_count: int
    health: Mapping[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "state": self.state,
            "enabled": self.enabled,
            "loaded_instance": self.loaded_instance,
            "last_error": self.last_error,
            "failure_count": self.failure_count,
            "health": dict(self.health),
        }


class PluginLifecycleService:
    """Coordinate ordered plugin startup, shutdown, unload, and reload."""

    def __init__(
        self,
        plugin_loader: PluginLoaderService,
        plugin_manager: PluginManagerService,
        plugin_registry: PluginRegistryService,
        service_registry: ServiceRegistry,
        *,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        if not isinstance(plugin_loader, PluginLoaderService):
            raise TypeError("plugin_loader must be PluginLoaderService.")
        if not isinstance(plugin_manager, PluginManagerService):
            raise TypeError("plugin_manager must be PluginManagerService.")
        if not isinstance(plugin_registry, PluginRegistryService):
            raise TypeError("plugin_registry must be PluginRegistryService.")
        if not isinstance(service_registry, ServiceRegistry):
            raise TypeError("service_registry must be ServiceRegistry.")

        self._plugin_loader = plugin_loader
        self._plugin_manager = plugin_manager
        self._plugin_registry = plugin_registry
        self._service_registry = service_registry
        self._logger = logger or LOGGER
        self._lock = threading.RLock()
        self._last_report: Optional[PluginLifecycleReport] = None
        self._last_resolution_report: Optional[
            PluginDependencyResolutionReport
        ] = None
        self._last_load_report: Optional[PluginLoadReport] = None

    @property
    def last_report(self) -> Optional[PluginLifecycleReport]:
        with self._lock:
            return self._last_report

    def start_all(
        self,
        resolution_report: PluginDependencyResolutionReport,
        load_report: PluginLoadReport,
        *,
        context: Optional[Mapping[str, Any]] = None,
        continue_on_error: bool = True,
        rollback_on_error: bool = False,
    ) -> PluginLifecycleReport:
        started_at = datetime.now(timezone.utc)
        loaded_ids = {record.plugin_id for record in load_report.loaded_plugins}
        order = tuple(
            plugin_id
            for plugin_id in resolution_report.load_order
            if plugin_id in loaded_ids
        )
        results: List[PluginLifecycleResult] = []
        errors: List[str] = []
        started_plugins: List[str] = []

        with self._lock:
            self._last_resolution_report = resolution_report
            self._last_load_report = load_report

            for plugin_id in order:
                result = self.start_plugin(plugin_id, context=context)
                results.append(result)

                if result.success:
                    started_plugins.append(plugin_id)
                    continue

                errors.append(
                    f"Plugin '{plugin_id}' failed to start: {result.error}"
                )

                if rollback_on_error:
                    results.extend(
                        self._rollback_started_plugins(
                            started_plugins,
                            context=context,
                        )
                    )
                    break

                if not continue_on_error:
                    break

            report = PluginLifecycleReport(
                action=PluginLifecycleAction.START_ALL,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                requested_order=order,
                results=tuple(results),
                rolled_back_plugins=tuple(
                    result.plugin_id
                    for result in results
                    if result.status
                    == PluginLifecycleResultStatus.ROLLED_BACK
                ),
                errors=tuple(errors),
            )
            self._last_report = report
            return report

    def stop_all(
        self,
        resolution_report: Optional[
            PluginDependencyResolutionReport
        ] = None,
        *,
        context: Optional[Mapping[str, Any]] = None,
        continue_on_error: bool = True,
        unload: bool = False,
    ) -> PluginLifecycleReport:
        source = resolution_report or self._last_resolution_report
        if source is None:
            raise PluginLifecycleServiceError(
                "A resolution report is required for stop_all()."
            )

        started_at = datetime.now(timezone.utc)
        order = tuple(reversed(source.load_order))
        results: List[PluginLifecycleResult] = []
        errors: List[str] = []

        with self._lock:
            for plugin_id in order:
                result = self.stop_plugin(
                    plugin_id,
                    context=context,
                    unload=unload,
                )
                results.append(result)

                if not result.success:
                    errors.append(
                        f"Plugin '{plugin_id}' failed to stop: {result.error}"
                    )
                    if not continue_on_error:
                        break

            report = PluginLifecycleReport(
                action=PluginLifecycleAction.STOP_ALL,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                requested_order=order,
                results=tuple(results),
                errors=tuple(errors),
            )
            self._last_report = report
            return report

    def initialize_plugin(
        self,
        plugin_id: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
    ) -> PluginLifecycleResult:
        return self._run_manager_action(
            plugin_id,
            PluginLifecycleAction.INITIALIZE,
            lambda: self._plugin_manager.load_plugin(
                plugin_id,
                context=context,
            ),
        )

    def start_plugin(
        self,
        plugin_id: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
    ) -> PluginLifecycleResult:
        return self._run_manager_action(
            plugin_id,
            PluginLifecycleAction.START,
            lambda: self._plugin_manager.start_plugin(
                plugin_id,
                context=context,
                auto_load=True,
            ),
        )

    def stop_plugin(
        self,
        plugin_id: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
        unload: bool = False,
    ) -> PluginLifecycleResult:
        started_at = datetime.now(timezone.utc)
        before = self._safe_state(plugin_id)

        try:
            result = self._plugin_manager.stop_plugin(
                plugin_id,
                context=context,
            )
            action = PluginLifecycleAction.STOP

            if unload:
                result = self._plugin_manager.unload_plugin(
                    plugin_id,
                    context=context,
                )
                action = PluginLifecycleAction.UNLOAD

            return PluginLifecycleResult(
                plugin_id=plugin_id,
                action=action,
                status=(
                    PluginLifecycleResultStatus.SUCCESS
                    if result.success
                    else PluginLifecycleResultStatus.FAILED
                ),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                state_before=before,
                state_after=self._safe_state(plugin_id),
                manager_result=result,
                error=result.error,
            )
        except Exception as exc:
            self._logger.exception(
                "Lifecycle stop failed for plugin '%s'.",
                plugin_id,
            )
            return PluginLifecycleResult(
                plugin_id=plugin_id,
                action=(
                    PluginLifecycleAction.UNLOAD
                    if unload
                    else PluginLifecycleAction.STOP
                ),
                status=PluginLifecycleResultStatus.FAILED,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                state_before=before,
                state_after=self._safe_state(plugin_id),
                error=str(exc),
            )

    def reload_plugin(
        self,
        plugin_id: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
    ) -> PluginLifecycleResult:
        return self._run_manager_action(
            plugin_id,
            PluginLifecycleAction.RELOAD,
            lambda: self._plugin_manager.restart_plugin(
                plugin_id,
                context=context,
            ),
        )

    def snapshot(self) -> Tuple[PluginLifecycleSnapshot, ...]:
        instances = self._plugin_loader.loaded_instances()
        snapshots: List[PluginLifecycleSnapshot] = []

        with self._lock:
            for status in self._plugin_registry.list_statuses():
                snapshots.append(
                    PluginLifecycleSnapshot(
                        plugin_id=status.metadata.plugin_id,
                        state=status.state.value,
                        enabled=status.enabled,
                        loaded_instance=(
                            status.metadata.plugin_id in instances
                        ),
                        last_error=status.last_error,
                        failure_count=status.failure_count,
                        health=dict(status.health),
                    )
                )

        return tuple(sorted(snapshots, key=lambda item: item.plugin_id))

    def health_snapshot(self) -> Mapping[str, Any]:
        snapshots = self.snapshot()
        state_counts: Dict[str, int] = {}

        for snapshot in snapshots:
            state_counts[snapshot.state] = (
                state_counts.get(snapshot.state, 0) + 1
            )

        return {
            "plugin_count": len(snapshots),
            "state_counts": state_counts,
            "running_count": state_counts.get(
                PluginState.RUNNING.value,
                0,
            ),
            "failed_count": state_counts.get(
                PluginState.FAILED.value,
                0,
            ),
            "plugins": [snapshot.to_dict() for snapshot in snapshots],
        }

    def _run_manager_action(
        self,
        plugin_id: str,
        action: PluginLifecycleAction,
        manager_call: Any,
    ) -> PluginLifecycleResult:
        started_at = datetime.now(timezone.utc)
        before = self._safe_state(plugin_id)

        try:
            result = manager_call()
            return PluginLifecycleResult(
                plugin_id=plugin_id,
                action=action,
                status=(
                    PluginLifecycleResultStatus.SUCCESS
                    if result.success
                    else PluginLifecycleResultStatus.FAILED
                ),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                state_before=before,
                state_after=self._safe_state(plugin_id),
                manager_result=result,
                error=result.error,
            )
        except Exception as exc:
            self._logger.exception(
                "Lifecycle action '%s' failed for plugin '%s'.",
                action.value,
                plugin_id,
            )
            return PluginLifecycleResult(
                plugin_id=plugin_id,
                action=action,
                status=PluginLifecycleResultStatus.FAILED,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                state_before=before,
                state_after=self._safe_state(plugin_id),
                error=str(exc),
            )

    def _rollback_started_plugins(
        self,
        plugin_ids: Sequence[str],
        *,
        context: Optional[Mapping[str, Any]],
    ) -> List[PluginLifecycleResult]:
        results: List[PluginLifecycleResult] = []

        for plugin_id in reversed(tuple(plugin_ids)):
            stopped = self.stop_plugin(plugin_id, context=context)
            results.append(
                PluginLifecycleResult(
                    plugin_id=stopped.plugin_id,
                    action=stopped.action,
                    status=(
                        PluginLifecycleResultStatus.ROLLED_BACK
                        if stopped.success
                        else PluginLifecycleResultStatus.FAILED
                    ),
                    started_at=stopped.started_at,
                    completed_at=stopped.completed_at,
                    state_before=stopped.state_before,
                    state_after=stopped.state_after,
                    manager_result=stopped.manager_result,
                    error=stopped.error,
                    warnings=stopped.warnings,
                )
            )

        return results

    def _safe_state(self, plugin_id: str) -> Optional[str]:
        try:
            return self._plugin_registry.get_status(
                plugin_id
            ).state.value
        except Exception:
            return None
