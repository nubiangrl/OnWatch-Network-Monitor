"""
Plugin manager service for On Watch Network Monitor.

This module coordinates plugin lifecycle operations while keeping plugin state
in PluginRegistryService and shared application services in ServiceRegistry.
It is independent of Flask and can be validated before bootstrap integration.
"""

from __future__ import annotations

import inspect
import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Sequence, Tuple

from services.plugin_registry_service import (
    PluginDependencyError,
    PluginNotRegisteredError,
    PluginRegistryService,
    PluginState,
    PluginStatusRecord,
)
from services.service_registry import ServiceRegistry


LOGGER = logging.getLogger(__name__)


class PluginManagerError(RuntimeError):
    """Base exception for plugin manager failures."""


class PluginLifecycleError(PluginManagerError):
    """Raised when a plugin lifecycle operation fails."""


class PluginDisabledError(PluginManagerError):
    """Raised when an operation requires an enabled plugin."""


@dataclass(frozen=True)
class PluginOperationResult:
    """Immutable result for a plugin lifecycle operation."""

    plugin_id: str
    operation: str
    success: bool
    state: PluginState
    started_at: datetime
    completed_at: datetime
    error: Optional[str] = None


class PluginManagerService:
    """
    Coordinate plugin loading, startup, shutdown, and restart operations.

    Plugin instances are expected to expose any subset of these methods:

    - ``load(context=None)``
    - ``start(context=None)``
    - ``stop(context=None)``
    - ``unload(context=None)``
    - ``health_check()``

    Lifecycle methods may accept no arguments or one context argument. The
    context contains the manager, plugin registry, service registry, and any
    caller-supplied values.
    """

    def __init__(
        self,
        plugin_registry: PluginRegistryService,
        service_registry: ServiceRegistry,
        *,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        if not isinstance(plugin_registry, PluginRegistryService):
            raise TypeError(
                "plugin_registry must be a PluginRegistryService instance."
            )
        if not isinstance(service_registry, ServiceRegistry):
            raise TypeError(
                "service_registry must be a ServiceRegistry instance."
            )

        self._plugin_registry = plugin_registry
        self._service_registry = service_registry
        self._logger = logger or LOGGER
        self._lock = threading.RLock()

    @property
    def plugin_registry(self) -> PluginRegistryService:
        return self._plugin_registry

    @property
    def service_registry(self) -> ServiceRegistry:
        return self._service_registry

    def build_context(
        self,
        plugin_id: str,
        extra: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Build the standard lifecycle context for a plugin."""

        context: Dict[str, Any] = {
            "plugin_id": plugin_id,
            "plugin_manager": self,
            "plugin_registry": self._plugin_registry,
            "service_registry": self._service_registry,
        }
        if extra:
            context.update(dict(extra))
        return context

    def load_plugin(
        self,
        plugin_id: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
    ) -> PluginOperationResult:
        """Load one enabled plugin."""

        return self._run_operation(
            plugin_id,
            operation="load",
            begin_state=PluginState.LOADING,
            success_state=PluginState.LOADED,
            allowed_states=(
                PluginState.REGISTERED,
                PluginState.STOPPED,
                PluginState.FAILED,
            ),
            context=context,
        )

    def start_plugin(
        self,
        plugin_id: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
        auto_load: bool = True,
    ) -> PluginOperationResult:
        """Start one enabled plugin, optionally loading it first."""

        with self._lock:
            status = self._plugin_registry.get_status(plugin_id)
            self._ensure_enabled(status)

            if status.state == PluginState.RUNNING:
                now = datetime.now(timezone.utc)
                return PluginOperationResult(
                    plugin_id=status.metadata.plugin_id,
                    operation="start",
                    success=True,
                    state=PluginState.RUNNING,
                    started_at=now,
                    completed_at=now,
                )

            if auto_load and status.state in {
                PluginState.REGISTERED,
                PluginState.STOPPED,
                PluginState.FAILED,
            }:
                self.load_plugin(plugin_id, context=context)

        return self._run_operation(
            plugin_id,
            operation="start",
            begin_state=PluginState.STARTING,
            success_state=PluginState.RUNNING,
            allowed_states=(PluginState.LOADED, PluginState.STOPPED),
            context=context,
        )

    def stop_plugin(
        self,
        plugin_id: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
        missing_ok: bool = False,
    ) -> PluginOperationResult:
        """Stop one running plugin."""

        try:
            status = self._plugin_registry.get_status(plugin_id)
        except PluginNotRegisteredError:
            if not missing_ok:
                raise
            now = datetime.now(timezone.utc)
            return PluginOperationResult(
                plugin_id=plugin_id,
                operation="stop",
                success=True,
                state=PluginState.STOPPED,
                started_at=now,
                completed_at=now,
            )

        if status.state in {
            PluginState.REGISTERED,
            PluginState.DISABLED,
            PluginState.LOADED,
            PluginState.STOPPED,
        }:
            now = datetime.now(timezone.utc)
            if status.state != PluginState.DISABLED:
                status = self._plugin_registry.set_state(
                    plugin_id,
                    PluginState.STOPPED,
                    force=True,
                )
            return PluginOperationResult(
                plugin_id=status.metadata.plugin_id,
                operation="stop",
                success=True,
                state=status.state,
                started_at=now,
                completed_at=now,
            )

        return self._run_operation(
            plugin_id,
            operation="stop",
            begin_state=PluginState.STOPPING,
            success_state=PluginState.STOPPED,
            allowed_states=(PluginState.RUNNING, PluginState.FAILED),
            context=context,
        )

    def unload_plugin(
        self,
        plugin_id: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
        auto_stop: bool = True,
    ) -> PluginOperationResult:
        """Unload a plugin and return it to REGISTERED or DISABLED state."""

        with self._lock:
            status = self._plugin_registry.get_status(plugin_id)

            if auto_stop and status.state in {
                PluginState.RUNNING,
                PluginState.STARTING,
                PluginState.FAILED,
            }:
                self.stop_plugin(plugin_id, context=context)

            plugin = self._plugin_registry.get_plugin(plugin_id)
            started_at = datetime.now(timezone.utc)

            try:
                self._invoke_lifecycle(
                    plugin,
                    "unload",
                    self.build_context(plugin_id, context),
                )
                target_state = (
                    PluginState.REGISTERED
                    if self._plugin_registry.is_enabled(plugin_id)
                    else PluginState.DISABLED
                )
                status = self._plugin_registry.set_state(
                    plugin_id,
                    target_state,
                    force=True,
                )
                completed_at = datetime.now(timezone.utc)
                return PluginOperationResult(
                    plugin_id=status.metadata.plugin_id,
                    operation="unload",
                    success=True,
                    state=status.state,
                    started_at=started_at,
                    completed_at=completed_at,
                )
            except Exception as exc:
                self._plugin_registry.record_failure(plugin_id, exc)
                raise PluginLifecycleError(
                    f"Failed to unload plugin '{plugin_id}': {exc}"
                ) from exc

    def restart_plugin(
        self,
        plugin_id: str,
        *,
        context: Optional[Mapping[str, Any]] = None,
    ) -> Tuple[PluginOperationResult, PluginOperationResult]:
        """Stop and then start one plugin."""

        stop_result = self.stop_plugin(plugin_id, context=context)
        start_result = self.start_plugin(plugin_id, context=context)
        return stop_result, start_result

    def load_all(
        self,
        *,
        context: Optional[Mapping[str, Any]] = None,
    ) -> Tuple[PluginOperationResult, ...]:
        """Load all enabled plugins in dependency order."""

        return tuple(
            self.load_plugin(plugin_id, context=context)
            for plugin_id in self._plugin_registry.dependency_order()
        )

    def start_all(
        self,
        *,
        context: Optional[Mapping[str, Any]] = None,
    ) -> Tuple[PluginOperationResult, ...]:
        """Start all enabled plugins in dependency order."""

        results = []
        for plugin_id in self._plugin_registry.dependency_order():
            results.append(
                self.start_plugin(
                    plugin_id,
                    context=context,
                    auto_load=True,
                )
            )
        return tuple(results)

    def stop_all(
        self,
        *,
        context: Optional[Mapping[str, Any]] = None,
        continue_on_error: bool = True,
    ) -> Tuple[PluginOperationResult, ...]:
        """Stop enabled plugins in reverse dependency order."""

        try:
            order = self._plugin_registry.dependency_order()
        except PluginDependencyError:
            order = self._plugin_registry.enabled_plugins()

        results = []
        errors = []

        for plugin_id in reversed(order):
            try:
                results.append(
                    self.stop_plugin(
                        plugin_id,
                        context=context,
                        missing_ok=True,
                    )
                )
            except Exception as exc:
                errors.append((plugin_id, exc))
                self._logger.exception(
                    "Failed to stop plugin '%s' during stop_all().",
                    plugin_id,
                )
                if not continue_on_error:
                    raise

        if errors and not continue_on_error:
            plugin_id, exc = errors[0]
            raise PluginLifecycleError(
                f"Failed to stop plugin '{plugin_id}': {exc}"
            ) from exc

        return tuple(results)

    def enable_plugin(
        self,
        plugin_id: str,
        *,
        start: bool = False,
        context: Optional[Mapping[str, Any]] = None,
    ) -> PluginStatusRecord:
        """Enable a plugin and optionally start it."""

        status = self._plugin_registry.set_enabled(plugin_id, True)
        if start:
            self.start_plugin(plugin_id, context=context)
            status = self._plugin_registry.get_status(plugin_id)
        return status

    def disable_plugin(
        self,
        plugin_id: str,
        *,
        stop: bool = True,
        context: Optional[Mapping[str, Any]] = None,
    ) -> PluginStatusRecord:
        """Stop a plugin when requested, then disable it."""

        status = self._plugin_registry.get_status(plugin_id)
        if stop and status.state in {
            PluginState.RUNNING,
            PluginState.STARTING,
            PluginState.FAILED,
        }:
            self.stop_plugin(plugin_id, context=context)

        return self._plugin_registry.set_enabled(plugin_id, False)

    def refresh_health(
        self,
        plugin_id: Optional[str] = None,
    ) -> Mapping[str, Mapping[str, Any]]:
        """Run plugin health checks and update registry health payloads."""

        plugin_ids: Iterable[str]
        if plugin_id is None:
            plugin_ids = self._plugin_registry.names()
        else:
            plugin_ids = (plugin_id,)

        report: Dict[str, Mapping[str, Any]] = {}

        for current_id in plugin_ids:
            plugin = self._plugin_registry.get_plugin(current_id)
            status = self._plugin_registry.get_status(current_id)
            health_method = getattr(plugin, "health_check", None)

            if not callable(health_method):
                payload: Dict[str, Any] = {
                    "healthy": status.state != PluginState.FAILED,
                    "status": status.state.value,
                }
            else:
                try:
                    result = health_method()
                    if isinstance(result, Mapping):
                        payload = dict(result)
                        payload.setdefault(
                            "healthy",
                            self._interpret_health(result),
                        )
                    else:
                        payload = {
                            "healthy": self._interpret_health(result),
                            "result": result,
                        }
                except Exception as exc:
                    payload = {
                        "healthy": False,
                        "status": "health_check_error",
                        "error": f"{exc.__class__.__name__}: {exc}",
                    }
                    self._logger.exception(
                        "Health check failed for plugin '%s'.",
                        current_id,
                    )

            self._plugin_registry.update_health(current_id, payload)
            report[current_id] = payload

        return dict(sorted(report.items()))

    def _run_operation(
        self,
        plugin_id: str,
        *,
        operation: str,
        begin_state: PluginState,
        success_state: PluginState,
        allowed_states: Sequence[PluginState],
        context: Optional[Mapping[str, Any]],
    ) -> PluginOperationResult:
        with self._lock:
            status = self._plugin_registry.get_status(plugin_id)
            self._ensure_enabled(status)

            if status.state not in allowed_states:
                raise PluginLifecycleError(
                    f"Cannot {operation} plugin '{plugin_id}' while it is "
                    f"in state '{status.state.value}'."
                )

            started_at = datetime.now(timezone.utc)
            self._plugin_registry.set_state(
                plugin_id,
                begin_state,
                force=True,
            )
            plugin = self._plugin_registry.get_plugin(plugin_id)

            try:
                self._invoke_lifecycle(
                    plugin,
                    operation,
                    self.build_context(plugin_id, context),
                )
                status = self._plugin_registry.set_state(
                    plugin_id,
                    success_state,
                    force=True,
                )
                completed_at = datetime.now(timezone.utc)

                self._logger.info(
                    "Plugin '%s' completed %s successfully.",
                    plugin_id,
                    operation,
                )
                return PluginOperationResult(
                    plugin_id=status.metadata.plugin_id,
                    operation=operation,
                    success=True,
                    state=status.state,
                    started_at=started_at,
                    completed_at=completed_at,
                )
            except Exception as exc:
                self._plugin_registry.record_failure(plugin_id, exc)
                self._logger.exception(
                    "Plugin '%s' failed during %s.",
                    plugin_id,
                    operation,
                )
                raise PluginLifecycleError(
                    f"Failed to {operation} plugin '{plugin_id}': {exc}"
                ) from exc

    @staticmethod
    def _ensure_enabled(status: PluginStatusRecord) -> None:
        if not status.enabled:
            raise PluginDisabledError(
                f"Plugin '{status.metadata.plugin_id}' is disabled."
            )

    @staticmethod
    def _invoke_lifecycle(
        plugin: Any,
        method_name: str,
        context: Mapping[str, Any],
    ) -> Any:
        method = getattr(plugin, method_name, None)
        if method is None:
            return None
        if not callable(method):
            raise TypeError(
                f"Plugin lifecycle attribute '{method_name}' is not callable."
            )

        signature = inspect.signature(method)
        parameters = tuple(signature.parameters.values())

        if not parameters:
            return method()

        required_positional = [
            parameter
            for parameter in parameters
            if parameter.kind
            in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            )
            and parameter.default is inspect.Parameter.empty
        ]

        if len(required_positional) <= 1:
            return method(context)

        raise TypeError(
            f"Plugin method '{method_name}' must accept zero arguments or "
            "one lifecycle context argument."
        )

    @staticmethod
    def _interpret_health(result: Any) -> bool:
        if isinstance(result, bool):
            return result
        if isinstance(result, Mapping):
            for key in ("healthy", "ok", "success"):
                if key in result:
                    return bool(result[key])
            status = result.get("status")
            if isinstance(status, str):
                return status.strip().lower() in {
                    "ok",
                    "healthy",
                    "ready",
                    "running",
                    "up",
                    "available",
                }
        if isinstance(result, str):
            return result.strip().lower() in {
                "ok",
                "healthy",
                "ready",
                "running",
                "up",
                "available",
            }
        return result is not None

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"plugins={len(self._plugin_registry)}, "
            f"services={len(self._service_registry)})"
        )
