#!/usr/bin/env python3
"""
Phase 31.8 - Plugin API Service
On Watch Network Monitor

Provides a controlled application-facing API layer over the Phase 31 plugin
subsystem. This service does not register Flask routes and does not modify the
application bootstrap. It is designed to be instantiated and registered from
app.py only after this file has compiled successfully.

The service supports:

* Plugin inventory and detail queries
* Plugin capability inspection
* Controlled lifecycle operations
* Plugin method invocation through a normalized API
* Event publication for API activity
* Consistent success/error response envelopes
* Thread-safe request accounting
* Defensive compatibility with the existing Phase 31 services
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Mapping
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional


LOGGER = logging.getLogger(__name__)


class PluginAPIError(RuntimeError):
    """Base exception raised by the Plugin API Service."""


class PluginAPINotFoundError(PluginAPIError):
    """Raised when a requested plugin cannot be found."""


class PluginAPIValidationError(PluginAPIError):
    """Raised when an API request is invalid."""


class PluginAPIOperationError(PluginAPIError):
    """Raised when a requested plugin operation fails."""


class PluginAPIService:
    """
    Application-facing API facade for the plugin subsystem.

    The service accepts the existing Phase 31 services through dependency
    injection. All dependencies are optional at construction time so the class
    can be imported and compiled independently before app.py integration.

    Expected service dependencies:

    * plugin_registry
    * plugin_discovery
    * plugin_metadata_validator
    * plugin_dependency_resolver
    * plugin_loader
    * plugin_lifecycle
    * plugin_event_bus
    * plugin_manager
    """

    SERVICE_NAME = "plugin_api"
    SERVICE_VERSION = "31.8.0"
    API_VERSION = "v1"

    _READ_OPERATIONS = frozenset(
        {
            "health",
            "list_plugins",
            "get_plugin",
            "get_capabilities",
            "get_statistics",
        }
    )

    _WRITE_OPERATIONS = frozenset(
        {
            "enable_plugin",
            "disable_plugin",
            "reload_plugin",
            "invoke_plugin",
        }
    )

    def __init__(
        self,
        plugin_registry: Any = None,
        plugin_discovery: Any = None,
        plugin_metadata_validator: Any = None,
        plugin_dependency_resolver: Any = None,
        plugin_loader: Any = None,
        plugin_lifecycle: Any = None,
        plugin_event_bus: Any = None,
        plugin_manager: Any = None,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self._plugin_registry = plugin_registry
        self._plugin_discovery = plugin_discovery
        self._plugin_metadata_validator = plugin_metadata_validator
        self._plugin_dependency_resolver = plugin_dependency_resolver
        self._plugin_loader = plugin_loader
        self._plugin_lifecycle = plugin_lifecycle
        self._plugin_event_bus = plugin_event_bus
        self._plugin_manager = plugin_manager
        self._logger = logger or LOGGER

        self._lock = threading.RLock()
        self._started = False
        self._started_at: Optional[float] = None
        self._request_count = 0
        self._success_count = 0
        self._error_count = 0
        self._last_request_at: Optional[str] = None
        self._last_error: Optional[str] = None

    @property
    def service_name(self) -> str:
        """Return the ServiceRegistry name for this service."""
        return self.SERVICE_NAME

    @property
    def api_version(self) -> str:
        """Return the public plugin API version."""
        return self.API_VERSION

    @property
    def started(self) -> bool:
        """Return whether the service has been started."""
        with self._lock:
            return self._started

    def start(self) -> dict[str, Any]:
        """Start the service."""
        with self._lock:
            if self._started:
                return self._success(
                    operation="start",
                    data=self.get_health(),
                    message="Plugin API Service is already running.",
                    count_request=False,
                )

            self._started = True
            self._started_at = time.monotonic()
            self._last_error = None

        self._logger.info(
            "Plugin API Service started: version=%s api_version=%s",
            self.SERVICE_VERSION,
            self.API_VERSION,
        )
        self._publish_event(
            "plugin.api.started",
            {
                "service": self.SERVICE_NAME,
                "version": self.SERVICE_VERSION,
                "api_version": self.API_VERSION,
            },
        )

        return self._success(
            operation="start",
            data=self.get_health(),
            message="Plugin API Service started successfully.",
            count_request=False,
        )

    def stop(self) -> dict[str, Any]:
        """Stop the service."""
        with self._lock:
            was_started = self._started
            self._started = False

        if was_started:
            self._publish_event(
                "plugin.api.stopped",
                {
                    "service": self.SERVICE_NAME,
                    "version": self.SERVICE_VERSION,
                },
            )
            self._logger.info("Plugin API Service stopped.")

        return self._success(
            operation="stop",
            data=self.get_health(),
            message=(
                "Plugin API Service stopped successfully."
                if was_started
                else "Plugin API Service was already stopped."
            ),
            count_request=False,
        )

    def initialize(self) -> dict[str, Any]:
        """Compatibility alias used by services that expose initialize()."""
        return self.start()

    def shutdown(self) -> dict[str, Any]:
        """Compatibility alias used by services that expose shutdown()."""
        return self.stop()

    def get_health(self) -> dict[str, Any]:
        """Return health and dependency information."""
        with self._lock:
            uptime_seconds = (
                round(time.monotonic() - self._started_at, 3)
                if self._started and self._started_at is not None
                else 0.0
            )
            counters = {
                "requests": self._request_count,
                "successes": self._success_count,
                "errors": self._error_count,
                "last_request_at": self._last_request_at,
                "last_error": self._last_error,
            }

        dependencies = {
            "plugin_registry": self._plugin_registry is not None,
            "plugin_discovery": self._plugin_discovery is not None,
            "plugin_metadata_validator": (
                self._plugin_metadata_validator is not None
            ),
            "plugin_dependency_resolver": (
                self._plugin_dependency_resolver is not None
            ),
            "plugin_loader": self._plugin_loader is not None,
            "plugin_lifecycle": self._plugin_lifecycle is not None,
            "plugin_event_bus": self._plugin_event_bus is not None,
            "plugin_manager": self._plugin_manager is not None,
        }

        return {
            "service": self.SERVICE_NAME,
            "service_version": self.SERVICE_VERSION,
            "api_version": self.API_VERSION,
            "status": "running" if self.started else "stopped",
            "healthy": self.started,
            "uptime_seconds": uptime_seconds,
            "dependencies": dependencies,
            "statistics": counters,
        }

    def health(self) -> dict[str, Any]:
        """Return a normalized health response."""
        return self._execute(
            operation="health",
            callback=self.get_health,
        )

    def list_plugins(self) -> dict[str, Any]:
        """Return all registered or managed plugins."""
        return self._execute(
            operation="list_plugins",
            callback=self._list_plugins_data,
        )

    def get_plugin(self, plugin_name: str) -> dict[str, Any]:
        """Return normalized details for one plugin."""
        normalized_name = self._validate_plugin_name(plugin_name)
        return self._execute(
            operation="get_plugin",
            callback=lambda: self._get_plugin_data(normalized_name),
            plugin_name=normalized_name,
        )

    def get_capabilities(self, plugin_name: str) -> dict[str, Any]:
        """Return callable public capabilities for one plugin."""
        normalized_name = self._validate_plugin_name(plugin_name)
        return self._execute(
            operation="get_capabilities",
            callback=lambda: self._get_capabilities_data(normalized_name),
            plugin_name=normalized_name,
        )

    def enable_plugin(self, plugin_name: str) -> dict[str, Any]:
        """Enable a plugin through the manager or lifecycle service."""
        normalized_name = self._validate_plugin_name(plugin_name)
        return self._execute(
            operation="enable_plugin",
            callback=lambda: self._run_lifecycle_operation(
                normalized_name,
                operation_names=("enable_plugin", "enable", "activate_plugin"),
            ),
            plugin_name=normalized_name,
        )

    def disable_plugin(self, plugin_name: str) -> dict[str, Any]:
        """Disable a plugin through the manager or lifecycle service."""
        normalized_name = self._validate_plugin_name(plugin_name)
        return self._execute(
            operation="disable_plugin",
            callback=lambda: self._run_lifecycle_operation(
                normalized_name,
                operation_names=("disable_plugin", "disable", "deactivate_plugin"),
            ),
            plugin_name=normalized_name,
        )

    def reload_plugin(self, plugin_name: str) -> dict[str, Any]:
        """Reload a plugin through the manager, lifecycle, or loader service."""
        normalized_name = self._validate_plugin_name(plugin_name)
        return self._execute(
            operation="reload_plugin",
            callback=lambda: self._run_reload_operation(normalized_name),
            plugin_name=normalized_name,
        )

    def invoke_plugin(
        self,
        plugin_name: str,
        method_name: str,
        *args: Any,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """
        Invoke an explicitly public method on a loaded plugin.

        Private and dunder methods are rejected. If the plugin defines
        ``api_methods`` or ``get_api_methods()``, invocation is restricted to
        that declared allowlist.
        """
        normalized_name = self._validate_plugin_name(plugin_name)
        normalized_method = self._validate_method_name(method_name)

        return self._execute(
            operation="invoke_plugin",
            callback=lambda: self._invoke_plugin_method(
                normalized_name,
                normalized_method,
                args,
                kwargs,
            ),
            plugin_name=normalized_name,
            details={"method": normalized_method},
        )

    def get_statistics(self) -> dict[str, Any]:
        """Return normalized request statistics."""
        return self._execute(
            operation="get_statistics",
            callback=lambda: self.get_health()["statistics"],
        )

    def dispatch(
        self,
        operation: str,
        plugin_name: Optional[str] = None,
        payload: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        """
        Dispatch a normalized API operation.

        This method gives app.py or a future Flask blueprint one stable entry
        point without coupling this service directly to HTTP.
        """
        if not isinstance(operation, str) or not operation.strip():
            return self._failure(
                operation="dispatch",
                error_code="invalid_operation",
                message="Operation must be a non-empty string.",
                status_code=400,
            )

        operation_name = operation.strip().lower()
        request_payload = dict(payload or {})

        handlers: dict[str, Callable[[], dict[str, Any]]] = {
            "health": self.health,
            "list_plugins": self.list_plugins,
            "get_statistics": self.get_statistics,
        }

        if operation_name in handlers:
            return handlers[operation_name]()

        if not plugin_name:
            return self._failure(
                operation=operation_name,
                error_code="plugin_name_required",
                message=f"Operation '{operation_name}' requires a plugin name.",
                status_code=400,
            )

        plugin_handlers: dict[str, Callable[[], dict[str, Any]]] = {
            "get_plugin": lambda: self.get_plugin(plugin_name),
            "get_capabilities": lambda: self.get_capabilities(plugin_name),
            "enable_plugin": lambda: self.enable_plugin(plugin_name),
            "disable_plugin": lambda: self.disable_plugin(plugin_name),
            "reload_plugin": lambda: self.reload_plugin(plugin_name),
            "invoke_plugin": lambda: self.invoke_plugin(
                plugin_name,
                str(request_payload.get("method", "")),
                *self._normalize_args(request_payload.get("args")),
                **self._normalize_kwargs(request_payload.get("kwargs")),
            ),
        }

        handler = plugin_handlers.get(operation_name)
        if handler is None:
            return self._failure(
                operation=operation_name,
                error_code="unsupported_operation",
                message=f"Unsupported Plugin API operation: {operation_name}",
                status_code=404,
            )

        return handler()

    def _execute(
        self,
        operation: str,
        callback: Callable[[], Any],
        plugin_name: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        request_id = uuid.uuid4().hex
        started_at = time.monotonic()

        with self._lock:
            self._request_count += 1
            self._last_request_at = self._utc_now()

        self._publish_event(
            "plugin.api.requested",
            {
                "request_id": request_id,
                "operation": operation,
                "plugin_name": plugin_name,
                "details": details or {},
            },
        )

        try:
            if not self.started and operation not in {"health", "get_statistics"}:
                raise PluginAPIOperationError(
                    "Plugin API Service is not running."
                )

            data = callback()
            duration_ms = round((time.monotonic() - started_at) * 1000, 3)

            with self._lock:
                self._success_count += 1

            response = self._success(
                operation=operation,
                data=data,
                message="Plugin API request completed successfully.",
                request_id=request_id,
                duration_ms=duration_ms,
                plugin_name=plugin_name,
                count_request=False,
            )

            self._publish_event(
                "plugin.api.completed",
                {
                    "request_id": request_id,
                    "operation": operation,
                    "plugin_name": plugin_name,
                    "duration_ms": duration_ms,
                },
            )
            return response

        except PluginAPIValidationError as exc:
            return self._handle_exception(
                request_id=request_id,
                operation=operation,
                plugin_name=plugin_name,
                started_at=started_at,
                error_code="validation_error",
                status_code=400,
                exception=exc,
            )
        except PluginAPINotFoundError as exc:
            return self._handle_exception(
                request_id=request_id,
                operation=operation,
                plugin_name=plugin_name,
                started_at=started_at,
                error_code="plugin_not_found",
                status_code=404,
                exception=exc,
            )
        except PluginAPIOperationError as exc:
            return self._handle_exception(
                request_id=request_id,
                operation=operation,
                plugin_name=plugin_name,
                started_at=started_at,
                error_code="operation_failed",
                status_code=409,
                exception=exc,
            )
        except Exception as exc:  # Defensive API boundary.
            self._logger.exception(
                "Unhandled Plugin API error: operation=%s plugin=%s",
                operation,
                plugin_name,
            )
            return self._handle_exception(
                request_id=request_id,
                operation=operation,
                plugin_name=plugin_name,
                started_at=started_at,
                error_code="internal_error",
                status_code=500,
                exception=exc,
            )

    def _handle_exception(
        self,
        request_id: str,
        operation: str,
        plugin_name: Optional[str],
        started_at: float,
        error_code: str,
        status_code: int,
        exception: Exception,
    ) -> dict[str, Any]:
        duration_ms = round((time.monotonic() - started_at) * 1000, 3)
        message = str(exception) or exception.__class__.__name__

        with self._lock:
            self._error_count += 1
            self._last_error = message

        self._logger.warning(
            "Plugin API request failed: operation=%s plugin=%s error=%s",
            operation,
            plugin_name,
            message,
        )

        self._publish_event(
            "plugin.api.failed",
            {
                "request_id": request_id,
                "operation": operation,
                "plugin_name": plugin_name,
                "error_code": error_code,
                "message": message,
                "duration_ms": duration_ms,
            },
        )

        return self._failure(
            operation=operation,
            error_code=error_code,
            message=message,
            status_code=status_code,
            request_id=request_id,
            duration_ms=duration_ms,
            plugin_name=plugin_name,
        )

    def _list_plugins_data(self) -> dict[str, Any]:
        plugins = self._collect_plugins()
        normalized_plugins = [
            self._normalize_plugin_record(name, plugin)
            for name, plugin in sorted(
                plugins.items(),
                key=lambda item: item[0].lower(),
            )
        ]
        return {
            "count": len(normalized_plugins),
            "plugins": normalized_plugins,
        }

    def _get_plugin_data(self, plugin_name: str) -> dict[str, Any]:
        plugin = self._find_plugin(plugin_name)
        return self._normalize_plugin_record(plugin_name, plugin, detailed=True)

    def _get_capabilities_data(self, plugin_name: str) -> dict[str, Any]:
        plugin = self._find_plugin(plugin_name)
        methods = self._declared_api_methods(plugin)

        if methods is None:
            methods = [
                name
                for name in dir(plugin)
                if self._is_public_method(plugin, name)
            ]

        return {
            "plugin_name": plugin_name,
            "methods": sorted(set(methods)),
            "count": len(set(methods)),
        }

    def _run_lifecycle_operation(
        self,
        plugin_name: str,
        operation_names: tuple[str, ...],
    ) -> Any:
        self._find_plugin(plugin_name)

        result = self._call_first_available(
            services=(self._plugin_manager, self._plugin_lifecycle),
            method_names=operation_names,
            args=(plugin_name,),
        )

        if result is _MISSING:
            raise PluginAPIOperationError(
                f"No lifecycle service supports operation "
                f"'{operation_names[0]}'."
            )

        return self._normalize_value(result)

    def _run_reload_operation(self, plugin_name: str) -> Any:
        self._find_plugin(plugin_name)

        result = self._call_first_available(
            services=(
                self._plugin_manager,
                self._plugin_lifecycle,
                self._plugin_loader,
            ),
            method_names=(
                "reload_plugin",
                "reload",
                "restart_plugin",
            ),
            args=(plugin_name,),
        )

        if result is not _MISSING:
            return self._normalize_value(result)

        disable_result = self._call_first_available(
            services=(self._plugin_manager, self._plugin_lifecycle),
            method_names=("disable_plugin", "disable", "deactivate_plugin"),
            args=(plugin_name,),
        )
        enable_result = self._call_first_available(
            services=(self._plugin_manager, self._plugin_lifecycle),
            method_names=("enable_plugin", "enable", "activate_plugin"),
            args=(plugin_name,),
        )

        if disable_result is _MISSING or enable_result is _MISSING:
            raise PluginAPIOperationError(
                "No plugin service supports reload or disable/enable fallback."
            )

        return {
            "disabled": self._normalize_value(disable_result),
            "enabled": self._normalize_value(enable_result),
        }

    def _invoke_plugin_method(
        self,
        plugin_name: str,
        method_name: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> dict[str, Any]:
        plugin = self._find_plugin(plugin_name)
        allowed_methods = self._declared_api_methods(plugin)

        if allowed_methods is not None and method_name not in allowed_methods:
            raise PluginAPIValidationError(
                f"Method '{method_name}' is not exposed by plugin "
                f"'{plugin_name}'."
            )

        method = getattr(plugin, method_name, None)
        if not callable(method):
            raise PluginAPIValidationError(
                f"Plugin '{plugin_name}' does not provide callable method "
                f"'{method_name}'."
            )

        result = method(*args, **kwargs)
        return {
            "plugin_name": plugin_name,
            "method": method_name,
            "result": self._normalize_value(result),
        }

    def _collect_plugins(self) -> dict[str, Any]:
        for service in (self._plugin_manager, self._plugin_registry):
            if service is None:
                continue

            for method_name in (
                "get_plugins",
                "list_plugins",
                "get_all_plugins",
                "all_plugins",
                "snapshot",
            ):
                method = getattr(service, method_name, None)
                if callable(method):
                    try:
                        return self._coerce_plugin_collection(method())
                    except TypeError:
                        continue

            for attribute_name in (
                "plugins",
                "registered_plugins",
                "_plugins",
                "_registry",
            ):
                if hasattr(service, attribute_name):
                    return self._coerce_plugin_collection(
                        getattr(service, attribute_name)
                    )

        return {}

    def _find_plugin(self, plugin_name: str) -> Any:
        for service in (self._plugin_manager, self._plugin_registry):
            if service is None:
                continue

            for method_name in (
                "get_plugin",
                "find_plugin",
                "lookup",
                "get",
            ):
                method = getattr(service, method_name, None)
                if not callable(method):
                    continue

                try:
                    plugin = method(plugin_name)
                except (KeyError, LookupError):
                    plugin = None
                except TypeError:
                    continue

                if plugin is not None:
                    return self._unwrap_plugin(plugin)

        plugins = self._collect_plugins()
        if plugin_name in plugins:
            return self._unwrap_plugin(plugins[plugin_name])

        lower_name = plugin_name.lower()
        for name, plugin in plugins.items():
            if name.lower() == lower_name:
                return self._unwrap_plugin(plugin)

        raise PluginAPINotFoundError(
            f"Plugin '{plugin_name}' was not found."
        )

    def _normalize_plugin_record(
        self,
        fallback_name: str,
        plugin: Any,
        detailed: bool = False,
    ) -> dict[str, Any]:
        unwrapped = self._unwrap_plugin(plugin)
        metadata = self._extract_metadata(plugin, unwrapped)

        name = (
            metadata.get("name")
            or metadata.get("plugin_name")
            or getattr(unwrapped, "name", None)
            or fallback_name
        )

        record: dict[str, Any] = {
            "name": str(name),
            "version": self._first_non_none(
                metadata.get("version"),
                getattr(unwrapped, "version", None),
            ),
            "description": self._first_non_none(
                metadata.get("description"),
                getattr(unwrapped, "description", None),
            ),
            "enabled": self._resolve_enabled_state(plugin, unwrapped, metadata),
            "loaded": unwrapped is not None,
            "status": self._resolve_status(plugin, unwrapped, metadata),
        }

        if detailed:
            record.update(
                {
                    "metadata": self._normalize_value(metadata),
                    "capabilities": self._get_capabilities_for_object(unwrapped),
                    "module": getattr(
                        unwrapped.__class__,
                        "__module__",
                        None,
                    ),
                    "class_name": unwrapped.__class__.__name__,
                }
            )

        return record

    def _extract_metadata(self, wrapper: Any, plugin: Any) -> dict[str, Any]:
        candidates = [
            getattr(wrapper, "metadata", None),
            getattr(plugin, "metadata", None),
        ]

        for target in (wrapper, plugin):
            getter = getattr(target, "get_metadata", None)
            if callable(getter):
                try:
                    candidates.append(getter())
                except Exception:
                    self._logger.debug(
                        "Plugin metadata getter failed.",
                        exc_info=True,
                    )

        for candidate in candidates:
            mapping = self._to_mapping(candidate)
            if mapping:
                return mapping

        return {}

    def _declared_api_methods(self, plugin: Any) -> Optional[list[str]]:
        declaration = getattr(plugin, "api_methods", None)

        getter = getattr(plugin, "get_api_methods", None)
        if callable(getter):
            declaration = getter()

        if declaration is None:
            return None

        if isinstance(declaration, Mapping):
            values = declaration.keys()
        elif isinstance(declaration, str):
            values = (declaration,)
        else:
            try:
                values = tuple(declaration)
            except TypeError as exc:
                raise PluginAPIValidationError(
                    "Plugin API method declaration must be iterable."
                ) from exc

        methods = []
        for value in values:
            method_name = self._validate_method_name(str(value))
            methods.append(method_name)

        return methods

    def _get_capabilities_for_object(self, plugin: Any) -> list[str]:
        methods = self._declared_api_methods(plugin)
        if methods is None:
            methods = [
                name
                for name in dir(plugin)
                if self._is_public_method(plugin, name)
            ]
        return sorted(set(methods))

    @staticmethod
    def _is_public_method(plugin: Any, method_name: str) -> bool:
        if method_name.startswith("_"):
            return False
        try:
            return callable(getattr(plugin, method_name))
        except Exception:
            return False

    @staticmethod
    def _unwrap_plugin(plugin: Any) -> Any:
        if plugin is None:
            return None

        for attribute_name in (
            "instance",
            "plugin_instance",
            "plugin",
            "loaded_instance",
        ):
            instance = getattr(plugin, attribute_name, None)
            if instance is not None:
                return instance

        if isinstance(plugin, Mapping):
            for key in (
                "instance",
                "plugin_instance",
                "plugin",
                "loaded_instance",
            ):
                instance = plugin.get(key)
                if instance is not None:
                    return instance

        return plugin

    @staticmethod
    def _resolve_enabled_state(
        wrapper: Any,
        plugin: Any,
        metadata: Mapping[str, Any],
    ) -> Optional[bool]:
        for value in (
            metadata.get("enabled"),
            getattr(wrapper, "enabled", None),
            getattr(plugin, "enabled", None),
            getattr(wrapper, "is_enabled", None),
            getattr(plugin, "is_enabled", None),
        ):
            if callable(value):
                try:
                    value = value()
                except Exception:
                    continue
            if isinstance(value, bool):
                return value
        return None

    @staticmethod
    def _resolve_status(
        wrapper: Any,
        plugin: Any,
        metadata: Mapping[str, Any],
    ) -> str:
        for value in (
            metadata.get("status"),
            getattr(wrapper, "status", None),
            getattr(plugin, "status", None),
            getattr(wrapper, "state", None),
            getattr(plugin, "state", None),
        ):
            if callable(value):
                try:
                    value = value()
                except Exception:
                    continue
            if value is not None:
                return str(value)
        return "loaded" if plugin is not None else "unknown"

    @staticmethod
    def _coerce_plugin_collection(value: Any) -> dict[str, Any]:
        if value is None:
            return {}

        if isinstance(value, Mapping):
            return {str(name): plugin for name, plugin in value.items()}

        if isinstance(value, (str, bytes)):
            return {}

        try:
            items = list(value)
        except TypeError:
            return {}

        plugins: dict[str, Any] = {}
        for index, plugin in enumerate(items):
            name = None

            if isinstance(plugin, Mapping):
                name = plugin.get("name") or plugin.get("plugin_name")
            else:
                metadata = getattr(plugin, "metadata", None)
                if isinstance(metadata, Mapping):
                    name = metadata.get("name") or metadata.get("plugin_name")
                name = name or getattr(plugin, "name", None)

            plugins[str(name or f"plugin_{index}")] = plugin

        return plugins

    def _call_first_available(
        self,
        services: tuple[Any, ...],
        method_names: tuple[str, ...],
        args: tuple[Any, ...],
    ) -> Any:
        for service in services:
            if service is None:
                continue

            for method_name in method_names:
                method = getattr(service, method_name, None)
                if not callable(method):
                    continue

                try:
                    return method(*args)
                except TypeError:
                    continue

        return _MISSING

    def _publish_event(
        self,
        event_name: str,
        payload: Mapping[str, Any],
    ) -> None:
        event_bus = self._plugin_event_bus
        if event_bus is None:
            return

        normalized_payload = {
            "event": event_name,
            "timestamp": self._utc_now(),
            **dict(payload),
        }

        for method_name in ("publish", "emit", "dispatch", "post"):
            method = getattr(event_bus, method_name, None)
            if not callable(method):
                continue

            try:
                method(event_name, normalized_payload)
                return
            except TypeError:
                try:
                    method(
                        {
                            "name": event_name,
                            "payload": normalized_payload,
                        }
                    )
                    return
                except Exception:
                    continue
            except Exception:
                self._logger.debug(
                    "Plugin API event publication failed: event=%s",
                    event_name,
                    exc_info=True,
                )
                return

    def _success(
        self,
        operation: str,
        data: Any,
        message: str,
        request_id: Optional[str] = None,
        duration_ms: Optional[float] = None,
        plugin_name: Optional[str] = None,
        count_request: bool = False,
    ) -> dict[str, Any]:
        if count_request:
            with self._lock:
                self._request_count += 1
                self._success_count += 1
                self._last_request_at = self._utc_now()

        response = {
            "ok": True,
            "status_code": 200,
            "api_version": self.API_VERSION,
            "service": self.SERVICE_NAME,
            "operation": operation,
            "message": message,
            "timestamp": self._utc_now(),
            "data": self._normalize_value(data),
        }

        if request_id is not None:
            response["request_id"] = request_id
        if duration_ms is not None:
            response["duration_ms"] = duration_ms
        if plugin_name is not None:
            response["plugin_name"] = plugin_name

        return response

    def _failure(
        self,
        operation: str,
        error_code: str,
        message: str,
        status_code: int,
        request_id: Optional[str] = None,
        duration_ms: Optional[float] = None,
        plugin_name: Optional[str] = None,
    ) -> dict[str, Any]:
        response = {
            "ok": False,
            "status_code": status_code,
            "api_version": self.API_VERSION,
            "service": self.SERVICE_NAME,
            "operation": operation,
            "message": message,
            "timestamp": self._utc_now(),
            "error": {
                "code": error_code,
                "message": message,
            },
            "data": None,
        }

        if request_id is not None:
            response["request_id"] = request_id
        if duration_ms is not None:
            response["duration_ms"] = duration_ms
        if plugin_name is not None:
            response["plugin_name"] = plugin_name

        return response

    @staticmethod
    def _validate_plugin_name(plugin_name: str) -> str:
        if not isinstance(plugin_name, str):
            raise PluginAPIValidationError(
                "Plugin name must be a string."
            )

        normalized = plugin_name.strip()
        if not normalized:
            raise PluginAPIValidationError(
                "Plugin name cannot be empty."
            )

        if len(normalized) > 255:
            raise PluginAPIValidationError(
                "Plugin name cannot exceed 255 characters."
            )

        return normalized

    @staticmethod
    def _validate_method_name(method_name: str) -> str:
        if not isinstance(method_name, str):
            raise PluginAPIValidationError(
                "Plugin method name must be a string."
            )

        normalized = method_name.strip()
        if not normalized:
            raise PluginAPIValidationError(
                "Plugin method name cannot be empty."
            )

        if normalized.startswith("_"):
            raise PluginAPIValidationError(
                "Private plugin methods cannot be invoked."
            )

        if not normalized.isidentifier():
            raise PluginAPIValidationError(
                f"Invalid plugin method name: {normalized}"
            )

        return normalized

    @staticmethod
    def _normalize_args(value: Any) -> tuple[Any, ...]:
        if value is None:
            return ()
        if isinstance(value, tuple):
            return value
        if isinstance(value, list):
            return tuple(value)
        raise PluginAPIValidationError(
            "Invocation args must be a list or tuple."
        )

    @staticmethod
    def _normalize_kwargs(value: Any) -> dict[str, Any]:
        if value is None:
            return {}
        if isinstance(value, Mapping):
            return dict(value)
        raise PluginAPIValidationError(
            "Invocation kwargs must be a mapping."
        )

    @classmethod
    def _normalize_value(cls, value: Any) -> Any:
        if value is None or isinstance(value, (str, int, float, bool)):
            return value

        if is_dataclass(value) and not isinstance(value, type):
            return cls._normalize_value(asdict(value))

        if isinstance(value, Mapping):
            return {
                str(key): cls._normalize_value(item)
                for key, item in value.items()
            }

        if isinstance(value, (list, tuple, set, frozenset)):
            return [cls._normalize_value(item) for item in value]

        to_dict = getattr(value, "to_dict", None)
        if callable(to_dict):
            try:
                return cls._normalize_value(to_dict())
            except Exception:
                pass

        return str(value)

    @staticmethod
    def _to_mapping(value: Any) -> dict[str, Any]:
        if value is None:
            return {}
        if isinstance(value, Mapping):
            return dict(value)
        if is_dataclass(value) and not isinstance(value, type):
            return asdict(value)

        to_dict = getattr(value, "to_dict", None)
        if callable(to_dict):
            try:
                result = to_dict()
                if isinstance(result, Mapping):
                    return dict(result)
            except Exception:
                return {}

        return {}

    @staticmethod
    def _first_non_none(*values: Any) -> Any:
        for value in values:
            if value is not None:
                return value
        return None

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).isoformat()


_MISSING = object()


__all__ = [
    "PluginAPIError",
    "PluginAPINotFoundError",
    "PluginAPIOperationError",
    "PluginAPIService",
    "PluginAPIValidationError",
]
