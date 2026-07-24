"""
Base plugin framework for On Watch Network Monitor.

This module defines the common plugin interface used by the Phase 31 plugin
architecture. It provides lifecycle coordination, configuration handling,
service access, health reporting, and thread-safe runtime state.
"""

from __future__ import annotations

import logging
import threading
from abc import ABC
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Dict, Mapping, MutableMapping, Optional

from plugins.plugin_metadata import PluginMetadata
from services.plugin_registry_service import PluginState
from services.service_registry import ServiceNotRegisteredError, ServiceRegistry


LOGGER = logging.getLogger(__name__)


class PluginLifecycleError(RuntimeError):
    """Raised when a plugin lifecycle operation cannot be completed."""


@dataclass(frozen=True)
class PluginContext:
    """Runtime resources made available to a plugin lifecycle operation."""

    plugin_id: str
    service_registry: ServiceRegistry
    plugin_registry: Any = None
    plugin_manager: Any = None
    application: Any = None
    config: Mapping[str, Any] = MappingProxyType({})

    @classmethod
    def from_mapping(
        cls,
        plugin_id: str,
        context: Optional[Mapping[str, Any]],
        *,
        service_registry: Optional[ServiceRegistry] = None,
    ) -> "PluginContext":
        """Build a PluginContext from a lifecycle context mapping."""

        values = dict(context or {})
        registry = values.get("service_registry") or service_registry

        if not isinstance(registry, ServiceRegistry):
            raise TypeError(
                "Plugin context requires a ServiceRegistry instance."
            )

        raw_config = values.get("config")
        if raw_config is None:
            raw_config = {}
        if not isinstance(raw_config, Mapping):
            raise TypeError("Plugin context config must be a mapping.")

        return cls(
            plugin_id=plugin_id,
            service_registry=registry,
            plugin_registry=values.get("plugin_registry"),
            plugin_manager=values.get("plugin_manager"),
            application=values.get("application"),
            config=MappingProxyType(dict(raw_config)),
        )


class BasePlugin(ABC):
    """
    Thread-safe base implementation for all application plugins.

    Subclasses may override any lifecycle hook:

    - ``on_load``
    - ``on_start``
    - ``on_stop``
    - ``on_unload``
    - ``on_health_check``
    - ``on_configure``

    The public lifecycle methods are intentionally concrete. They enforce state
    transitions, preserve timestamps, capture errors, and call subclass hooks.
    """

    metadata: PluginMetadata

    def __init__(
        self,
        metadata: PluginMetadata,
        *,
        config: Optional[Mapping[str, Any]] = None,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        if not isinstance(metadata, PluginMetadata):
            raise TypeError("metadata must be a PluginMetadata instance.")

        if config is not None and not isinstance(config, Mapping):
            raise TypeError("config must be a mapping when provided.")

        self.metadata = metadata
        self._logger = logger or logging.getLogger(
            f"{self.__class__.__module__}.{self.__class__.__name__}"
        )
        self._lock = threading.RLock()
        self._state = PluginState.REGISTERED
        self._context: Optional[PluginContext] = None
        self._config: Dict[str, Any] = dict(config or {})
        self._loaded_at: Optional[datetime] = None
        self._started_at: Optional[datetime] = None
        self._stopped_at: Optional[datetime] = None
        self._unloaded_at: Optional[datetime] = None
        self._last_error: Optional[str] = None
        self._failure_count = 0

    @property
    def plugin_id(self) -> str:
        return self.metadata.plugin_id

    @property
    def name(self) -> str:
        return self.metadata.name

    @property
    def version(self) -> str:
        return str(self.metadata.version)

    @property
    def state(self) -> PluginState:
        with self._lock:
            return self._state

    @property
    def context(self) -> Optional[PluginContext]:
        with self._lock:
            return self._context

    @property
    def logger(self) -> logging.Logger:
        return self._logger

    @property
    def config(self) -> Mapping[str, Any]:
        with self._lock:
            return MappingProxyType(dict(self._config))

    @property
    def is_loaded(self) -> bool:
        return self.state in {
            PluginState.LOADED,
            PluginState.STARTING,
            PluginState.RUNNING,
            PluginState.STOPPING,
            PluginState.STOPPED,
        }

    @property
    def is_running(self) -> bool:
        return self.state == PluginState.RUNNING

    @property
    def last_error(self) -> Optional[str]:
        with self._lock:
            return self._last_error

    @property
    def failure_count(self) -> int:
        with self._lock:
            return self._failure_count

    def load(
        self,
        context: Optional[Mapping[str, Any] | PluginContext] = None,
    ) -> None:
        """Load plugin resources and establish its runtime context."""

        with self._lock:
            if self._state in {
                PluginState.LOADED,
                PluginState.STARTING,
                PluginState.RUNNING,
                PluginState.STOPPING,
            }:
                return

            if self._state == PluginState.DISABLED:
                raise PluginLifecycleError(
                    f"Plugin '{self.plugin_id}' is disabled."
                )

            self._state = PluginState.LOADING

            try:
                plugin_context = self._coerce_context(context)
                self._context = plugin_context

                merged_config = dict(self._config)
                merged_config.update(dict(plugin_context.config))
                self._config = merged_config

                self.on_load(plugin_context)
                self._loaded_at = datetime.now(timezone.utc)
                self._state = PluginState.LOADED
                self._last_error = None

                self._logger.info(
                    "Plugin '%s' loaded successfully.",
                    self.plugin_id,
                )
            except Exception as exc:
                self._record_failure(exc)
                raise PluginLifecycleError(
                    f"Failed to load plugin '{self.plugin_id}': {exc}"
                ) from exc

    def start(
        self,
        context: Optional[Mapping[str, Any] | PluginContext] = None,
    ) -> None:
        """Start plugin runtime activity."""

        with self._lock:
            if self._state == PluginState.RUNNING:
                return

            if self._state == PluginState.DISABLED:
                raise PluginLifecycleError(
                    f"Plugin '{self.plugin_id}' is disabled."
                )

            if self._state in {
                PluginState.REGISTERED,
                PluginState.STOPPED,
                PluginState.FAILED,
            }:
                self.load(context)

            if self._state != PluginState.LOADED:
                raise PluginLifecycleError(
                    f"Plugin '{self.plugin_id}' cannot start from "
                    f"state '{self._state.value}'."
                )

            self._state = PluginState.STARTING

            try:
                plugin_context = self._coerce_context(context)
                self._context = plugin_context
                self.on_start(plugin_context)
                self._started_at = datetime.now(timezone.utc)
                self._stopped_at = None
                self._state = PluginState.RUNNING
                self._last_error = None

                self._logger.info(
                    "Plugin '%s' started successfully.",
                    self.plugin_id,
                )
            except Exception as exc:
                self._record_failure(exc)
                raise PluginLifecycleError(
                    f"Failed to start plugin '{self.plugin_id}': {exc}"
                ) from exc

    def stop(
        self,
        context: Optional[Mapping[str, Any] | PluginContext] = None,
    ) -> None:
        """Stop plugin runtime activity while preserving loaded resources."""

        with self._lock:
            if self._state in {
                PluginState.REGISTERED,
                PluginState.DISABLED,
                PluginState.LOADED,
                PluginState.STOPPED,
            }:
                if self._state != PluginState.DISABLED:
                    self._state = PluginState.STOPPED
                    self._stopped_at = datetime.now(timezone.utc)
                return

            if self._state not in {
                PluginState.RUNNING,
                PluginState.STARTING,
                PluginState.FAILED,
            }:
                raise PluginLifecycleError(
                    f"Plugin '{self.plugin_id}' cannot stop from "
                    f"state '{self._state.value}'."
                )

            self._state = PluginState.STOPPING

            try:
                plugin_context = self._coerce_context(context)
                self.on_stop(plugin_context)
                self._stopped_at = datetime.now(timezone.utc)
                self._state = PluginState.STOPPED

                self._logger.info(
                    "Plugin '%s' stopped successfully.",
                    self.plugin_id,
                )
            except Exception as exc:
                self._record_failure(exc)
                raise PluginLifecycleError(
                    f"Failed to stop plugin '{self.plugin_id}': {exc}"
                ) from exc

    def unload(
        self,
        context: Optional[Mapping[str, Any] | PluginContext] = None,
    ) -> None:
        """Release plugin resources and return to REGISTERED state."""

        with self._lock:
            if self._state == PluginState.RUNNING:
                self.stop(context)

            if self._state == PluginState.REGISTERED:
                return

            if self._state == PluginState.DISABLED:
                target_state = PluginState.DISABLED
            else:
                target_state = PluginState.REGISTERED

            try:
                plugin_context = self._coerce_context(context)
                self.on_unload(plugin_context)
                self._unloaded_at = datetime.now(timezone.utc)
                self._context = None
                self._state = target_state

                self._logger.info(
                    "Plugin '%s' unloaded successfully.",
                    self.plugin_id,
                )
            except Exception as exc:
                self._record_failure(exc)
                raise PluginLifecycleError(
                    f"Failed to unload plugin '{self.plugin_id}': {exc}"
                ) from exc

    def restart(
        self,
        context: Optional[Mapping[str, Any] | PluginContext] = None,
    ) -> None:
        """Restart plugin runtime activity."""

        self.stop(context)
        self.start(context)

    def enable(self) -> None:
        """Enable a disabled plugin without starting it."""

        with self._lock:
            if self._state == PluginState.DISABLED:
                self._state = PluginState.REGISTERED

    def disable(
        self,
        context: Optional[Mapping[str, Any] | PluginContext] = None,
    ) -> None:
        """Stop the plugin when needed and mark it disabled."""

        with self._lock:
            if self._state == PluginState.RUNNING:
                self.stop(context)
            self._state = PluginState.DISABLED

    def configure(
        self,
        config: Mapping[str, Any],
        *,
        replace: bool = False,
    ) -> Mapping[str, Any]:
        """Apply validated plugin configuration."""

        if not isinstance(config, Mapping):
            raise TypeError("Plugin configuration must be a mapping.")

        with self._lock:
            previous = dict(self._config)
            updated = dict(config) if replace else {**self._config, **dict(config)}

            try:
                self.on_configure(
                    MappingProxyType(dict(updated)),
                    MappingProxyType(previous),
                )
                self._config = updated
                return MappingProxyType(dict(self._config))
            except Exception as exc:
                self._record_failure(exc)
                raise PluginLifecycleError(
                    f"Failed to configure plugin '{self.plugin_id}': {exc}"
                ) from exc

    def get_service(self, name: str, default: Any = None) -> Any:
        """Return a shared service from the active ServiceRegistry."""

        context = self.context
        if context is None:
            if default is not None:
                return default
            raise PluginLifecycleError(
                f"Plugin '{self.plugin_id}' has no active context."
            )

        try:
            return context.service_registry.get(name)
        except ServiceNotRegisteredError:
            if default is not None:
                return default
            raise

    def require_services(self, *names: str) -> tuple[Any, ...]:
        """Return multiple required shared services."""

        context = self.context
        if context is None:
            raise PluginLifecycleError(
                f"Plugin '{self.plugin_id}' has no active context."
            )
        return context.service_registry.require(*names)

    def health_check(self) -> Mapping[str, Any]:
        """Return a normalized health report for the plugin."""

        with self._lock:
            base: Dict[str, Any] = {
                "healthy": self._state != PluginState.FAILED,
                "plugin_id": self.plugin_id,
                "name": self.name,
                "version": self.version,
                "state": self._state.value,
                "failure_count": self._failure_count,
                "last_error": self._last_error,
                "loaded_at": self._isoformat(self._loaded_at),
                "started_at": self._isoformat(self._started_at),
                "stopped_at": self._isoformat(self._stopped_at),
                "unloaded_at": self._isoformat(self._unloaded_at),
            }

            try:
                custom = self.on_health_check()
                if custom is not None:
                    if not isinstance(custom, Mapping):
                        raise TypeError(
                            "on_health_check() must return a mapping or None."
                        )
                    base.update(dict(custom))
                    base.setdefault(
                        "healthy",
                        self._state != PluginState.FAILED,
                    )
            except Exception as exc:
                self._logger.exception(
                    "Health check failed for plugin '%s'.",
                    self.plugin_id,
                )
                base.update(
                    {
                        "healthy": False,
                        "health_error": (
                            f"{exc.__class__.__name__}: {exc}"
                        ),
                    }
                )

            return MappingProxyType(base)

    def status(self) -> Mapping[str, Any]:
        """Alias for health_check(), useful to registry health reporters."""

        return self.health_check()

    def on_load(self, context: PluginContext) -> None:
        """Subclass hook called while loading the plugin."""

    def on_start(self, context: PluginContext) -> None:
        """Subclass hook called while starting the plugin."""

    def on_stop(self, context: PluginContext) -> None:
        """Subclass hook called while stopping the plugin."""

    def on_unload(self, context: PluginContext) -> None:
        """Subclass hook called while unloading the plugin."""

    def on_configure(
        self,
        config: Mapping[str, Any],
        previous_config: Mapping[str, Any],
    ) -> None:
        """Subclass hook called before configuration is committed."""

    def on_health_check(self) -> Optional[Mapping[str, Any]]:
        """Subclass hook for plugin-specific health information."""

        return None

    def _coerce_context(
        self,
        context: Optional[Mapping[str, Any] | PluginContext],
    ) -> PluginContext:
        if isinstance(context, PluginContext):
            return context

        if context is None and self._context is not None:
            return self._context

        service_registry = None
        if self._context is not None:
            service_registry = self._context.service_registry

        return PluginContext.from_mapping(
            self.plugin_id,
            context,
            service_registry=service_registry,
        )

    def _record_failure(self, exc: BaseException) -> None:
        self._state = PluginState.FAILED
        self._failure_count += 1
        self._last_error = f"{exc.__class__.__name__}: {exc}"
        self._logger.exception(
            "Plugin '%s' entered FAILED state.",
            self.plugin_id,
        )

    @staticmethod
    def _isoformat(value: Optional[datetime]) -> Optional[str]:
        return value.isoformat() if value is not None else None

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"plugin_id='{self.plugin_id}', "
            f"version='{self.version}', "
            f"state='{self.state.value}')"
        )
