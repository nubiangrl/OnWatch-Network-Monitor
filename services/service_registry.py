"""
Thread-safe service registry for On Watch Network Monitor.

This module provides a centralized registry for application services without
replacing the existing dependency container. It is designed to support the
Phase 31 plugin architecture while remaining safe to introduce before any
application bootstrap integration occurs.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Tuple


LOGGER = logging.getLogger(__name__)


class ServiceRegistryError(RuntimeError):
    """Base exception for service registry failures."""


class ServiceAlreadyRegisteredError(ServiceRegistryError):
    """Raised when a service name is registered more than once."""


class ServiceNotRegisteredError(ServiceRegistryError):
    """Raised when a requested service name is not registered."""


class ServiceInitializationError(ServiceRegistryError):
    """Raised when lazy service initialization fails."""


@dataclass(frozen=True)
class ServiceRegistration:
    """Immutable metadata describing one registered service."""

    name: str
    service: Any
    registered_at: datetime
    source: str
    lazy: bool
    initialized: bool


@dataclass
class _RegistryEntry:
    """Internal mutable representation of a registered service."""

    name: str
    service: Any = None
    factory: Optional[Callable[[], Any]] = None
    source: str = "application"
    registered_at: datetime = datetime.min.replace(tzinfo=timezone.utc)
    initialized: bool = False

    @property
    def lazy(self) -> bool:
        """Return whether this entry is backed by a lazy factory."""

        return self.factory is not None


class ServiceRegistry:
    """
    Central, thread-safe registry for application services.

    The registry supports both eagerly-created service instances and lazy
    factories. Lazy factories are initialized only when the service is first
    requested. Registration names are normalized by stripping surrounding
    whitespace, but remain case-sensitive to avoid unexpected collisions.

    This component intentionally does not import Flask or any project service
    modules. It can therefore be compiled, tested, and adopted incrementally.
    """

    def __init__(self, logger: Optional[logging.Logger] = None) -> None:
        self._logger = logger or LOGGER
        self._entries: Dict[str, _RegistryEntry] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _normalize_name(name: str) -> str:
        if not isinstance(name, str):
            raise TypeError("Service name must be a string.")

        normalized = name.strip()
        if not normalized:
            raise ValueError("Service name cannot be empty.")

        return normalized

    def register(
        self,
        name: str,
        service: Any,
        *,
        replace: bool = False,
        source: str = "application",
    ) -> Any:
        """
        Register an already-created service instance.

        Args:
            name: Unique registry name.
            service: Service instance to register. ``None`` is not allowed.
            replace: Replace an existing registration when True.
            source: Human-readable registration source.

        Returns:
            The registered service instance.
        """

        normalized = self._normalize_name(name)

        if service is None:
            raise ValueError(f"Service '{normalized}' cannot be None.")

        with self._lock:
            if normalized in self._entries and not replace:
                raise ServiceAlreadyRegisteredError(
                    f"Service '{normalized}' is already registered."
                )

            self._entries[normalized] = _RegistryEntry(
                name=normalized,
                service=service,
                factory=None,
                source=source or "application",
                registered_at=datetime.now(timezone.utc),
                initialized=True,
            )

        self._logger.debug(
            "Registered service '%s' from source '%s'.",
            normalized,
            source,
        )
        return service

    def register_factory(
        self,
        name: str,
        factory: Callable[[], Any],
        *,
        replace: bool = False,
        source: str = "application",
    ) -> None:
        """
        Register a lazy service factory.

        The factory is called once, on the first successful lookup. Subsequent
        lookups return the same initialized instance.
        """

        normalized = self._normalize_name(name)

        if not callable(factory):
            raise TypeError(f"Factory for service '{normalized}' must be callable.")

        with self._lock:
            if normalized in self._entries and not replace:
                raise ServiceAlreadyRegisteredError(
                    f"Service '{normalized}' is already registered."
                )

            self._entries[normalized] = _RegistryEntry(
                name=normalized,
                service=None,
                factory=factory,
                source=source or "application",
                registered_at=datetime.now(timezone.utc),
                initialized=False,
            )

        self._logger.debug(
            "Registered lazy service factory '%s' from source '%s'.",
            normalized,
            source,
        )

    def register_many(
        self,
        services: Mapping[str, Any],
        *,
        replace: bool = False,
        source: str = "application",
    ) -> None:
        """
        Register multiple eager services.

        Validation is performed before mutation so a duplicate or invalid entry
        does not leave the registry partially updated.
        """

        if not isinstance(services, Mapping):
            raise TypeError("services must be a mapping of names to instances.")

        prepared: Tuple[Tuple[str, Any], ...] = tuple(
            (self._normalize_name(name), service)
            for name, service in services.items()
        )

        for normalized, service in prepared:
            if service is None:
                raise ValueError(f"Service '{normalized}' cannot be None.")

        with self._lock:
            if not replace:
                duplicates = [
                    normalized
                    for normalized, _ in prepared
                    if normalized in self._entries
                ]
                if duplicates:
                    duplicate_text = ", ".join(sorted(duplicates))
                    raise ServiceAlreadyRegisteredError(
                        f"Service(s) already registered: {duplicate_text}"
                    )

            registered_at = datetime.now(timezone.utc)
            for normalized, service in prepared:
                self._entries[normalized] = _RegistryEntry(
                    name=normalized,
                    service=service,
                    factory=None,
                    source=source or "application",
                    registered_at=registered_at,
                    initialized=True,
                )

        self._logger.debug(
            "Registered %d services from source '%s'.",
            len(prepared),
            source,
        )

    def _resolve_entry(self, entry: _RegistryEntry) -> Any:
        if entry.initialized:
            return entry.service

        if entry.factory is None:
            raise ServiceInitializationError(
                f"Service '{entry.name}' has no instance or factory."
            )

        try:
            service = entry.factory()
        except Exception as exc:
            self._logger.exception(
                "Lazy initialization failed for service '%s'.",
                entry.name,
            )
            raise ServiceInitializationError(
                f"Failed to initialize service '{entry.name}'."
            ) from exc

        if service is None:
            raise ServiceInitializationError(
                f"Factory for service '{entry.name}' returned None."
            )

        entry.service = service
        entry.initialized = True

        self._logger.debug("Initialized lazy service '%s'.", entry.name)
        return service

    def get(self, name: str) -> Any:
        """Return a registered service, initializing it when necessary."""

        normalized = self._normalize_name(name)

        with self._lock:
            entry = self._entries.get(normalized)
            if entry is None:
                raise ServiceNotRegisteredError(
                    f"Service '{normalized}' is not registered."
                )

            return self._resolve_entry(entry)

    def get_optional(self, name: str, default: Any = None) -> Any:
        """Return a service when present; otherwise return ``default``."""

        normalized = self._normalize_name(name)

        with self._lock:
            entry = self._entries.get(normalized)
            if entry is None:
                return default

            return self._resolve_entry(entry)

    def require(self, *names: str) -> Tuple[Any, ...]:
        """Return multiple required services in the requested order."""

        return tuple(self.get(name) for name in names)

    def contains(self, name: str) -> bool:
        """Return whether a service name is registered."""

        normalized = self._normalize_name(name)
        with self._lock:
            return normalized in self._entries

    def is_initialized(self, name: str) -> bool:
        """Return whether a registered service currently has an instance."""

        normalized = self._normalize_name(name)

        with self._lock:
            entry = self._entries.get(normalized)
            if entry is None:
                raise ServiceNotRegisteredError(
                    f"Service '{normalized}' is not registered."
                )
            return entry.initialized

    def unregister(
        self,
        name: str,
        *,
        shutdown: bool = False,
        missing_ok: bool = False,
    ) -> Any:
        """
        Remove and return a service.

        When ``shutdown`` is True, the registry attempts to call one supported
        lifecycle method on the initialized service: ``shutdown``, ``stop``, or
        ``close`` in that order.
        """

        normalized = self._normalize_name(name)

        with self._lock:
            entry = self._entries.pop(normalized, None)

        if entry is None:
            if missing_ok:
                return None
            raise ServiceNotRegisteredError(
                f"Service '{normalized}' is not registered."
            )

        service = entry.service if entry.initialized else None
        if shutdown and service is not None:
            self._shutdown_service(normalized, service)

        self._logger.debug("Unregistered service '%s'.", normalized)
        return service

    def clear(self, *, shutdown: bool = False) -> None:
        """Remove all services, optionally shutting down initialized instances."""

        with self._lock:
            entries = tuple(self._entries.values())
            self._entries.clear()

        if shutdown:
            for entry in reversed(entries):
                if entry.initialized and entry.service is not None:
                    self._shutdown_service(entry.name, entry.service)

        self._logger.debug("Cleared service registry.")

    def _shutdown_service(self, name: str, service: Any) -> None:
        for method_name in ("shutdown", "stop", "close"):
            method = getattr(service, method_name, None)
            if callable(method):
                try:
                    method()
                except Exception:
                    self._logger.exception(
                        "Service '%s' failed during %s().",
                        name,
                        method_name,
                    )
                return

    def names(self) -> Tuple[str, ...]:
        """Return registered service names in sorted order."""

        with self._lock:
            return tuple(sorted(self._entries))

    def registrations(self) -> Tuple[ServiceRegistration, ...]:
        """Return immutable metadata snapshots for all registrations."""

        with self._lock:
            snapshots = [
                ServiceRegistration(
                    name=entry.name,
                    service=entry.service if entry.initialized else None,
                    registered_at=entry.registered_at,
                    source=entry.source,
                    lazy=entry.lazy,
                    initialized=entry.initialized,
                )
                for entry in self._entries.values()
            ]

        return tuple(sorted(snapshots, key=lambda item: item.name))

    def snapshot(self, *, initialize_lazy: bool = False) -> Mapping[str, Any]:
        """
        Return a read-only mapping of service names to service instances.

        Lazy services remain represented by ``None`` unless
        ``initialize_lazy=True``.
        """

        with self._lock:
            if initialize_lazy:
                values = {
                    name: self._resolve_entry(entry)
                    for name, entry in self._entries.items()
                }
            else:
                values = {
                    name: entry.service if entry.initialized else None
                    for name, entry in self._entries.items()
                }

        return MappingProxyType(values)

    def health_report(self) -> Dict[str, Dict[str, Any]]:
        """
        Return a non-invasive health report for registered services.

        The method does not initialize lazy services. For initialized services,
        it checks the first available callable among ``health_check``,
        ``get_health``, and ``status``. Services without a health method are
        reported as available.
        """

        report: Dict[str, Dict[str, Any]] = {}

        with self._lock:
            entries: Iterable[_RegistryEntry] = tuple(self._entries.values())

        for entry in entries:
            details: Dict[str, Any] = {
                "registered": True,
                "initialized": entry.initialized,
                "lazy": entry.lazy,
                "source": entry.source,
                "registered_at": entry.registered_at.isoformat(),
            }

            if not entry.initialized:
                details["healthy"] = True
                details["status"] = "not_initialized"
                report[entry.name] = details
                continue

            service = entry.service
            health_method = None
            health_method_name = None

            for candidate in ("health_check", "get_health", "status"):
                method = getattr(service, candidate, None)
                if callable(method):
                    health_method = method
                    health_method_name = candidate
                    break

            if health_method is None:
                details["healthy"] = True
                details["status"] = "available"
                report[entry.name] = details
                continue

            try:
                result = health_method()
                details["healthy"] = self._interpret_health_result(result)
                details["status"] = "healthy" if details["healthy"] else "unhealthy"
                details["health_method"] = health_method_name
                details["details"] = result
            except Exception as exc:
                self._logger.exception(
                    "Health check failed for service '%s'.",
                    entry.name,
                )
                details["healthy"] = False
                details["status"] = "health_check_error"
                details["health_method"] = health_method_name
                details["error"] = str(exc)

            report[entry.name] = details

        return dict(sorted(report.items()))

    @staticmethod
    def _interpret_health_result(result: Any) -> bool:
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
                    "available",
                    "ready",
                    "running",
                    "up",
                }

        if isinstance(result, str):
            return result.strip().lower() in {
                "ok",
                "healthy",
                "available",
                "ready",
                "running",
                "up",
            }

        return result is not None

    def __contains__(self, name: object) -> bool:
        if not isinstance(name, str):
            return False
        try:
            return self.contains(name)
        except (TypeError, ValueError):
            return False

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(services={len(self)})"
