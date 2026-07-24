"""
Plugin registry service for On Watch Network Monitor.

This module tracks plugin metadata, runtime state, dependencies, health, and
enablement. It is intentionally independent of Flask and application startup
so it can be introduced safely before Phase 31 bootstrap integration.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence, Tuple


LOGGER = logging.getLogger(__name__)


class PluginRegistryError(RuntimeError):
    """Base exception for plugin registry failures."""


class PluginAlreadyRegisteredError(PluginRegistryError):
    """Raised when a plugin identifier is registered more than once."""


class PluginNotRegisteredError(PluginRegistryError):
    """Raised when a requested plugin identifier is not registered."""


class PluginDependencyError(PluginRegistryError):
    """Raised when plugin dependency requirements are invalid or unmet."""


class PluginStateError(PluginRegistryError):
    """Raised when a plugin state transition is invalid."""


class PluginState(str, Enum):
    """Supported runtime states for a registered plugin."""

    REGISTERED = "registered"
    DISABLED = "disabled"
    LOADING = "loading"
    LOADED = "loaded"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"


@dataclass(frozen=True)
class PluginMetadataRecord:
    """Immutable normalized metadata stored by the plugin registry."""

    plugin_id: str
    name: str
    version: str
    description: str = ""
    author: str = ""
    dependencies: Tuple[str, ...] = field(default_factory=tuple)
    optional_dependencies: Tuple[str, ...] = field(default_factory=tuple)
    tags: Tuple[str, ...] = field(default_factory=tuple)
    minimum_app_version: Optional[str] = None
    maximum_app_version: Optional[str] = None


@dataclass(frozen=True)
class PluginStatusRecord:
    """Immutable snapshot of one registered plugin."""

    metadata: PluginMetadataRecord
    enabled: bool
    state: PluginState
    registered_at: datetime
    updated_at: datetime
    started_at: Optional[datetime]
    stopped_at: Optional[datetime]
    failure_count: int
    last_error: Optional[str]
    health: Mapping[str, Any]


@dataclass
class _PluginEntry:
    """Internal mutable plugin registry entry."""

    metadata: PluginMetadataRecord
    plugin: Any
    enabled: bool
    state: PluginState
    registered_at: datetime
    updated_at: datetime
    started_at: Optional[datetime] = None
    stopped_at: Optional[datetime] = None
    failure_count: int = 0
    last_error: Optional[str] = None
    health: Dict[str, Any] = field(default_factory=dict)


class PluginRegistryService:
    """
    Thread-safe registry for plugin metadata and runtime state.

    The registry does not import plugin classes directly and does not perform
    lifecycle operations itself. Lifecycle actions will be handled by the
    future PluginManagerService. This service remains the authoritative source
    for plugin registration, enablement, dependency visibility, runtime state,
    and health snapshots.
    """

    _ALLOWED_TRANSITIONS: Mapping[PluginState, Tuple[PluginState, ...]] = {
        PluginState.REGISTERED: (
            PluginState.DISABLED,
            PluginState.LOADING,
            PluginState.FAILED,
        ),
        PluginState.DISABLED: (
            PluginState.REGISTERED,
            PluginState.LOADING,
            PluginState.FAILED,
        ),
        PluginState.LOADING: (
            PluginState.LOADED,
            PluginState.FAILED,
        ),
        PluginState.LOADED: (
            PluginState.STARTING,
            PluginState.STOPPED,
            PluginState.DISABLED,
            PluginState.FAILED,
        ),
        PluginState.STARTING: (
            PluginState.RUNNING,
            PluginState.FAILED,
        ),
        PluginState.RUNNING: (
            PluginState.STOPPING,
            PluginState.FAILED,
        ),
        PluginState.STOPPING: (
            PluginState.STOPPED,
            PluginState.FAILED,
        ),
        PluginState.STOPPED: (
            PluginState.STARTING,
            PluginState.LOADING,
            PluginState.DISABLED,
            PluginState.FAILED,
        ),
        PluginState.FAILED: (
            PluginState.LOADING,
            PluginState.STARTING,
            PluginState.STOPPING,
            PluginState.STOPPED,
            PluginState.DISABLED,
            PluginState.REGISTERED,
        ),
    }

    def __init__(self, logger: Optional[logging.Logger] = None) -> None:
        self._logger = logger or LOGGER
        self._entries: Dict[str, _PluginEntry] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _normalize_identifier(plugin_id: str) -> str:
        if not isinstance(plugin_id, str):
            raise TypeError("Plugin identifier must be a string.")

        normalized = plugin_id.strip().lower().replace(" ", "_")
        if not normalized:
            raise ValueError("Plugin identifier cannot be empty.")

        allowed = set("abcdefghijklmnopqrstuvwxyz0123456789._-")
        if any(character not in allowed for character in normalized):
            raise ValueError(
                "Plugin identifier may contain only lowercase letters, "
                "numbers, periods, underscores, and hyphens."
            )

        return normalized

    @staticmethod
    def _normalize_text(value: Optional[str], field_name: str) -> str:
        if value is None:
            return ""
        if not isinstance(value, str):
            raise TypeError(f"{field_name} must be a string.")
        return value.strip()

    @classmethod
    def _normalize_identifier_sequence(
        cls,
        values: Optional[Sequence[str]],
        *,
        exclude: Optional[str] = None,
    ) -> Tuple[str, ...]:
        if values is None:
            return tuple()

        if isinstance(values, str):
            raise TypeError("Dependency and tag collections must be sequences.")

        normalized = []
        seen = set()

        for value in values:
            item = cls._normalize_identifier(value)
            if exclude is not None and item == exclude:
                raise PluginDependencyError(
                    f"Plugin '{exclude}' cannot depend on itself."
                )
            if item not in seen:
                seen.add(item)
                normalized.append(item)

        return tuple(normalized)

    @classmethod
    def build_metadata(
        cls,
        *,
        plugin_id: str,
        name: str,
        version: str,
        description: str = "",
        author: str = "",
        dependencies: Optional[Sequence[str]] = None,
        optional_dependencies: Optional[Sequence[str]] = None,
        tags: Optional[Sequence[str]] = None,
        minimum_app_version: Optional[str] = None,
        maximum_app_version: Optional[str] = None,
    ) -> PluginMetadataRecord:
        """Validate and construct normalized plugin metadata."""

        normalized_id = cls._normalize_identifier(plugin_id)
        normalized_name = cls._normalize_text(name, "name")
        normalized_version = cls._normalize_text(version, "version")

        if not normalized_name:
            raise ValueError("Plugin name cannot be empty.")
        if not normalized_version:
            raise ValueError("Plugin version cannot be empty.")

        required_dependencies = cls._normalize_identifier_sequence(
            dependencies,
            exclude=normalized_id,
        )
        optional = cls._normalize_identifier_sequence(
            optional_dependencies,
            exclude=normalized_id,
        )

        overlap = set(required_dependencies).intersection(optional)
        if overlap:
            duplicate_text = ", ".join(sorted(overlap))
            raise PluginDependencyError(
                "Dependencies cannot be both required and optional: "
                f"{duplicate_text}"
            )

        normalized_tags = tuple(
            sorted(
                {
                    cls._normalize_text(tag, "tag").lower()
                    for tag in (tags or ())
                    if cls._normalize_text(tag, "tag")
                }
            )
        )

        return PluginMetadataRecord(
            plugin_id=normalized_id,
            name=normalized_name,
            version=normalized_version,
            description=cls._normalize_text(description, "description"),
            author=cls._normalize_text(author, "author"),
            dependencies=required_dependencies,
            optional_dependencies=optional,
            tags=normalized_tags,
            minimum_app_version=(
                cls._normalize_text(minimum_app_version, "minimum_app_version")
                or None
            ),
            maximum_app_version=(
                cls._normalize_text(maximum_app_version, "maximum_app_version")
                or None
            ),
        )

    @staticmethod
    def _metadata_from_object(metadata: Any) -> PluginMetadataRecord:
        if isinstance(metadata, PluginMetadataRecord):
            return metadata

        if isinstance(metadata, Mapping):
            return PluginRegistryService.build_metadata(
                plugin_id=metadata.get("plugin_id") or metadata.get("id"),
                name=metadata.get("name"),
                version=metadata.get("version"),
                description=metadata.get("description", ""),
                author=metadata.get("author", ""),
                dependencies=metadata.get("dependencies"),
                optional_dependencies=metadata.get("optional_dependencies"),
                tags=metadata.get("tags"),
                minimum_app_version=metadata.get("minimum_app_version"),
                maximum_app_version=metadata.get("maximum_app_version"),
            )

        plugin_id = getattr(metadata, "plugin_id", None) or getattr(metadata, "id", None)
        return PluginRegistryService.build_metadata(
            plugin_id=plugin_id,
            name=getattr(metadata, "name", None),
            version=getattr(metadata, "version", None),
            description=getattr(metadata, "description", ""),
            author=getattr(metadata, "author", ""),
            dependencies=getattr(metadata, "dependencies", None),
            optional_dependencies=getattr(
                metadata,
                "optional_dependencies",
                None,
            ),
            tags=getattr(metadata, "tags", None),
            minimum_app_version=getattr(
                metadata,
                "minimum_app_version",
                None,
            ),
            maximum_app_version=getattr(
                metadata,
                "maximum_app_version",
                None,
            ),
        )

    def register(
        self,
        metadata: Any,
        plugin: Any,
        *,
        enabled: bool = True,
        replace_existing: bool = False,
    ) -> PluginStatusRecord:
        """
        Register a plugin instance and its metadata.

        Args:
            metadata: PluginMetadataRecord, mapping, or compatible object.
            plugin: Plugin runtime object. ``None`` is not allowed.
            enabled: Initial enablement state.
            replace_existing: Replace a prior registration when True.
        """

        normalized_metadata = self._metadata_from_object(metadata)
        plugin_id = normalized_metadata.plugin_id

        if plugin is None:
            raise ValueError(f"Plugin '{plugin_id}' cannot be None.")

        now = datetime.now(timezone.utc)
        initial_state = (
            PluginState.REGISTERED if enabled else PluginState.DISABLED
        )

        with self._lock:
            existing = self._entries.get(plugin_id)
            if existing is not None and not replace_existing:
                raise PluginAlreadyRegisteredError(
                    f"Plugin '{plugin_id}' is already registered."
                )

            self._entries[plugin_id] = _PluginEntry(
                metadata=normalized_metadata,
                plugin=plugin,
                enabled=bool(enabled),
                state=initial_state,
                registered_at=now,
                updated_at=now,
            )

            snapshot = self._snapshot_entry(self._entries[plugin_id])

        self._logger.info(
            "Registered plugin '%s' version '%s' (enabled=%s).",
            plugin_id,
            normalized_metadata.version,
            enabled,
        )
        return snapshot

    def unregister(
        self,
        plugin_id: str,
        *,
        missing_ok: bool = False,
    ) -> Any:
        """Remove and return a registered plugin object."""

        normalized_id = self._normalize_identifier(plugin_id)

        with self._lock:
            entry = self._entries.pop(normalized_id, None)

        if entry is None:
            if missing_ok:
                return None
            raise PluginNotRegisteredError(
                f"Plugin '{normalized_id}' is not registered."
            )

        self._logger.info("Unregistered plugin '%s'.", normalized_id)
        return entry.plugin

    def get_plugin(self, plugin_id: str) -> Any:
        """Return a registered plugin runtime object."""

        normalized_id = self._normalize_identifier(plugin_id)

        with self._lock:
            entry = self._entries.get(normalized_id)
            if entry is None:
                raise PluginNotRegisteredError(
                    f"Plugin '{normalized_id}' is not registered."
                )
            return entry.plugin

    def get_optional(self, plugin_id: str, default: Any = None) -> Any:
        """Return a registered plugin or ``default`` when absent."""

        normalized_id = self._normalize_identifier(plugin_id)

        with self._lock:
            entry = self._entries.get(normalized_id)
            return default if entry is None else entry.plugin

    def get_metadata(self, plugin_id: str) -> PluginMetadataRecord:
        """Return immutable metadata for a registered plugin."""

        normalized_id = self._normalize_identifier(plugin_id)

        with self._lock:
            entry = self._entries.get(normalized_id)
            if entry is None:
                raise PluginNotRegisteredError(
                    f"Plugin '{normalized_id}' is not registered."
                )
            return entry.metadata

    def update_metadata(
        self,
        plugin_id: str,
        **changes: Any,
    ) -> PluginMetadataRecord:
        """Update supported metadata fields while preserving validation."""

        normalized_id = self._normalize_identifier(plugin_id)

        with self._lock:
            entry = self._entries.get(normalized_id)
            if entry is None:
                raise PluginNotRegisteredError(
                    f"Plugin '{normalized_id}' is not registered."
                )

            current = entry.metadata
            data = {
                "plugin_id": current.plugin_id,
                "name": current.name,
                "version": current.version,
                "description": current.description,
                "author": current.author,
                "dependencies": current.dependencies,
                "optional_dependencies": current.optional_dependencies,
                "tags": current.tags,
                "minimum_app_version": current.minimum_app_version,
                "maximum_app_version": current.maximum_app_version,
            }
            data.update(changes)

            if self._normalize_identifier(data["plugin_id"]) != normalized_id:
                raise ValueError("Plugin identifier cannot be changed in place.")

            updated = self.build_metadata(**data)
            entry.metadata = updated
            entry.updated_at = datetime.now(timezone.utc)
            return updated

    def set_enabled(
        self,
        plugin_id: str,
        enabled: bool,
    ) -> PluginStatusRecord:
        """Enable or disable a plugin registration."""

        normalized_id = self._normalize_identifier(plugin_id)
        now = datetime.now(timezone.utc)

        with self._lock:
            entry = self._entries.get(normalized_id)
            if entry is None:
                raise PluginNotRegisteredError(
                    f"Plugin '{normalized_id}' is not registered."
                )

            target = bool(enabled)
            entry.enabled = target
            entry.updated_at = now

            if not target and entry.state not in {
                PluginState.RUNNING,
                PluginState.STARTING,
                PluginState.STOPPING,
            }:
                entry.state = PluginState.DISABLED
            elif target and entry.state == PluginState.DISABLED:
                entry.state = PluginState.REGISTERED

            snapshot = self._snapshot_entry(entry)

        self._logger.info(
            "Plugin '%s' enabled state changed to %s.",
            normalized_id,
            target,
        )
        return snapshot

    def set_state(
        self,
        plugin_id: str,
        state: PluginState | str,
        *,
        error: Optional[BaseException | str] = None,
        force: bool = False,
    ) -> PluginStatusRecord:
        """Apply a validated plugin runtime state transition."""

        normalized_id = self._normalize_identifier(plugin_id)
        target_state = self._coerce_state(state)
        now = datetime.now(timezone.utc)

        with self._lock:
            entry = self._entries.get(normalized_id)
            if entry is None:
                raise PluginNotRegisteredError(
                    f"Plugin '{normalized_id}' is not registered."
                )

            if not force and target_state != entry.state:
                allowed = self._ALLOWED_TRANSITIONS.get(entry.state, tuple())
                if target_state not in allowed:
                    raise PluginStateError(
                        f"Invalid plugin state transition for '{normalized_id}': "
                        f"{entry.state.value} -> {target_state.value}"
                    )

            entry.state = target_state
            entry.updated_at = now

            if target_state == PluginState.RUNNING:
                entry.started_at = now
                entry.stopped_at = None
                entry.last_error = None
            elif target_state in {
                PluginState.STOPPED,
                PluginState.DISABLED,
            }:
                entry.stopped_at = now
            elif target_state == PluginState.FAILED:
                entry.failure_count += 1
                entry.last_error = self._format_error(error)

            snapshot = self._snapshot_entry(entry)

        self._logger.debug(
            "Plugin '%s' state changed to '%s'.",
            normalized_id,
            target_state.value,
        )
        return snapshot

    def record_failure(
        self,
        plugin_id: str,
        error: BaseException | str,
    ) -> PluginStatusRecord:
        """Record a plugin failure and transition it to FAILED."""

        return self.set_state(
            plugin_id,
            PluginState.FAILED,
            error=error,
            force=True,
        )

    def clear_failure(self, plugin_id: str) -> PluginStatusRecord:
        """Clear the stored error without changing the plugin state."""

        normalized_id = self._normalize_identifier(plugin_id)

        with self._lock:
            entry = self._entries.get(normalized_id)
            if entry is None:
                raise PluginNotRegisteredError(
                    f"Plugin '{normalized_id}' is not registered."
                )

            entry.last_error = None
            entry.updated_at = datetime.now(timezone.utc)
            return self._snapshot_entry(entry)

    def update_health(
        self,
        plugin_id: str,
        health: Mapping[str, Any],
    ) -> PluginStatusRecord:
        """Replace a plugin's health payload with a defensive copy."""

        normalized_id = self._normalize_identifier(plugin_id)

        if not isinstance(health, Mapping):
            raise TypeError("Plugin health must be a mapping.")

        with self._lock:
            entry = self._entries.get(normalized_id)
            if entry is None:
                raise PluginNotRegisteredError(
                    f"Plugin '{normalized_id}' is not registered."
                )

            entry.health = dict(health)
            entry.updated_at = datetime.now(timezone.utc)
            return self._snapshot_entry(entry)

    def contains(self, plugin_id: str) -> bool:
        """Return whether a plugin identifier is registered."""

        normalized_id = self._normalize_identifier(plugin_id)
        with self._lock:
            return normalized_id in self._entries

    def is_enabled(self, plugin_id: str) -> bool:
        """Return whether a registered plugin is enabled."""

        return self.get_status(plugin_id).enabled

    def get_state(self, plugin_id: str) -> PluginState:
        """Return the current runtime state of a registered plugin."""

        return self.get_status(plugin_id).state

    def get_status(self, plugin_id: str) -> PluginStatusRecord:
        """Return an immutable status snapshot for one plugin."""

        normalized_id = self._normalize_identifier(plugin_id)

        with self._lock:
            entry = self._entries.get(normalized_id)
            if entry is None:
                raise PluginNotRegisteredError(
                    f"Plugin '{normalized_id}' is not registered."
                )
            return self._snapshot_entry(entry)

    def list_statuses(
        self,
        *,
        enabled: Optional[bool] = None,
        state: Optional[PluginState | str] = None,
        tag: Optional[str] = None,
    ) -> Tuple[PluginStatusRecord, ...]:
        """Return filtered plugin status snapshots sorted by plugin ID."""

        target_state = self._coerce_state(state) if state is not None else None
        normalized_tag = (
            self._normalize_text(tag, "tag").lower() if tag is not None else None
        )

        with self._lock:
            entries: Iterable[_PluginEntry] = tuple(self._entries.values())

        snapshots = []
        for entry in entries:
            if enabled is not None and entry.enabled is not bool(enabled):
                continue
            if target_state is not None and entry.state != target_state:
                continue
            if normalized_tag is not None and normalized_tag not in entry.metadata.tags:
                continue
            snapshots.append(self._snapshot_entry(entry))

        return tuple(
            sorted(
                snapshots,
                key=lambda item: item.metadata.plugin_id,
            )
        )

    def names(self) -> Tuple[str, ...]:
        """Return registered plugin identifiers in sorted order."""

        with self._lock:
            return tuple(sorted(self._entries))

    def enabled_plugins(self) -> Tuple[str, ...]:
        """Return enabled plugin identifiers in sorted order."""

        with self._lock:
            return tuple(
                sorted(
                    plugin_id
                    for plugin_id, entry in self._entries.items()
                    if entry.enabled
                )
            )

    def disabled_plugins(self) -> Tuple[str, ...]:
        """Return disabled plugin identifiers in sorted order."""

        with self._lock:
            return tuple(
                sorted(
                    plugin_id
                    for plugin_id, entry in self._entries.items()
                    if not entry.enabled
                )
            )

    def validate_dependencies(
        self,
        plugin_id: Optional[str] = None,
        *,
        require_enabled: bool = True,
    ) -> Dict[str, Tuple[str, ...]]:
        """
        Return missing required dependencies by plugin identifier.

        An empty mapping means all checked dependencies are satisfied.
        """

        with self._lock:
            if plugin_id is not None:
                normalized_id = self._normalize_identifier(plugin_id)
                entry = self._entries.get(normalized_id)
                if entry is None:
                    raise PluginNotRegisteredError(
                        f"Plugin '{normalized_id}' is not registered."
                    )
                entries = (entry,)
            else:
                entries = tuple(self._entries.values())

            missing: Dict[str, Tuple[str, ...]] = {}
            for entry in entries:
                absent = []
                for dependency in entry.metadata.dependencies:
                    dependency_entry = self._entries.get(dependency)
                    if dependency_entry is None:
                        absent.append(dependency)
                    elif require_enabled and not dependency_entry.enabled:
                        absent.append(dependency)

                if absent:
                    missing[entry.metadata.plugin_id] = tuple(absent)

        return dict(sorted(missing.items()))

    def dependency_order(
        self,
        plugin_ids: Optional[Sequence[str]] = None,
        *,
        enabled_only: bool = True,
    ) -> Tuple[str, ...]:
        """
        Return a topological plugin order based on required dependencies.

        Raises PluginDependencyError when a dependency cycle exists or a
        requested plugin has an unavailable required dependency.
        """

        with self._lock:
            if plugin_ids is None:
                selected = {
                    plugin_id
                    for plugin_id, entry in self._entries.items()
                    if not enabled_only or entry.enabled
                }
            else:
                selected = {
                    self._normalize_identifier(plugin_id)
                    for plugin_id in plugin_ids
                }

            for plugin_id in selected:
                if plugin_id not in self._entries:
                    raise PluginNotRegisteredError(
                        f"Plugin '{plugin_id}' is not registered."
                    )

            graph: Dict[str, Tuple[str, ...]] = {}
            for plugin_id in selected:
                entry = self._entries[plugin_id]
                dependencies = []
                for dependency in entry.metadata.dependencies:
                    dependency_entry = self._entries.get(dependency)
                    if dependency_entry is None:
                        raise PluginDependencyError(
                            f"Plugin '{plugin_id}' requires missing plugin "
                            f"'{dependency}'."
                        )
                    if enabled_only and not dependency_entry.enabled:
                        raise PluginDependencyError(
                            f"Plugin '{plugin_id}' requires disabled plugin "
                            f"'{dependency}'."
                        )
                    if dependency in selected:
                        dependencies.append(dependency)
                graph[plugin_id] = tuple(dependencies)

        temporary = set()
        permanent = set()
        ordered = []

        def visit(node: str) -> None:
            if node in permanent:
                return
            if node in temporary:
                raise PluginDependencyError(
                    f"Plugin dependency cycle detected at '{node}'."
                )

            temporary.add(node)
            for dependency in graph[node]:
                visit(dependency)
            temporary.remove(node)
            permanent.add(node)
            ordered.append(node)

        for node in sorted(graph):
            visit(node)

        return tuple(ordered)

    def snapshot(self) -> Mapping[str, PluginStatusRecord]:
        """Return a read-only mapping of plugin IDs to status snapshots."""

        with self._lock:
            values = {
                plugin_id: self._snapshot_entry(entry)
                for plugin_id, entry in self._entries.items()
            }

        return MappingProxyType(dict(sorted(values.items())))

    def clear(self) -> None:
        """Remove all plugin registrations."""

        with self._lock:
            self._entries.clear()

        self._logger.debug("Cleared plugin registry.")

    @staticmethod
    def _coerce_state(state: PluginState | str) -> PluginState:
        if isinstance(state, PluginState):
            return state
        if isinstance(state, str):
            try:
                return PluginState(state.strip().lower())
            except ValueError as exc:
                valid = ", ".join(item.value for item in PluginState)
                raise ValueError(
                    f"Invalid plugin state '{state}'. Valid states: {valid}"
                ) from exc
        raise TypeError("Plugin state must be a PluginState or string.")

    @staticmethod
    def _format_error(error: Optional[BaseException | str]) -> Optional[str]:
        if error is None:
            return None
        if isinstance(error, BaseException):
            return f"{error.__class__.__name__}: {error}"
        return str(error)

    @staticmethod
    def _snapshot_entry(entry: _PluginEntry) -> PluginStatusRecord:
        return PluginStatusRecord(
            metadata=entry.metadata,
            enabled=entry.enabled,
            state=entry.state,
            registered_at=entry.registered_at,
            updated_at=entry.updated_at,
            started_at=entry.started_at,
            stopped_at=entry.stopped_at,
            failure_count=entry.failure_count,
            last_error=entry.last_error,
            health=MappingProxyType(dict(entry.health)),
        )

    def __contains__(self, plugin_id: object) -> bool:
        if not isinstance(plugin_id, str):
            return False
        try:
            return self.contains(plugin_id)
        except (TypeError, ValueError):
            return False

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(plugins={len(self)})"
