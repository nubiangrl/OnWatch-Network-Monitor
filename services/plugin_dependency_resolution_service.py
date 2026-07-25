"""Phase 31.4 plugin dependency resolution service."""

from __future__ import annotations

import heapq
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from services.plugin_metadata_validation_service import (
    MetadataValidationStatus,
    PluginMetadataValidationReport,
)


LOGGER = logging.getLogger(__name__)


class DependencyResolutionStatus(str, Enum):
    RESOLVED = "resolved"
    BLOCKED = "blocked"
    MISSING_REQUIRED = "missing_required"
    CIRCULAR_DEPENDENCY = "circular_dependency"
    VALIDATION_FAILED = "validation_failed"


@dataclass(frozen=True)
class PluginDependencyResolutionRecord:
    plugin_id: str
    directory_name: str
    plugin_path: str
    status: DependencyResolutionStatus
    resolved_at: datetime
    required_plugins: Tuple[str, ...] = field(default_factory=tuple)
    optional_plugins: Tuple[str, ...] = field(default_factory=tuple)
    missing_required_plugins: Tuple[str, ...] = field(default_factory=tuple)
    missing_optional_plugins: Tuple[str, ...] = field(default_factory=tuple)
    cycle_members: Tuple[str, ...] = field(default_factory=tuple)
    load_order_index: Optional[int] = None
    errors: Tuple[str, ...] = field(default_factory=tuple)
    warnings: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def resolved(self) -> bool:
        return self.status == DependencyResolutionStatus.RESOLVED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "directory_name": self.directory_name,
            "plugin_path": self.plugin_path,
            "status": self.status.value,
            "resolved": self.resolved,
            "resolved_at": self.resolved_at.isoformat(),
            "required_plugins": list(self.required_plugins),
            "optional_plugins": list(self.optional_plugins),
            "missing_required_plugins": list(self.missing_required_plugins),
            "missing_optional_plugins": list(self.missing_optional_plugins),
            "cycle_members": list(self.cycle_members),
            "load_order_index": self.load_order_index,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class PluginDependencyResolutionReport:
    started_at: datetime
    completed_at: datetime
    records: Tuple[PluginDependencyResolutionRecord, ...]
    load_order: Tuple[str, ...]
    dependency_graph: Mapping[str, Tuple[str, ...]]
    reverse_dependency_graph: Mapping[str, Tuple[str, ...]]
    cycles: Tuple[Tuple[str, ...], ...] = field(default_factory=tuple)
    errors: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def resolved_plugins(self) -> Tuple[PluginDependencyResolutionRecord, ...]:
        return tuple(record for record in self.records if record.resolved)

    @property
    def blocked_plugins(self) -> Tuple[PluginDependencyResolutionRecord, ...]:
        return tuple(record for record in self.records if not record.resolved)

    @property
    def success(self) -> bool:
        return not self.errors and not self.blocked_plugins

    def to_dict(self) -> Dict[str, Any]:
        return {
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "duration_ms": round(
                (self.completed_at - self.started_at).total_seconds() * 1000,
                3,
            ),
            "success": self.success,
            "plugin_count": len(self.records),
            "resolved_count": len(self.resolved_plugins),
            "blocked_count": len(self.blocked_plugins),
            "load_order": list(self.load_order),
            "dependency_graph": {
                key: list(value) for key, value in self.dependency_graph.items()
            },
            "reverse_dependency_graph": {
                key: list(value)
                for key, value in self.reverse_dependency_graph.items()
            },
            "cycles": [list(cycle) for cycle in self.cycles],
            "errors": list(self.errors),
            "plugins": [record.to_dict() for record in self.records],
        }


class PluginDependencyResolutionService:
    """Resolve validated plugin dependencies into a deterministic load order."""

    def __init__(
        self,
        *,
        logger: Optional[logging.Logger] = None,
        include_available_optional_dependencies_in_order: bool = True,
    ) -> None:
        self._logger = logger or LOGGER
        self._include_optional = bool(
            include_available_optional_dependencies_in_order
        )
        self._lock = threading.RLock()
        self._last_report: Optional[PluginDependencyResolutionReport] = None

    @property
    def last_report(self) -> Optional[PluginDependencyResolutionReport]:
        with self._lock:
            return self._last_report

    def resolve(
        self,
        validation_report: PluginMetadataValidationReport,
    ) -> PluginDependencyResolutionReport:
        if not isinstance(validation_report, PluginMetadataValidationReport):
            raise TypeError(
                "validation_report must be a PluginMetadataValidationReport."
            )

        started_at = datetime.now(timezone.utc)

        with self._lock:
            valid_records = {
                record.plugin_id: record
                for record in validation_report.records
                if (
                    record.status == MetadataValidationStatus.VALID
                    and record.metadata is not None
                    and record.plugin_id
                )
            }

            graph: Dict[str, Set[str]] = {
                plugin_id: set() for plugin_id in valid_records
            }
            reverse_graph: Dict[str, Set[str]] = {
                plugin_id: set() for plugin_id in valid_records
            }
            missing_required: Dict[str, Tuple[str, ...]] = {}
            missing_optional: Dict[str, Tuple[str, ...]] = {}

            for plugin_id, record in valid_records.items():
                metadata = record.metadata
                assert metadata is not None

                missing_required[plugin_id] = tuple(
                    dependency
                    for dependency in metadata.required_plugins
                    if dependency not in valid_records
                )
                missing_optional[plugin_id] = tuple(
                    dependency
                    for dependency in metadata.optional_plugins
                    if dependency not in valid_records
                )

                dependencies = list(metadata.required_plugins)
                if self._include_optional:
                    dependencies.extend(metadata.optional_plugins)

                for dependency in dependencies:
                    if dependency in valid_records:
                        graph[plugin_id].add(dependency)
                        reverse_graph[dependency].add(plugin_id)

            blocked_missing = self._expand_blocked(
                reverse_graph,
                {
                    plugin_id
                    for plugin_id, missing in missing_required.items()
                    if missing
                },
            )

            active = set(valid_records) - blocked_missing
            active_graph = {
                plugin_id: {
                    dependency
                    for dependency in graph[plugin_id]
                    if dependency in active
                }
                for plugin_id in active
            }

            cycles = self._find_cycles(active_graph)
            cycle_members = {
                plugin_id for cycle in cycles for plugin_id in cycle
            }
            blocked_cycle = (
                self._expand_blocked(reverse_graph, cycle_members)
                - cycle_members
            )

            resolvable = active - cycle_members - blocked_cycle
            resolvable_graph = {
                plugin_id: {
                    dependency
                    for dependency in graph[plugin_id]
                    if dependency in resolvable
                }
                for plugin_id in resolvable
            }

            load_order = self._topological_order(resolvable_graph)
            load_index = {
                plugin_id: index
                for index, plugin_id in enumerate(load_order)
            }

            records = self._build_records(
                validation_report,
                missing_required,
                missing_optional,
                blocked_missing,
                cycle_members,
                blocked_cycle,
                cycles,
                load_index,
            )

            errors = list(validation_report.errors)
            if any(missing_required.values()):
                errors.append(
                    "One or more plugins have missing required dependencies."
                )
            if cycles:
                errors.append(
                    "One or more circular plugin dependencies were detected."
                )

            report = PluginDependencyResolutionReport(
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                records=tuple(records),
                load_order=tuple(load_order),
                dependency_graph=MappingProxyType({
                    key: tuple(sorted(value))
                    for key, value in sorted(graph.items())
                }),
                reverse_dependency_graph=MappingProxyType({
                    key: tuple(sorted(value))
                    for key, value in sorted(reverse_graph.items())
                }),
                cycles=tuple(cycles),
                errors=tuple(errors),
            )
            self._last_report = report
            return report

    def _build_records(
        self,
        validation_report: PluginMetadataValidationReport,
        missing_required: Mapping[str, Tuple[str, ...]],
        missing_optional: Mapping[str, Tuple[str, ...]],
        blocked_missing: Set[str],
        cycle_members: Set[str],
        blocked_cycle: Set[str],
        cycles: Sequence[Tuple[str, ...]],
        load_index: Mapping[str, int],
    ) -> List[PluginDependencyResolutionRecord]:
        cycle_lookup: Dict[str, Tuple[str, ...]] = {}
        for cycle in cycles:
            for plugin_id in cycle:
                cycle_lookup[plugin_id] = cycle

        results: List[PluginDependencyResolutionRecord] = []

        for record in validation_report.records:
            plugin_id = record.plugin_id

            if (
                record.status != MetadataValidationStatus.VALID
                or record.metadata is None
                or not plugin_id
            ):
                results.append(
                    PluginDependencyResolutionRecord(
                        plugin_id=plugin_id,
                        directory_name=record.directory_name,
                        plugin_path=record.plugin_path,
                        status=DependencyResolutionStatus.VALIDATION_FAILED,
                        resolved_at=datetime.now(timezone.utc),
                        errors=tuple(record.errors)
                        or ("Plugin metadata validation did not pass.",),
                        warnings=tuple(record.warnings),
                    )
                )
                continue

            metadata = record.metadata
            missing_req = missing_required.get(plugin_id, tuple())
            missing_opt = missing_optional.get(plugin_id, tuple())
            errors: List[str] = []
            warnings = list(record.warnings)

            if missing_opt:
                warnings.append(
                    "Missing optional plugins: " + ", ".join(missing_opt)
                )

            if missing_req:
                status = DependencyResolutionStatus.MISSING_REQUIRED
                errors.append(
                    "Missing required plugins: " + ", ".join(missing_req)
                )
            elif plugin_id in cycle_members:
                status = DependencyResolutionStatus.CIRCULAR_DEPENDENCY
                cycle = cycle_lookup.get(plugin_id, tuple())
                if cycle:
                    errors.append(
                        "Circular dependency detected: "
                        + " -> ".join(cycle + (cycle[0],))
                    )
                else:
                    errors.append("Circular dependency detected.")
            elif plugin_id in blocked_missing:
                status = DependencyResolutionStatus.BLOCKED
                errors.append(
                    "Blocked by a dependency with missing requirements."
                )
            elif plugin_id in blocked_cycle:
                status = DependencyResolutionStatus.BLOCKED
                errors.append(
                    "Blocked by a circular dependency."
                )
            elif plugin_id in load_index:
                status = DependencyResolutionStatus.RESOLVED
            else:
                status = DependencyResolutionStatus.BLOCKED
                errors.append("Plugin could not be placed in the load order.")

            results.append(
                PluginDependencyResolutionRecord(
                    plugin_id=plugin_id,
                    directory_name=record.directory_name,
                    plugin_path=record.plugin_path,
                    status=status,
                    resolved_at=datetime.now(timezone.utc),
                    required_plugins=metadata.required_plugins,
                    optional_plugins=metadata.optional_plugins,
                    missing_required_plugins=missing_req,
                    missing_optional_plugins=missing_opt,
                    cycle_members=cycle_lookup.get(plugin_id, tuple()),
                    load_order_index=load_index.get(plugin_id),
                    errors=tuple(errors),
                    warnings=tuple(warnings),
                )
            )

        return sorted(
            results,
            key=lambda item: (
                item.load_order_index
                if item.load_order_index is not None
                else 10**9,
                item.plugin_id,
                item.directory_name,
            ),
        )

    @staticmethod
    def _expand_blocked(
        reverse_graph: Mapping[str, Set[str]],
        initial: Set[str],
    ) -> Set[str]:
        blocked = set(initial)
        queue = list(sorted(initial))

        while queue:
            plugin_id = queue.pop(0)
            for dependent in sorted(reverse_graph.get(plugin_id, set())):
                if dependent not in blocked:
                    blocked.add(dependent)
                    queue.append(dependent)

        return blocked

    @staticmethod
    def _topological_order(
        graph: Mapping[str, Set[str]],
    ) -> List[str]:
        indegree = {
            plugin_id: len(dependencies)
            for plugin_id, dependencies in graph.items()
        }
        dependents: Dict[str, Set[str]] = {
            plugin_id: set() for plugin_id in graph
        }

        for plugin_id, dependencies in graph.items():
            for dependency in dependencies:
                dependents.setdefault(dependency, set()).add(plugin_id)

        ready = [
            plugin_id
            for plugin_id, degree in indegree.items()
            if degree == 0
        ]
        heapq.heapify(ready)

        order: List[str] = []
        while ready:
            plugin_id = heapq.heappop(ready)
            order.append(plugin_id)

            for dependent in sorted(dependents.get(plugin_id, set())):
                indegree[dependent] -= 1
                if indegree[dependent] == 0:
                    heapq.heappush(ready, dependent)

        return order

    @staticmethod
    def _find_cycles(
        graph: Mapping[str, Set[str]],
    ) -> Tuple[Tuple[str, ...], ...]:
        index = 0
        indexes: Dict[str, int] = {}
        lowlinks: Dict[str, int] = {}
        stack: List[str] = []
        on_stack: Set[str] = set()
        components: List[Tuple[str, ...]] = []

        def visit(plugin_id: str) -> None:
            nonlocal index
            indexes[plugin_id] = index
            lowlinks[plugin_id] = index
            index += 1
            stack.append(plugin_id)
            on_stack.add(plugin_id)

            for dependency in sorted(graph.get(plugin_id, set())):
                if dependency not in indexes:
                    visit(dependency)
                    lowlinks[plugin_id] = min(
                        lowlinks[plugin_id],
                        lowlinks[dependency],
                    )
                elif dependency in on_stack:
                    lowlinks[plugin_id] = min(
                        lowlinks[plugin_id],
                        indexes[dependency],
                    )

            if lowlinks[plugin_id] == indexes[plugin_id]:
                component: List[str] = []
                while stack:
                    member = stack.pop()
                    on_stack.remove(member)
                    component.append(member)
                    if member == plugin_id:
                        break

                normalized = tuple(sorted(component))
                if len(normalized) > 1:
                    components.append(normalized)
                elif (
                    normalized
                    and normalized[0] in graph.get(normalized[0], set())
                ):
                    components.append(normalized)

        for plugin_id in sorted(graph):
            if plugin_id not in indexes:
                visit(plugin_id)

        return tuple(sorted(components))
