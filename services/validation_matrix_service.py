"""
On Watch Network Monitor
Phase 33.1A - Validation Matrix Engine

File:
    services/validation_matrix_service.py

Purpose:
    Central, thread-safe validation engine for the Validation Center.

Scope of Phase 33.1A:
    - Validation data models
    - Module catalog
    - Validation item catalog
    - Provider registration
    - Safe validation execution
    - Enterprise and per-module readiness scoring
    - KPI totals and drill-down data
    - JSON-serializable exports
    - Filtering and lookup helpers
    - Runtime error isolation
    - In-memory result history

Later Phase 33.1 work will add:
    - Flask API routes
    - Validation Center HTML page
    - Application-specific providers
    - Scheduled execution and persistent history

This module deliberately has no Flask dependency so it can be compiled,
imported, and tested independently.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Deque, Dict, Iterable, List, Mapping, Optional, Sequence


LOGGER = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    """Return an RFC 3339-style UTC timestamp."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_key(value: str) -> str:
    """Normalize a display value for IDs and dictionary keys."""
    cleaned = []
    previous_separator = False

    for character in str(value).strip().lower():
        if character.isalnum():
            cleaned.append(character)
            previous_separator = False
        elif not previous_separator:
            cleaned.append("_")
            previous_separator = True

    return "".join(cleaned).strip("_")


class ValidationStatus(str, Enum):
    """Supported validation result states."""

    PASS = "PASS"
    WARNING = "WARNING"
    FAIL = "FAIL"
    PENDING = "PENDING"
    BLOCKED = "BLOCKED"
    NOT_TESTED = "NOT_TESTED"


class ValidationPriority(str, Enum):
    """Validation importance used by weighted readiness scoring."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ValidationCategory(str, Enum):
    """High-level validation groupings used by the dashboard."""

    APPLICATION = "APPLICATION"
    API = "API"
    USER_INTERFACE = "USER_INTERFACE"
    SERVICE = "SERVICE"
    WORKER = "WORKER"
    DISCOVERY = "DISCOVERY"
    TOPOLOGY = "TOPOLOGY"
    MONITORING = "MONITORING"
    DATA = "DATA"
    INTEGRATION = "INTEGRATION"
    SECURITY = "SECURITY"
    OPERATIONS = "OPERATIONS"


PRIORITY_WEIGHTS: Dict[ValidationPriority, float] = {
    ValidationPriority.CRITICAL: 4.0,
    ValidationPriority.HIGH: 3.0,
    ValidationPriority.MEDIUM: 2.0,
    ValidationPriority.LOW: 1.0,
}

STATUS_SCORES: Dict[ValidationStatus, float] = {
    ValidationStatus.PASS: 1.00,
    ValidationStatus.WARNING: 0.70,
    ValidationStatus.PENDING: 0.35,
    ValidationStatus.BLOCKED: 0.15,
    ValidationStatus.NOT_TESTED: 0.00,
    ValidationStatus.FAIL: 0.00,
}


@dataclass(frozen=True)
class ValidationModule:
    """Describes one Validation Center module."""

    id: str
    name: str
    description: str
    display_order: int
    enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ValidationResult:
    """Result returned by a validation provider."""

    status: ValidationStatus
    notes: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_value(cls, value: Any) -> "ValidationResult":
        """
        Convert common provider return values into a ValidationResult.

        Accepted values:
            ValidationResult
            ValidationStatus
            bool
            mapping with status/notes/evidence
        """
        if isinstance(value, cls):
            return value

        if isinstance(value, ValidationStatus):
            return cls(status=value)

        if isinstance(value, bool):
            return cls(
                status=ValidationStatus.PASS if value else ValidationStatus.FAIL
            )

        if isinstance(value, Mapping):
            raw_status = value.get("status", ValidationStatus.NOT_TESTED)
            status = (
                raw_status
                if isinstance(raw_status, ValidationStatus)
                else ValidationStatus(str(raw_status).upper())
            )
            notes = str(value.get("notes", ""))
            raw_evidence = value.get("evidence", {})
            evidence = dict(raw_evidence) if isinstance(raw_evidence, Mapping) else {}
            return cls(status=status, notes=notes, evidence=evidence)

        raise TypeError(
            "Validation providers must return ValidationResult, "
            "ValidationStatus, bool, or a mapping."
        )


@dataclass
class ValidationItem:
    """One validation requirement and its latest execution state."""

    id: str
    module_id: str
    feature: str
    description: str
    category: ValidationCategory = ValidationCategory.APPLICATION
    priority: ValidationPriority = ValidationPriority.MEDIUM
    status: ValidationStatus = ValidationStatus.NOT_TESTED
    provider_name: str = ""
    last_tested: str = ""
    duration_ms: float = 0.0
    notes: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["category"] = self.category.value
        payload["priority"] = self.priority.value
        payload["status"] = self.status.value
        return payload


@dataclass
class ValidationHistoryEntry:
    """Historical snapshot for one executed validation item."""

    item_id: str
    module_id: str
    status: ValidationStatus
    tested_at: str
    duration_ms: float
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["status"] = self.status.value
        return payload


ValidationProvider = Callable[[], Any]


class ValidationMatrixService:
    """
    Thread-safe Validation Matrix engine.

    The service owns the module catalog, validation item catalog, registered
    providers, latest results, history, readiness scoring, and dashboard
    summary generation.
    """

    DEFAULT_MODULES: Sequence[ValidationModule] = (
        ValidationModule("dashboard", "Dashboard", "Primary platform dashboard.", 10),
        ValidationModule("operations", "Operations", "Operational health and controls.", 20),
        ValidationModule("network_map", "Network Map", "Dynamic physical topology display.", 30),
        ValidationModule("provisioning", "Provisioning", "Smart device provisioning workflows.", 40),
        ValidationModule("analytics", "Analytics", "Historical and operational analytics.", 50),
        ValidationModule("noc_tools", "NOC Tools", "Network operations utilities.", 60),
        ValidationModule(
            "monitoring_engine",
            "Monitoring Engine",
            "Core availability and health monitoring.",
            70,
        ),
        ValidationModule("discovery", "Discovery", "SNMP, CDP, LLDP, and endpoint discovery.", 80),
        ValidationModule("topology", "Topology", "Topology construction and reconciliation.", 90),
        ValidationModule("root_cause", "Root Cause", "Physical root-cause intelligence.", 100),
        ValidationModule(
            "infrastructure",
            "Infrastructure",
            "Routers, switches, gateways, and infrastructure state.",
            110,
        ),
        ValidationModule(
            "relationship_engine",
            "Relationship Engine",
            "Host, VM, uplink, and dependency relationships.",
            120,
        ),
        ValidationModule(
            "plugin_framework",
            "Plugin Framework",
            "Plugin registry, SDK, and execution lifecycle.",
            130,
        ),
        ValidationModule(
            "remote_restore",
            "Remote Restore",
            "Remote backup and restore workflows.",
            140,
        ),
        ValidationModule("backup_center", "Backup Center", "Backup targets and job visibility.", 150),
        ValidationModule(
            "knowledge_base",
            "Knowledge Base",
            "Operational documentation and guidance.",
            160,
        ),
        ValidationModule("alerts", "Alerts", "Alert generation, delivery, and synchronization.", 170),
        ValidationModule(
            "voice_alerts",
            "Voice Alerts",
            "Audible alert delivery and controls.",
            180,
        ),
        ValidationModule(
            "system_services",
            "System Services",
            "Service registry, workers, dependencies, and bootstrap.",
            190,
        ),
    )

    def __init__(
        self,
        *,
        history_limit: int = 1000,
        seed_catalog: bool = True,
    ) -> None:
        if history_limit < 1:
            raise ValueError("history_limit must be at least 1")

        self._lock = threading.RLock()
        self._modules: Dict[str, ValidationModule] = {}
        self._items: Dict[str, ValidationItem] = {}
        self._providers: Dict[str, ValidationProvider] = {}
        self._history: Deque[ValidationHistoryEntry] = deque(maxlen=history_limit)
        self._last_run_started = ""
        self._last_run_completed = ""
        self._last_run_duration_ms = 0.0

        for module in self.DEFAULT_MODULES:
            self.register_module(module)

        if seed_catalog:
            self._seed_default_catalog()

    # ------------------------------------------------------------------
    # Catalog registration
    # ------------------------------------------------------------------

    def register_module(
        self,
        module: ValidationModule,
        *,
        replace: bool = False,
    ) -> None:
        if not module.id:
            raise ValueError("Validation module id is required")
        if not module.name:
            raise ValueError("Validation module name is required")

        with self._lock:
            if module.id in self._modules and not replace:
                raise ValueError(f"Validation module already exists: {module.id}")
            self._modules[module.id] = module

    def register_item(
        self,
        item: ValidationItem,
        *,
        replace: bool = False,
    ) -> None:
        self._validate_item(item)

        with self._lock:
            if item.module_id not in self._modules:
                raise KeyError(
                    f"Unknown validation module '{item.module_id}' "
                    f"for item '{item.id}'"
                )

            if item.id in self._items and not replace:
                raise ValueError(f"Validation item already exists: {item.id}")

            self._items[item.id] = item

    def register_provider(
        self,
        name: str,
        provider: ValidationProvider,
        *,
        replace: bool = False,
    ) -> None:
        normalized_name = _normalize_key(name)

        if not normalized_name:
            raise ValueError("Validation provider name is required")
        if not callable(provider):
            raise TypeError("Validation provider must be callable")

        with self._lock:
            if normalized_name in self._providers and not replace:
                raise ValueError(
                    f"Validation provider already exists: {normalized_name}"
                )
            self._providers[normalized_name] = provider

    def bind_provider(self, item_id: str, provider_name: str) -> None:
        normalized_name = _normalize_key(provider_name)

        with self._lock:
            item = self._require_item(item_id)
            if normalized_name not in self._providers:
                raise KeyError(f"Unknown validation provider: {normalized_name}")
            item.provider_name = normalized_name

    # ------------------------------------------------------------------
    # Catalog access
    # ------------------------------------------------------------------

    def get_module(self, module_id: str) -> Optional[ValidationModule]:
        with self._lock:
            return self._modules.get(module_id)

    def get_item(self, item_id: str) -> Optional[ValidationItem]:
        with self._lock:
            return self._items.get(item_id)

    def list_modules(self, *, enabled_only: bool = True) -> List[Dict[str, Any]]:
        with self._lock:
            modules = [
                module
                for module in self._modules.values()
                if module.enabled or not enabled_only
            ]
            modules.sort(key=lambda value: (value.display_order, value.name.lower()))
            return [module.to_dict() for module in modules]

    def list_items(
        self,
        *,
        module_id: Optional[str] = None,
        status: Optional[ValidationStatus] = None,
        category: Optional[ValidationCategory] = None,
        priority: Optional[ValidationPriority] = None,
        enabled_only: bool = True,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._items.values())

            if enabled_only:
                items = [item for item in items if item.enabled]
            if module_id:
                items = [item for item in items if item.module_id == module_id]
            if status:
                items = [item for item in items if item.status == status]
            if category:
                items = [item for item in items if item.category == category]
            if priority:
                items = [item for item in items if item.priority == priority]

            items.sort(key=lambda value: (value.module_id, value.feature.lower()))
            return [item.to_dict() for item in items]

    # ------------------------------------------------------------------
    # Validation execution
    # ------------------------------------------------------------------

    def run_item(self, item_id: str) -> Dict[str, Any]:
        with self._lock:
            item = self._require_item(item_id)

            if not item.enabled:
                return item.to_dict()

            provider_name = item.provider_name
            provider = self._providers.get(provider_name) if provider_name else None

        started = time.perf_counter()
        tested_at = _utc_now_iso()

        if not provider_name:
            result = ValidationResult(
                status=ValidationStatus.NOT_TESTED,
                notes="No validation provider has been assigned.",
            )
        elif provider is None:
            result = ValidationResult(
                status=ValidationStatus.BLOCKED,
                notes=f"Assigned provider is not registered: {provider_name}",
            )
        else:
            try:
                result = ValidationResult.from_value(provider())
            except Exception as exc:  # noqa: BLE001 - providers must be isolated
                LOGGER.exception(
                    "Validation provider '%s' failed for item '%s'",
                    provider_name,
                    item_id,
                )
                result = ValidationResult(
                    status=ValidationStatus.FAIL,
                    notes=f"{type(exc).__name__}: {exc}",
                    evidence={"exception_type": type(exc).__name__},
                )

        duration_ms = round((time.perf_counter() - started) * 1000.0, 3)

        with self._lock:
            item = self._require_item(item_id)
            item.status = result.status
            item.last_tested = tested_at
            item.duration_ms = duration_ms
            item.notes = result.notes
            item.evidence = dict(result.evidence)

            self._history.append(
                ValidationHistoryEntry(
                    item_id=item.id,
                    module_id=item.module_id,
                    status=item.status,
                    tested_at=tested_at,
                    duration_ms=duration_ms,
                    notes=item.notes,
                )
            )
            return item.to_dict()

    def run_all(
        self,
        *,
        module_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        started_at = _utc_now_iso()
        started = time.perf_counter()

        with self._lock:
            item_ids = [
                item.id
                for item in self._items.values()
                if item.enabled and (module_id is None or item.module_id == module_id)
            ]
            self._last_run_started = started_at

        results = [self.run_item(item_id) for item_id in sorted(item_ids)]
        duration_ms = round((time.perf_counter() - started) * 1000.0, 3)
        completed_at = _utc_now_iso()

        with self._lock:
            self._last_run_completed = completed_at
            self._last_run_duration_ms = duration_ms

        return {
            "started_at": started_at,
            "completed_at": completed_at,
            "duration_ms": duration_ms,
            "module_id": module_id,
            "executed": len(results),
            "results": results,
            "summary": self.summary(),
        }

    def set_result(
        self,
        item_id: str,
        status: ValidationStatus,
        *,
        notes: str = "",
        evidence: Optional[Mapping[str, Any]] = None,
        duration_ms: float = 0.0,
    ) -> Dict[str, Any]:
        """
        Manually update a result.

        This is useful for event-driven integrations that already know the
        result and do not need a callable provider.
        """
        tested_at = _utc_now_iso()

        with self._lock:
            item = self._require_item(item_id)
            item.status = status
            item.last_tested = tested_at
            item.duration_ms = max(0.0, float(duration_ms))
            item.notes = str(notes)
            item.evidence = dict(evidence or {})

            self._history.append(
                ValidationHistoryEntry(
                    item_id=item.id,
                    module_id=item.module_id,
                    status=item.status,
                    tested_at=tested_at,
                    duration_ms=item.duration_ms,
                    notes=item.notes,
                )
            )
            return item.to_dict()

    def reset_results(self, *, module_id: Optional[str] = None) -> int:
        with self._lock:
            count = 0

            for item in self._items.values():
                if module_id is not None and item.module_id != module_id:
                    continue

                item.status = ValidationStatus.NOT_TESTED
                item.last_tested = ""
                item.duration_ms = 0.0
                item.notes = ""
                item.evidence = {}
                count += 1

            return count

    # ------------------------------------------------------------------
    # Readiness and dashboard data
    # ------------------------------------------------------------------

    def readiness(self, *, module_id: Optional[str] = None) -> float:
        with self._lock:
            items = [
                item
                for item in self._items.values()
                if item.enabled and (module_id is None or item.module_id == module_id)
            ]
            return self._calculate_readiness(items)

    def module_summaries(self) -> List[Dict[str, Any]]:
        with self._lock:
            modules = sorted(
                (module for module in self._modules.values() if module.enabled),
                key=lambda value: (value.display_order, value.name.lower()),
            )

            output: List[Dict[str, Any]] = []

            for module in modules:
                items = [
                    item
                    for item in self._items.values()
                    if item.enabled and item.module_id == module.id
                ]
                counts = self._status_counts(items)

                output.append(
                    {
                        **module.to_dict(),
                        "readiness": self._calculate_readiness(items),
                        "features": len(items),
                        "counts": counts,
                        "last_tested": self._latest_tested_at(items),
                    }
                )

            return output

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            enabled_items = [item for item in self._items.values() if item.enabled]
            enabled_modules = [
                module for module in self._modules.values() if module.enabled
            ]
            counts = self._status_counts(enabled_items)
            tested = sum(
                1
                for item in enabled_items
                if item.status != ValidationStatus.NOT_TESTED
            )

            return {
                "enterprise_readiness": self._calculate_readiness(enabled_items),
                "modules": len(enabled_modules),
                "features": len(enabled_items),
                "tested": tested,
                "untested": counts[ValidationStatus.NOT_TESTED.value],
                "counts": counts,
                "last_run": {
                    "started_at": self._last_run_started,
                    "completed_at": self._last_run_completed,
                    "duration_ms": self._last_run_duration_ms,
                },
                "generated": _utc_now_iso(),
            }

    def dashboard_data(self) -> Dict[str, Any]:
        return {
            "summary": self.summary(),
            "modules": self.module_summaries(),
            "items": self.list_items(),
        }

    def export(self, *, include_history: bool = False) -> Dict[str, Any]:
        payload = self.dashboard_data()

        if include_history:
            payload["history"] = self.history()

        return payload

    def history(
        self,
        *,
        item_id: Optional[str] = None,
        module_id: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            entries: Iterable[ValidationHistoryEntry] = reversed(self._history)

            if item_id:
                entries = (entry for entry in entries if entry.item_id == item_id)
            if module_id:
                entries = (
                    entry for entry in entries if entry.module_id == module_id
                )

            output = [entry.to_dict() for entry in entries]

            if limit is not None:
                if limit < 0:
                    raise ValueError("limit cannot be negative")
                output = output[:limit]

            return output

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _seed_default_catalog(self) -> None:
        """
        Seed one baseline readiness requirement for each module.

        These requirements start as NOT_TESTED and will be bound to concrete
        providers during the later live-integration phase.
        """
        baseline_items = (
            ("dashboard", "Dashboard page availability", ValidationCategory.USER_INTERFACE, ValidationPriority.CRITICAL),
            ("operations", "Operations page availability", ValidationCategory.USER_INTERFACE, ValidationPriority.HIGH),
            ("network_map", "Dynamic network map availability", ValidationCategory.TOPOLOGY, ValidationPriority.CRITICAL),
            ("provisioning", "Provisioning workflow availability", ValidationCategory.APPLICATION, ValidationPriority.HIGH),
            ("analytics", "Analytics page availability", ValidationCategory.USER_INTERFACE, ValidationPriority.MEDIUM),
            ("noc_tools", "NOC tools availability", ValidationCategory.OPERATIONS, ValidationPriority.MEDIUM),
            ("monitoring_engine", "Monitoring engine operational state", ValidationCategory.MONITORING, ValidationPriority.CRITICAL),
            ("discovery", "Discovery engine operational state", ValidationCategory.DISCOVERY, ValidationPriority.CRITICAL),
            ("topology", "Topology engine operational state", ValidationCategory.TOPOLOGY, ValidationPriority.CRITICAL),
            ("root_cause", "Root-cause engine operational state", ValidationCategory.MONITORING, ValidationPriority.CRITICAL),
            ("infrastructure", "Infrastructure inventory availability", ValidationCategory.DATA, ValidationPriority.HIGH),
            ("relationship_engine", "Relationship engine operational state", ValidationCategory.INTEGRATION, ValidationPriority.HIGH),
            ("plugin_framework", "Plugin framework operational state", ValidationCategory.INTEGRATION, ValidationPriority.HIGH),
            ("remote_restore", "Remote restore workflow availability", ValidationCategory.OPERATIONS, ValidationPriority.HIGH),
            ("backup_center", "Backup Center availability", ValidationCategory.OPERATIONS, ValidationPriority.HIGH),
            ("knowledge_base", "Knowledge Base availability", ValidationCategory.USER_INTERFACE, ValidationPriority.LOW),
            ("alerts", "Alert engine operational state", ValidationCategory.MONITORING, ValidationPriority.CRITICAL),
            ("voice_alerts", "Voice alert operational state", ValidationCategory.INTEGRATION, ValidationPriority.MEDIUM),
            ("system_services", "Application services operational state", ValidationCategory.SERVICE, ValidationPriority.CRITICAL),
        )

        for module_id, feature, category, priority in baseline_items:
            item_id = f"{module_id}.baseline"
            self.register_item(
                ValidationItem(
                    id=item_id,
                    module_id=module_id,
                    feature=feature,
                    description=(
                        f"Baseline validation requirement for the "
                        f"{self._modules[module_id].name} module."
                    ),
                    category=category,
                    priority=priority,
                )
            )

    @staticmethod
    def _validate_item(item: ValidationItem) -> None:
        if not item.id:
            raise ValueError("Validation item id is required")
        if not item.module_id:
            raise ValueError("Validation item module_id is required")
        if not item.feature:
            raise ValueError("Validation item feature is required")
        if not isinstance(item.status, ValidationStatus):
            raise TypeError("Validation item status must be ValidationStatus")
        if not isinstance(item.priority, ValidationPriority):
            raise TypeError("Validation item priority must be ValidationPriority")
        if not isinstance(item.category, ValidationCategory):
            raise TypeError("Validation item category must be ValidationCategory")

    def _require_item(self, item_id: str) -> ValidationItem:
        item = self._items.get(item_id)

        if item is None:
            raise KeyError(f"Unknown validation item: {item_id}")

        return item

    @staticmethod
    def _status_counts(items: Iterable[ValidationItem]) -> Dict[str, int]:
        counts = {status.value: 0 for status in ValidationStatus}

        for item in items:
            counts[item.status.value] += 1

        return counts

    @staticmethod
    def _latest_tested_at(items: Iterable[ValidationItem]) -> str:
        timestamps = [item.last_tested for item in items if item.last_tested]
        return max(timestamps) if timestamps else ""

    @staticmethod
    def _calculate_readiness(items: Sequence[ValidationItem]) -> float:
        if not items:
            return 0.0

        possible_score = 0.0
        earned_score = 0.0

        for item in items:
            weight = PRIORITY_WEIGHTS[item.priority]
            possible_score += weight
            earned_score += weight * STATUS_SCORES[item.status]

        if possible_score <= 0.0:
            return 0.0

        return round((earned_score / possible_score) * 100.0, 2)


# Shared application instance.
#
# Later integration phases may register this instance in the existing
# ServiceRegistry and inject it through the dependency container.
validation_matrix_service = ValidationMatrixService()


__all__ = [
    "ValidationCategory",
    "ValidationHistoryEntry",
    "ValidationItem",
    "ValidationMatrixService",
    "ValidationModule",
    "ValidationPriority",
    "ValidationResult",
    "ValidationStatus",
    "validation_matrix_service",
]
