"""
On Watch Network Monitor
Phase 33.3A - Core Operational Validation Providers

This service preserves all 19 baseline providers and upgrades the four core
platform providers with deeper read-only operational checks:

- dashboard.baseline
- monitoring_engine.baseline
- alerts.baseline
- system_services.baseline
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Mapping
from typing import Any, Callable, Dict, Iterable, Optional, Sequence

from flask import Flask

from services.validation_matrix_service import (
    ValidationMatrixService,
    ValidationResult,
    ValidationStatus,
)

LOGGER = logging.getLogger(__name__)


def _pass(notes: str, **evidence: Any) -> ValidationResult:
    return ValidationResult(ValidationStatus.PASS, notes, evidence)


def _warning(notes: str, **evidence: Any) -> ValidationResult:
    return ValidationResult(ValidationStatus.WARNING, notes, evidence)


def _fail(notes: str, **evidence: Any) -> ValidationResult:
    return ValidationResult(ValidationStatus.FAIL, notes, evidence)


class ValidationProviderService:
    """Register read-only live validation providers for all baseline items."""

    def __init__(
        self,
        matrix: ValidationMatrixService,
        *,
        app: Flask,
        namespace: Mapping[str, Any],
        service_registry: Optional[Any] = None,
    ) -> None:
        if not isinstance(matrix, ValidationMatrixService):
            raise TypeError("matrix must be a ValidationMatrixService")
        if not isinstance(app, Flask):
            raise TypeError("app must be a Flask application")
        if not isinstance(namespace, Mapping):
            raise TypeError("namespace must be a mapping")
        self._matrix = matrix
        self._app = app
        self._namespace = namespace
        self._service_registry = service_registry
        self._registered = False
        self._lock = threading.RLock()

    @property
    def registered(self) -> bool:
        with self._lock:
            return self._registered

    def register_all(self) -> Dict[str, Any]:
        with self._lock:
            if self._registered:
                return {"registered": True, "providers": 19}

            providers: Dict[str, Callable[[], ValidationResult]] = {
                "dashboard.baseline": self._validate_dashboard,
                "operations.baseline": self._validate_operations,
                "network_map.baseline": self._validate_network_map,
                "provisioning.baseline": self._validate_provisioning,
                "analytics.baseline": self._validate_analytics,
                "noc_tools.baseline": self._validate_noc_tools,
                "monitoring_engine.baseline": self._validate_monitoring_engine,
                "discovery.baseline": self._validate_discovery,
                "topology.baseline": self._validate_topology,
                "root_cause.baseline": self._validate_root_cause,
                "infrastructure.baseline": self._validate_infrastructure,
                "relationship_engine.baseline": self._validate_relationship_engine,
                "plugin_framework.baseline": self._validate_plugin_framework,
                "remote_restore.baseline": self._validate_remote_restore,
                "backup_center.baseline": self._validate_backup_center,
                "knowledge_base.baseline": self._validate_knowledge_base,
                "alerts.baseline": self._validate_alerts,
                "voice_alerts.baseline": self._validate_voice_alerts,
                "system_services.baseline": self._validate_system_services,
            }

            for item_id, provider in providers.items():
                provider_name = item_id.replace(".", "_")
                self._matrix.register_provider(provider_name, provider, replace=True)
                self._matrix.bind_provider(item_id, provider_name)

            self._registered = True
            LOGGER.info("Registered %s live validation providers", len(providers))
            return {
                "registered": True,
                "providers": len(providers),
                "items": sorted(providers),
            }

    def _routes(self) -> set[str]:
        return {rule.rule for rule in self._app.url_map.iter_rules()}

    def _http_get(self, name: str, route: str) -> ValidationResult:
        if route not in self._routes():
            return _fail(f"{name} route is not registered.", route=route)
        try:
            with self._app.test_client() as client:
                response = client.get(route)
        except Exception as exc:  # noqa: BLE001
            LOGGER.exception("Validation HTTP check failed for %s", route)
            return _fail(
                f"{name} request raised {type(exc).__name__}: {exc}",
                route=route,
                exception_type=type(exc).__name__,
            )
        if response.status_code != 200:
            return _fail(
                f"{name} returned HTTP {response.status_code}.",
                route=route,
                status_code=response.status_code,
            )
        return _pass(
            f"{name} returned HTTP 200.",
            route=route,
            status_code=200,
            content_type=response.content_type,
        )

    def _route_candidates(self, name: str, candidates: Sequence[str]) -> ValidationResult:
        rules = self._routes()
        for route in candidates:
            if route in rules:
                return self._http_get(name, route)
        return _fail(
            f"{name} page route is not registered.",
            accepted_route_candidates=list(candidates),
        )

    def _callables(self, name: str, required: Sequence[str]) -> ValidationResult:
        missing = []
        non_callable = []
        for dependency in required:
            value = self._namespace.get(dependency)
            if value is None:
                missing.append(dependency)
            elif not callable(value):
                non_callable.append(dependency)
        if missing or non_callable:
            return _fail(
                f"{name} callable dependencies are incomplete.",
                required_dependencies=list(required),
                missing_dependencies=missing,
                non_callable_dependencies=non_callable,
            )
        return _pass(
            f"{name} callable dependencies are available.",
            required_dependencies=list(required),
        )

    def _registry_contains(self, name: str) -> bool:
        registry = self._service_registry
        if registry is None:
            return False
        for method_name in ("contains", "has", "is_registered"):
            method = getattr(registry, method_name, None)
            if callable(method):
                try:
                    return bool(method(name))
                except Exception:  # noqa: BLE001
                    pass
        try:
            registry.get(name)
            return True
        except Exception:  # noqa: BLE001
            return False

    def _validate_dashboard(self) -> ValidationResult:
        route_result = self._http_get("Dashboard", "/")
        if route_result.status != ValidationStatus.PASS:
            return route_result

        build_context = self._namespace.get("build_dashboard_context")
        if not callable(build_context):
            return _fail(
                "Dashboard route is available, but build_dashboard_context is unavailable.",
                route="/",
                required_dependency="build_dashboard_context",
            )

        try:
            with self._app.test_request_context("/"):
                context = build_context()
        except Exception as exc:  # noqa: BLE001
            LOGGER.exception("Dashboard context validation failed")
            return _fail(
                f"Dashboard context raised {type(exc).__name__}: {exc}",
                route="/",
                exception_type=type(exc).__name__,
            )

        if not isinstance(context, Mapping):
            return _fail(
                "Dashboard context did not return a mapping.",
                route="/",
                returned_type=type(context).__name__,
            )

        required_sections = (
            "alerts",
            "status",
            "last_full_scan",
            "up",
            "down",
            "error",
            "total",
            "health",
            "uptime_stats",
            "network_intelligence",
            "service_impact",
            "dynamic_physical_topology",
        )
        missing_sections = [
            name for name in required_sections if name not in context
        ]
        if missing_sections:
            return _fail(
                "Dashboard context is missing required operational sections.",
                route="/",
                required_sections=list(required_sections),
                missing_sections=missing_sections,
                context_keys=sorted(str(key) for key in context.keys()),
            )

        total = int(context.get("total", 0) or 0)
        up = int(context.get("up", 0) or 0)
        down = int(context.get("down", 0) or 0)
        error = int(context.get("error", 0) or 0)
        health = float(context.get("health", 0) or 0)
        status_data = context.get("status")

        if not isinstance(status_data, Mapping):
            return _fail(
                "Dashboard status section is not a mapping.",
                returned_type=type(status_data).__name__,
            )

        if total != len(status_data):
            return _warning(
                "Dashboard is operational, but the reported device total does not match the status inventory.",
                route="/",
                reported_total=total,
                status_records=len(status_data),
                up=up,
                down=down,
                error=error,
                health=health,
            )

        if not 0.0 <= health <= 100.0:
            return _fail(
                "Dashboard health score is outside the valid 0-100 range.",
                health=health,
            )

        return _pass(
            "Dashboard route and operational context are healthy.",
            route="/",
            status_code=200,
            context_sections=len(context),
            monitored_devices=total,
            up=up,
            down=down,
            error=error,
            health=health,
            last_full_scan=str(context.get("last_full_scan", "")),
        )

    def _validate_operations(self) -> ValidationResult:
        return self._http_get("Operations Center", "/operations")

    def _validate_network_map(self) -> ValidationResult:
        return self._route_candidates("Network Map", ("/network-map", "/network_map"))

    def _validate_provisioning(self) -> ValidationResult:
        return self._http_get("Provisioning Center", "/provisioning")

    def _validate_analytics(self) -> ValidationResult:
        return self._http_get("Analytics Center", "/analytics")

    def _validate_noc_tools(self) -> ValidationResult:
        return self._http_get("NOC Tools Center", "/noc-tools")

    def _validate_monitoring_engine(self) -> ValidationResult:
        required_callables = (
            "monitor_loop",
            "start_monitoring_worker",
            "check_device",
            "refresh_runtime_data",
        )
        result = self._callables(
            "Monitoring Engine",
            required_callables,
        )
        if result.status != ValidationStatus.PASS:
            return result

        status_data = self._namespace.get("status")
        if not isinstance(status_data, Mapping):
            return _fail(
                "Monitoring status inventory is unavailable or invalid.",
                returned_type=type(status_data).__name__,
            )

        config = self._namespace.get("config")
        configured_devices = {}
        if isinstance(config, Mapping):
            value = config.get("devices", {})
            if isinstance(value, Mapping):
                configured_devices = value

        last_full_scan = str(
            self._namespace.get("last_full_scan", "") or ""
        ).strip()
        starting_markers = {"", "starting", "starting...", "unknown", "never"}

        state_counts: Dict[str, int] = {}
        invalid_records = []
        for device_name, record in status_data.items():
            if not isinstance(record, Mapping):
                invalid_records.append(str(device_name))
                continue
            state = str(record.get("state", "UNKNOWN") or "UNKNOWN").upper()
            state_counts[state] = state_counts.get(state, 0) + 1

        if invalid_records:
            return _fail(
                "Monitoring status inventory contains invalid device records.",
                invalid_devices=invalid_records[:20],
                invalid_count=len(invalid_records),
            )

        worker = (
            self._namespace.get("monitoring_thread")
            or self._namespace.get("monitor_thread")
        )
        worker_found = worker is not None
        worker_alive = None
        worker_name = ""

        if worker_found:
            worker_name = str(getattr(worker, "name", "") or "")
            is_alive = getattr(worker, "is_alive", None)
            if callable(is_alive):
                try:
                    worker_alive = bool(is_alive())
                except Exception:  # noqa: BLE001
                    worker_alive = None

            if worker_alive is False:
                return _fail(
                    "Monitoring worker thread exists but is not running.",
                    thread_name=worker_name,
                )

        scan_initialized = last_full_scan.lower() not in starting_markers

        if not scan_initialized:
            return _warning(
                "Monitoring Engine dependencies are available, but a completed scan has not yet been recorded in this process.",
                configured_devices=len(configured_devices),
                monitored_devices=len(status_data),
                state_counts=state_counts,
                last_full_scan=last_full_scan,
                worker_reference_found=worker_found,
                worker_alive=worker_alive,
                checked_thread_names=["monitoring_thread", "monitor_thread"],
                note=(
                    "This is expected during a standalone import smoke test. "
                    "Run validation through the active Flask service to inspect "
                    "the live monitoring process."
                ),
            )

        if configured_devices and not status_data:
            return _fail(
                "A completed scan is recorded, but the monitoring status inventory is empty.",
                configured_devices=len(configured_devices),
                monitored_devices=0,
                last_full_scan=last_full_scan,
            )

        if not worker_found:
            return _pass(
                "Monitoring Engine is producing live device state; the worker is managed without a global thread reference.",
                configured_devices=len(configured_devices),
                monitored_devices=len(status_data),
                state_counts=state_counts,
                last_full_scan=last_full_scan,
                worker_reference_found=False,
                required_callables=list(required_callables),
            )

        return _pass(
            "Monitoring Engine dependencies, scan state, and worker health are operational.",
            configured_devices=len(configured_devices),
            monitored_devices=len(status_data),
            state_counts=state_counts,
            last_full_scan=last_full_scan,
            worker_reference_found=True,
            worker_alive=worker_alive,
            thread_name=worker_name,
            required_callables=list(required_callables),
        )

    def _validate_discovery(self) -> ValidationResult:
        return self._callables(
            "Discovery Engine",
            (
                "discover_infrastructure_interfaces",
                "discover_cdp_neighbors",
                "discover_lldp_neighbors",
                "build_link_confidence_database",
            ),
        )

    def _validate_topology(self) -> ValidationResult:
        return self._callables(
            "Topology Engine",
            (
                "build_self_building_topology",
                "build_self_building_topology_summary",
                "check_topology_changes",
                "build_topology_change_summary",
            ),
        )

    def _validate_root_cause(self) -> ValidationResult:
        return self._callables(
            "Root Cause Engine",
            ("analyze_root_cause_topology", "build_root_cause_topology_summary"),
        )

    def _validate_infrastructure(self) -> ValidationResult:
        return self._callables(
            "Infrastructure Engine",
            ("build_phase26_infrastructure_payload", "discover_infrastructure_interfaces"),
        )

    def _validate_relationship_engine(self) -> ValidationResult:
        return self._callables(
            "Relationship Engine",
            ("phase27_relationship_engine_summary",),
        )

    def _validate_plugin_framework(self) -> ValidationResult:
        required = (
            "plugin_registry",
            "plugin_discovery",
            "plugin_metadata_validator",
            "plugin_dependency_resolver",
            "plugin_loader",
            "plugin_lifecycle",
            "plugin_event_bus",
            "plugin_api",
            "plugin_manager",
        )
        if self._service_registry is None:
            return _warning(
                "Plugin services exist, but the Service Registry was not supplied.",
                required_services=list(required),
            )
        missing = [name for name in required if not self._registry_contains(name)]
        if missing:
            return _fail(
                "Plugin Framework is missing registered services.",
                required_services=list(required),
                missing_services=missing,
            )
        return _pass("Plugin Framework services are registered.", required_services=list(required))

    def _validate_remote_restore(self) -> ValidationResult:
        return self._route_candidates(
            "Remote Restore",
            ("/remote-restore", "/remote_restore", "/remote-restore-center"),
        )

    def _validate_backup_center(self) -> ValidationResult:
        return self._route_candidates("Backup Center", ("/backup-center", "/backup_center", "/backups"))

    def _validate_knowledge_base(self) -> ValidationResult:
        return self._route_candidates("Knowledge Base", ("/knowledge-base", "/knowledge_base"))

    def _validate_alerts(self) -> ValidationResult:
        required_callables = (
            "write_event",
            "get_active_alerts",
            "register_alert_transition",
            "get_alert_transition_api_state",
            "load_alert_history",
            "sync_alert_history",
        )
        result = self._callables("Alert Engine", required_callables)
        if result.status != ValidationStatus.PASS:
            return result

        try:
            active_alerts = self._namespace["get_active_alerts"]()
        except Exception as exc:  # noqa: BLE001
            LOGGER.exception("Active alert validation failed")
            return _fail(
                f"Active alert retrieval raised {type(exc).__name__}: {exc}",
                exception_type=type(exc).__name__,
            )

        if not isinstance(active_alerts, list):
            return _fail(
                "Active alert provider did not return a list.",
                returned_type=type(active_alerts).__name__,
            )

        try:
            history = self._namespace["load_alert_history"]()
        except Exception as exc:  # noqa: BLE001
            LOGGER.exception("Alert history validation failed")
            return _fail(
                f"Alert history retrieval raised {type(exc).__name__}: {exc}",
                exception_type=type(exc).__name__,
            )

        if not isinstance(history, list):
            return _fail(
                "Alert history provider did not return a list.",
                returned_type=type(history).__name__,
            )

        try:
            transition_state = self._namespace[
                "get_alert_transition_api_state"
            ]()
        except Exception as exc:  # noqa: BLE001
            LOGGER.exception("Alert transition validation failed")
            return _fail(
                f"Alert transition state raised {type(exc).__name__}: {exc}",
                exception_type=type(exc).__name__,
            )

        if not isinstance(transition_state, Mapping):
            return _fail(
                "Alert transition state did not return a mapping.",
                returned_type=type(transition_state).__name__,
            )

        invalid_alerts = [
            index
            for index, alert in enumerate(active_alerts)
            if not isinstance(alert, Mapping)
        ]
        if invalid_alerts:
            return _fail(
                "Active alert collection contains invalid records.",
                invalid_record_indexes=invalid_alerts[:20],
                invalid_count=len(invalid_alerts),
            )

        severity_counts: Dict[str, int] = {}
        for alert in active_alerts:
            severity = str(
                alert.get("severity", "UNKNOWN") or "UNKNOWN"
            ).upper()
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        return _pass(
            "Alert Engine, history, and transition state are operational.",
            active_alerts=len(active_alerts),
            history_records=len(history),
            severity_counts=severity_counts,
            transition_keys=sorted(str(key) for key in transition_state.keys()),
            required_callables=list(required_callables),
        )

    def _validate_voice_alerts(self) -> ValidationResult:
        rules = self._routes()
        page_found = any(route in rules for route in ("/voice-alerts", "/voice_alerts"))
        dependencies = [
            name
            for name in ("build_voice_alert_message", "latest_voice_message", "voice_alerts_enabled")
            if name in self._namespace
        ]
        if not page_found and not dependencies:
            return _warning(
                "Voice Alerts are browser-driven and no dedicated backend route or dependency was detected."
            )
        return _pass(
            "Voice Alert integration is available.",
            page_route_detected=page_found,
            detected_dependencies=dependencies,
        )

    def _validate_system_services(self) -> ValidationResult:
        required = (
            "app",
            "config",
            "validation_matrix_service",
            "APPLICATION_DEPENDENCIES",
            "SERVICE_REGISTRY",
            "VALIDATION_MATRIX_ORCHESTRATOR",
            "VALIDATION_PROVIDER_SERVICE",
        )
        missing = [
            name for name in required
            if self._namespace.get(name) is None
        ]
        if missing:
            return _fail(
                "Application service dependencies are incomplete.",
                required_dependencies=list(required),
                missing_dependencies=missing,
            )

        config = self._namespace.get("config")
        if not isinstance(config, Mapping):
            return _fail(
                "Application configuration is not a mapping.",
                returned_type=type(config).__name__,
            )

        dependency_container = self._namespace.get(
            "APPLICATION_DEPENDENCIES"
        )
        if not isinstance(dependency_container, Mapping):
            return _fail(
                "Application dependency container is not a mapping.",
                returned_type=type(dependency_container).__name__,
            )

        required_dependency_keys = (
            "app",
            "config",
            "validation_matrix_service",
            "VALIDATION_MATRIX_ORCHESTRATOR",
            "build_dashboard_context",
            "monitor_loop",
            "write_event",
        )
        missing_dependency_keys = [
            name
            for name in required_dependency_keys
            if name not in dependency_container
        ]
        if missing_dependency_keys:
            return _fail(
                "Application dependency container is missing required services.",
                required_dependency_keys=list(required_dependency_keys),
                missing_dependency_keys=missing_dependency_keys,
            )

        registry = self._service_registry or self._namespace.get(
            "SERVICE_REGISTRY"
        )
        if registry is None:
            return _fail("Service Registry is unavailable.")

        registry_names = []
        names_method = getattr(registry, "names", None)
        if callable(names_method):
            try:
                registry_names = sorted(str(name) for name in names_method())
            except Exception as exc:  # noqa: BLE001
                return _fail(
                    f"Service Registry names() raised {type(exc).__name__}: {exc}",
                    exception_type=type(exc).__name__,
                )

        required_registry_services = (
            "validation_matrix_service",
            "validation_matrix_orchestrator",
            "application_dependencies",
        )
        missing_registry_services = [
            name
            for name in required_registry_services
            if not self._registry_contains(name)
        ]
        if missing_registry_services:
            return _fail(
                "Service Registry is missing required Validation Framework services.",
                required_services=list(required_registry_services),
                missing_services=missing_registry_services,
                registered_services=registry_names,
            )

        health_report = {}
        health_method = getattr(registry, "health_report", None)
        if callable(health_method):
            try:
                value = health_method()
                if isinstance(value, Mapping):
                    health_report = dict(value)
            except Exception as exc:  # noqa: BLE001
                return _warning(
                    "Core services are registered, but Service Registry health reporting failed.",
                    exception_type=type(exc).__name__,
                    message=str(exc),
                    route_count=len(self._routes()),
                    dependency_count=len(dependency_container),
                    registered_services=registry_names,
                )

        route_count = len(self._routes())
        if route_count <= 0:
            return _fail("Flask application has no registered routes.")

        return _pass(
            "Application services, dependency boundary, and Service Registry are operational.",
            route_count=route_count,
            config_keys=len(config),
            dependency_count=len(dependency_container),
            registered_service_count=len(registry_names),
            registered_services=registry_names,
            registry_health=health_report,
            required_services=list(required_registry_services),
        )


def register_default_validation_providers(
    matrix: ValidationMatrixService,
    *,
    app: Flask,
    namespace: Mapping[str, Any],
    service_registry: Optional[Any] = None,
) -> ValidationProviderService:
    provider_service = ValidationProviderService(
        matrix,
        app=app,
        namespace=namespace,
        service_registry=service_registry,
    )
    provider_service.register_all()
    return provider_service


__all__ = ["ValidationProviderService", "register_default_validation_providers"]
