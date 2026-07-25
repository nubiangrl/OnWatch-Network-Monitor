"""Phase 31.5 plugin loader service."""

from __future__ import annotations

import importlib
import inspect
import logging
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Tuple

from services.plugin_dependency_resolution_service import (
    DependencyResolutionStatus,
    PluginDependencyResolutionRecord,
    PluginDependencyResolutionReport,
)
from services.plugin_metadata_validation_service import (
    PluginMetadataValidationRecord,
    PluginMetadataValidationReport,
    ValidatedPluginMetadata,
)
from services.plugin_registry_service import PluginRegistryService
from services.service_registry import ServiceRegistry


LOGGER = logging.getLogger(__name__)


class PluginLoaderError(RuntimeError):
    """Base exception for plugin loading failures."""


class PluginLoadStatus(str, Enum):
    LOADED = "loaded"
    SKIPPED = "skipped"
    IMPORT_FAILED = "import_failed"
    ENTRY_POINT_FAILED = "entry_point_failed"
    INSTANTIATION_FAILED = "instantiation_failed"
    REGISTRATION_FAILED = "registration_failed"


@dataclass(frozen=True)
class PluginLoadRecord:
    plugin_id: str
    directory_name: str
    plugin_path: str
    module_name: str
    status: PluginLoadStatus
    started_at: datetime
    completed_at: datetime
    entry_point: str = ""
    instance_type: str = ""
    registered: bool = False
    error: Optional[str] = None
    warnings: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def success(self) -> bool:
        return self.status == PluginLoadStatus.LOADED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "directory_name": self.directory_name,
            "plugin_path": self.plugin_path,
            "module_name": self.module_name,
            "status": self.status.value,
            "success": self.success,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "duration_ms": round(
                (self.completed_at - self.started_at).total_seconds() * 1000,
                3,
            ),
            "entry_point": self.entry_point,
            "instance_type": self.instance_type,
            "registered": self.registered,
            "error": self.error,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class PluginLoadReport:
    started_at: datetime
    completed_at: datetime
    requested_load_order: Tuple[str, ...]
    records: Tuple[PluginLoadRecord, ...]
    errors: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def loaded_plugins(self) -> Tuple[PluginLoadRecord, ...]:
        return tuple(record for record in self.records if record.success)

    @property
    def failed_plugins(self) -> Tuple[PluginLoadRecord, ...]:
        return tuple(
            record
            for record in self.records
            if record.status not in {
                PluginLoadStatus.LOADED,
                PluginLoadStatus.SKIPPED,
            }
        )

    @property
    def skipped_plugins(self) -> Tuple[PluginLoadRecord, ...]:
        return tuple(
            record
            for record in self.records
            if record.status == PluginLoadStatus.SKIPPED
        )

    @property
    def success(self) -> bool:
        return not self.errors and not self.failed_plugins

    def to_dict(self) -> Dict[str, Any]:
        return {
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "duration_ms": round(
                (self.completed_at - self.started_at).total_seconds() * 1000,
                3,
            ),
            "success": self.success,
            "requested_load_order": list(self.requested_load_order),
            "plugin_count": len(self.records),
            "loaded_count": len(self.loaded_plugins),
            "failed_count": len(self.failed_plugins),
            "skipped_count": len(self.skipped_plugins),
            "errors": list(self.errors),
            "plugins": [record.to_dict() for record in self.records],
        }


class PluginLoaderService:
    """Import, instantiate, and register resolved plugins."""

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
        self._last_report: Optional[PluginLoadReport] = None
        self._instances: Dict[str, Any] = {}
        self._modules: Dict[str, Any] = {}

    @property
    def last_report(self) -> Optional[PluginLoadReport]:
        with self._lock:
            return self._last_report

    def loaded_instances(self) -> Mapping[str, Any]:
        with self._lock:
            return dict(self._instances)

    def load_all(
        self,
        resolution_report: PluginDependencyResolutionReport,
        validation_report: PluginMetadataValidationReport,
        *,
        context: Optional[Mapping[str, Any]] = None,
        reload_modules: bool = False,
        continue_on_error: bool = True,
    ) -> PluginLoadReport:
        if not isinstance(
            resolution_report,
            PluginDependencyResolutionReport,
        ):
            raise TypeError(
                "resolution_report must be a "
                "PluginDependencyResolutionReport instance."
            )
        if not isinstance(
            validation_report,
            PluginMetadataValidationReport,
        ):
            raise TypeError(
                "validation_report must be a "
                "PluginMetadataValidationReport instance."
            )

        started_at = datetime.now(timezone.utc)
        records: List[PluginLoadRecord] = []
        report_errors: List[str] = []

        validation_by_id = {
            record.plugin_id: record
            for record in validation_report.records
            if record.plugin_id
        }
        resolution_by_id = {
            record.plugin_id: record
            for record in resolution_report.records
            if record.plugin_id
        }

        with self._lock:
            for plugin_id in resolution_report.load_order:
                resolution = resolution_by_id.get(plugin_id)
                validation = validation_by_id.get(plugin_id)

                if resolution is None or validation is None:
                    message = (
                        f"Plugin '{plugin_id}' is missing a resolution or "
                        "validation record."
                    )
                    report_errors.append(message)
                    records.append(
                        self._skipped_record(
                            plugin_id,
                            resolution,
                            message,
                        )
                    )
                    if not continue_on_error:
                        break
                    continue

                record = self.load_plugin(
                    resolution,
                    validation,
                    context=context,
                    reload_module=reload_modules,
                )
                records.append(record)

                if not record.success:
                    report_errors.append(
                        f"Plugin '{plugin_id}' failed: {record.error}"
                    )
                    if not continue_on_error:
                        break

            resolved_ids = set(resolution_report.load_order)
            for resolution in resolution_report.records:
                if resolution.plugin_id in resolved_ids:
                    continue
                records.append(
                    self._skipped_record(
                        resolution.plugin_id,
                        resolution,
                        "Plugin was not eligible for loading because "
                        f"dependency resolution status is "
                        f"'{resolution.status.value}'.",
                    )
                )

            report = PluginLoadReport(
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                requested_load_order=tuple(resolution_report.load_order),
                records=tuple(records),
                errors=tuple(report_errors),
            )
            self._last_report = report
            return report

    def load_plugin(
        self,
        resolution: PluginDependencyResolutionRecord,
        validation: PluginMetadataValidationRecord,
        *,
        context: Optional[Mapping[str, Any]] = None,
        reload_module: bool = False,
    ) -> PluginLoadRecord:
        started_at = datetime.now(timezone.utc)

        if resolution.status != DependencyResolutionStatus.RESOLVED:
            return self._skipped_record(
                resolution.plugin_id,
                resolution,
                f"Resolution status is '{resolution.status.value}'.",
                started_at,
            )

        if validation.metadata is None:
            return self._failure_record(
                resolution,
                started_at,
                PluginLoadStatus.INSTANTIATION_FAILED,
                "Validated metadata is unavailable.",
            )

        module_name = f"plugins.{resolution.directory_name}.plugin"

        try:
            module = self._import_module(module_name, reload_module)
        except Exception as exc:
            self._logger.exception(
                "Failed to import plugin '%s'.",
                resolution.plugin_id,
            )
            return self._failure_record(
                resolution,
                started_at,
                PluginLoadStatus.IMPORT_FAILED,
                str(exc),
                module_name=module_name,
            )

        try:
            entry_point_name, entry_point = self._find_entry_point(module)
        except Exception as exc:
            return self._failure_record(
                resolution,
                started_at,
                PluginLoadStatus.ENTRY_POINT_FAILED,
                str(exc),
                module_name=module_name,
            )

        loader_context = self._build_context(
            resolution.plugin_id,
            validation.metadata,
            resolution,
            context,
        )

        try:
            instance = self._create_instance(
                entry_point_name,
                entry_point,
                loader_context,
            )
        except Exception as exc:
            self._logger.exception(
                "Failed to instantiate plugin '%s'.",
                resolution.plugin_id,
            )
            return self._failure_record(
                resolution,
                started_at,
                PluginLoadStatus.INSTANTIATION_FAILED,
                str(exc),
                module_name=module_name,
                entry_point=entry_point_name,
            )

        if instance is None:
            return self._failure_record(
                resolution,
                started_at,
                PluginLoadStatus.INSTANTIATION_FAILED,
                "Plugin entry point returned None.",
                module_name=module_name,
                entry_point=entry_point_name,
            )

        try:
            self._register_instance(validation.metadata, instance)
        except Exception as exc:
            self._logger.exception(
                "Failed to register plugin '%s'.",
                resolution.plugin_id,
            )
            return self._failure_record(
                resolution,
                started_at,
                PluginLoadStatus.REGISTRATION_FAILED,
                str(exc),
                module_name=module_name,
                entry_point=entry_point_name,
                instance=instance,
            )

        self._instances[resolution.plugin_id] = instance
        self._modules[resolution.plugin_id] = module

        return PluginLoadRecord(
            plugin_id=resolution.plugin_id,
            directory_name=resolution.directory_name,
            plugin_path=resolution.plugin_path,
            module_name=module_name,
            status=PluginLoadStatus.LOADED,
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            entry_point=entry_point_name,
            instance_type=type(instance).__name__,
            registered=True,
            warnings=tuple(resolution.warnings),
        )

    @staticmethod
    def _find_entry_point(module: Any) -> Tuple[str, Any]:
        factory = getattr(module, "create_plugin", None)
        if callable(factory):
            return "create_plugin", factory

        plugin_class = getattr(module, "PLUGIN_CLASS", None)
        if inspect.isclass(plugin_class):
            return "PLUGIN_CLASS", plugin_class

        conventional_class = getattr(module, "Plugin", None)
        if inspect.isclass(conventional_class):
            return "Plugin", conventional_class

        instance = getattr(module, "plugin", None)
        if instance is not None:
            return "plugin", instance

        raise PluginLoaderError(
            "plugin.py must expose create_plugin(), PLUGIN_CLASS, "
            "Plugin, or a pre-created plugin instance."
        )

    @staticmethod
    def _create_instance(
        entry_point_name: str,
        entry_point: Any,
        context: Mapping[str, Any],
    ) -> Any:
        if entry_point_name == "plugin":
            return entry_point

        signature = inspect.signature(entry_point)
        parameters = list(signature.parameters.values())
        required = [
            parameter
            for parameter in parameters
            if parameter.kind in {
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            }
            and parameter.default is inspect.Parameter.empty
        ]
        accepts_varargs = any(
            parameter.kind == inspect.Parameter.VAR_POSITIONAL
            for parameter in parameters
        )

        if not required and not accepts_varargs:
            return entry_point()
        if len(required) <= 1 or accepts_varargs:
            return entry_point(context)

        raise PluginLoaderError(
            f"Entry point '{entry_point_name}' must accept zero or one "
            "required positional argument."
        )

    def _import_module(self, module_name: str, reload_module: bool) -> Any:
        if reload_module and module_name in sys.modules:
            return importlib.reload(sys.modules[module_name])
        return importlib.import_module(module_name)

    def _register_instance(
        self,
        metadata: ValidatedPluginMetadata,
        instance: Any,
    ) -> None:
        registry_metadata = self._plugin_registry.build_metadata(
            plugin_id=metadata.plugin_id,
            name=metadata.name,
            version=metadata.version,
            description=metadata.description,
            author=metadata.author,
            dependencies=metadata.required_plugins,
            optional_dependencies=metadata.optional_plugins,
            tags=tuple(
                dict.fromkeys(
                    (metadata.category.lower(),) + metadata.capabilities
                )
            ),
            minimum_app_version=metadata.minimum_core_version,
            maximum_app_version=metadata.maximum_core_version,
        )

        register_method = self._plugin_registry.register
        parameters = inspect.signature(register_method).parameters

        kwargs: Dict[str, Any] = {}
        if "metadata" in parameters:
            kwargs["metadata"] = registry_metadata
        if "plugin" in parameters:
            kwargs["plugin"] = instance
        elif "instance" in parameters:
            kwargs["instance"] = instance
        if "enabled" in parameters:
            kwargs["enabled"] = True
        if "replace" in parameters:
            kwargs["replace"] = False

        if kwargs:
            register_method(**kwargs)
            return

        register_method(registry_metadata, instance)

    def _build_context(
        self,
        plugin_id: str,
        metadata: ValidatedPluginMetadata,
        resolution: PluginDependencyResolutionRecord,
        caller_context: Optional[Mapping[str, Any]],
    ) -> Dict[str, Any]:
        context: Dict[str, Any] = {
            "plugin_id": plugin_id,
            "metadata": metadata,
            "dependency_resolution": resolution,
            "plugin_loader": self,
            "plugin_registry": self._plugin_registry,
            "service_registry": self._service_registry,
        }
        if caller_context:
            context.update(dict(caller_context))
        return context

    @staticmethod
    def _failure_record(
        resolution: PluginDependencyResolutionRecord,
        started_at: datetime,
        status: PluginLoadStatus,
        error: str,
        *,
        module_name: str = "",
        entry_point: str = "",
        instance: Any = None,
    ) -> PluginLoadRecord:
        return PluginLoadRecord(
            plugin_id=resolution.plugin_id,
            directory_name=resolution.directory_name,
            plugin_path=resolution.plugin_path,
            module_name=module_name,
            status=status,
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            entry_point=entry_point,
            instance_type=type(instance).__name__ if instance is not None else "",
            registered=False,
            error=error,
            warnings=tuple(resolution.warnings),
        )

    @staticmethod
    def _skipped_record(
        plugin_id: str,
        resolution: Optional[PluginDependencyResolutionRecord],
        error: str,
        started_at: Optional[datetime] = None,
    ) -> PluginLoadRecord:
        started = started_at or datetime.now(timezone.utc)
        return PluginLoadRecord(
            plugin_id=plugin_id,
            directory_name=resolution.directory_name if resolution else "",
            plugin_path=resolution.plugin_path if resolution else "",
            module_name="",
            status=PluginLoadStatus.SKIPPED,
            started_at=started,
            completed_at=datetime.now(timezone.utc),
            registered=False,
            error=error,
            warnings=tuple(resolution.warnings) if resolution else tuple(),
        )
