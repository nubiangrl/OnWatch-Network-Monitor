"""
Plugin metadata validation service for On Watch Network Monitor.

Phase 31.3 validates metadata discovered by PluginDiscoveryService without
importing or executing plugin code.
"""

from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from services.plugin_discovery_service import (
    DiscoveredPluginRecord,
    DiscoveryStatus,
    PluginDiscoveryReport,
)


LOGGER = logging.getLogger(__name__)


class PluginMetadataValidationError(RuntimeError):
    """Base exception for metadata validation failures."""


class MetadataValidationStatus(str, Enum):
    VALID = "valid"
    INVALID = "invalid"
    INCOMPATIBLE = "incompatible"
    DUPLICATE_ID = "duplicate_id"
    DISCOVERY_FAILED = "discovery_failed"


@dataclass(frozen=True, order=True)
class SemanticVersion:
    """Comparable semantic version value."""

    major: int
    minor: int
    patch: int
    prerelease: Tuple[str, ...] = field(default_factory=tuple)
    build: Tuple[str, ...] = field(default_factory=tuple)

    _PATTERN = re.compile(
        r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
        r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
        r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
    )

    @classmethod
    def parse(cls, value: str | "SemanticVersion") -> "SemanticVersion":
        if isinstance(value, cls):
            return value
        if not isinstance(value, str):
            raise TypeError("Version must be a string or SemanticVersion.")
        match = cls._PATTERN.fullmatch(value.strip())
        if not match:
            raise ValueError(
                f"Invalid semantic version '{value}'. Expected MAJOR.MINOR.PATCH."
            )
        prerelease = tuple(match.group(4).split(".")) if match.group(4) else tuple()
        build = tuple(match.group(5).split(".")) if match.group(5) else tuple()
        return cls(int(match.group(1)), int(match.group(2)), int(match.group(3)), prerelease, build)

    def __str__(self) -> str:
        value = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            value += "-" + ".".join(self.prerelease)
        if self.build:
            value += "+" + ".".join(self.build)
        return value

    def is_less_than(self, other: "SemanticVersion") -> bool:
        left = (self.major, self.minor, self.patch)
        right = (other.major, other.minor, other.patch)
        if left != right:
            return left < right
        if not self.prerelease and other.prerelease:
            return False
        if self.prerelease and not other.prerelease:
            return True
        for left_part, right_part in zip(self.prerelease, other.prerelease):
            if left_part == right_part:
                continue
            left_numeric = left_part.isdigit()
            right_numeric = right_part.isdigit()
            if left_numeric and right_numeric:
                return int(left_part) < int(right_part)
            if left_numeric != right_numeric:
                return left_numeric
            return left_part < right_part
        return len(self.prerelease) < len(other.prerelease)

    def is_greater_than(self, other: "SemanticVersion") -> bool:
        return self != other and not self.is_less_than(other)


@dataclass(frozen=True)
class ValidatedPluginMetadata:
    plugin_id: str
    name: str
    version: str
    author: str
    description: str
    category: str
    capabilities: Tuple[str, ...]
    required_plugins: Tuple[str, ...]
    optional_plugins: Tuple[str, ...]
    minimum_core_version: Optional[str]
    maximum_core_version: Optional[str]
    license: str
    homepage: str
    documentation: str
    raw_metadata: Mapping[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "category": self.category,
            "capabilities": list(self.capabilities),
            "required_plugins": list(self.required_plugins),
            "optional_plugins": list(self.optional_plugins),
            "minimum_core_version": self.minimum_core_version,
            "maximum_core_version": self.maximum_core_version,
            "license": self.license,
            "homepage": self.homepage,
            "documentation": self.documentation,
            "raw_metadata": dict(self.raw_metadata),
        }


@dataclass(frozen=True)
class PluginMetadataValidationRecord:
    directory_name: str
    plugin_path: str
    plugin_id: str
    status: MetadataValidationStatus
    validated_at: datetime
    metadata: Optional[ValidatedPluginMetadata]
    errors: Tuple[str, ...] = field(default_factory=tuple)
    warnings: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def valid(self) -> bool:
        return self.status == MetadataValidationStatus.VALID

    def to_dict(self) -> Dict[str, Any]:
        return {
            "directory_name": self.directory_name,
            "plugin_path": self.plugin_path,
            "plugin_id": self.plugin_id,
            "status": self.status.value,
            "valid": self.valid,
            "validated_at": self.validated_at.isoformat(),
            "metadata": self.metadata.to_dict() if self.metadata else None,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class PluginMetadataValidationReport:
    core_version: str
    started_at: datetime
    completed_at: datetime
    records: Tuple[PluginMetadataValidationRecord, ...]
    errors: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def valid_plugins(self) -> Tuple[PluginMetadataValidationRecord, ...]:
        return tuple(record for record in self.records if record.valid)

    @property
    def invalid_plugins(self) -> Tuple[PluginMetadataValidationRecord, ...]:
        return tuple(record for record in self.records if not record.valid)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "core_version": self.core_version,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "duration_ms": round((self.completed_at - self.started_at).total_seconds() * 1000, 3),
            "plugin_count": len(self.records),
            "valid_count": len(self.valid_plugins),
            "invalid_count": len(self.invalid_plugins),
            "errors": list(self.errors),
            "plugins": [record.to_dict() for record in self.records],
        }


class PluginMetadataValidationService:
    """Validate plugin metadata and core compatibility."""

    REQUIRED_FIELDS = (
        "plugin_id", "name", "version", "author", "description", "category"
    )

    SUPPORTED_CATEGORIES = (
        "Monitoring", "Discovery", "Dashboard", "Alerting", "Reporting",
        "Integration", "Automation", "Backup", "Notification",
        "Visualization", "Security", "Infrastructure", "Other",
    )

    SUPPORTED_CAPABILITIES = (
        "snmp", "ping", "topology", "discovery", "alerting",
        "dashboard_widgets", "api_routes", "reporting", "notifications",
        "backup", "restore", "automation", "inventory", "health_checks",
        "configuration", "visualization",
    )

    RESERVED_PLUGIN_IDS: Set[str] = {
        "core", "app", "application", "system", "plugins", "plugin_manager",
        "plugin_registry", "plugin_discovery", "service_registry", "on_watch",
        "onwatch",
    }

    IDENTIFIER_PATTERN = re.compile(r"^[a-z][a-z0-9._-]*$")

    def __init__(
        self,
        core_version: str,
        *,
        logger: Optional[logging.Logger] = None,
        supported_categories: Optional[Sequence[str]] = None,
        supported_capabilities: Optional[Sequence[str]] = None,
        reserved_plugin_ids: Optional[Iterable[str]] = None,
    ) -> None:
        self._core_version = SemanticVersion.parse(core_version)
        self._logger = logger or LOGGER
        self._supported_categories = tuple(supported_categories or self.SUPPORTED_CATEGORIES)
        self._supported_capabilities = {
            value.strip().lower()
            for value in (supported_capabilities or self.SUPPORTED_CAPABILITIES)
            if value.strip()
        }
        self._reserved_plugin_ids = {
            value.strip().lower()
            for value in (reserved_plugin_ids or self.RESERVED_PLUGIN_IDS)
            if value.strip()
        }
        self._lock = threading.RLock()
        self._last_report: Optional[PluginMetadataValidationReport] = None

    @property
    def core_version(self) -> SemanticVersion:
        return self._core_version

    @property
    def last_report(self) -> Optional[PluginMetadataValidationReport]:
        with self._lock:
            return self._last_report

    def validate_report(self, discovery_report: PluginDiscoveryReport) -> PluginMetadataValidationReport:
        if not isinstance(discovery_report, PluginDiscoveryReport):
            raise TypeError("discovery_report must be a PluginDiscoveryReport instance.")
        started_at = datetime.now(timezone.utc)
        with self._lock:
            records = [self.validate_plugin(item) for item in discovery_report.plugins]
            records = self._mark_duplicate_ids(records)
            report = PluginMetadataValidationReport(
                core_version=str(self._core_version),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                records=tuple(records),
                errors=tuple(discovery_report.errors),
            )
            self._last_report = report
            return report

    def validate_plugin(self, discovered: DiscoveredPluginRecord) -> PluginMetadataValidationRecord:
        if not isinstance(discovered, DiscoveredPluginRecord):
            raise TypeError("discovered must be a DiscoveredPluginRecord instance.")
        validated_at = datetime.now(timezone.utc)
        if discovered.status != DiscoveryStatus.DISCOVERED:
            return PluginMetadataValidationRecord(
                discovered.directory_name,
                discovered.plugin_path,
                discovered.plugin_id,
                MetadataValidationStatus.DISCOVERY_FAILED,
                validated_at,
                None,
                tuple(discovered.errors) or ("Plugin did not pass discovery validation.",),
                tuple(discovered.warnings),
            )

        raw = dict(discovered.metadata)
        errors: List[str] = []
        warnings: List[str] = list(discovered.warnings)
        missing = [name for name in self.REQUIRED_FIELDS if name not in raw]
        if missing:
            errors.append("Missing required metadata fields: " + ", ".join(sorted(missing)))

        plugin_id = self._validate_plugin_id(raw.get("plugin_id"), errors)
        name = self._required_text(raw.get("name"), "name", errors)
        author = self._required_text(raw.get("author"), "author", errors)
        description = self._required_text(raw.get("description"), "description", errors)
        category = self._validate_category(raw.get("category"), errors)
        version = self._validate_version(raw.get("version"), "version", errors, required=True)
        minimum = self._validate_version(
            raw.get("minimum_core_version", raw.get("minimum_app_version")),
            "minimum_core_version", errors, required=False,
        )
        maximum = self._validate_version(
            raw.get("maximum_core_version", raw.get("maximum_app_version")),
            "maximum_core_version", errors, required=False,
        )
        capabilities = self._validate_capabilities(raw.get("capabilities", []), errors, warnings)
        required_plugins = self._validate_dependency_list(
            raw.get("required_plugins", raw.get("dependencies", [])),
            "required_plugins", plugin_id, errors,
        )
        optional_plugins = self._validate_dependency_list(
            raw.get("optional_plugins", raw.get("optional_dependencies", [])),
            "optional_plugins", plugin_id, errors,
        )
        overlap = set(required_plugins).intersection(optional_plugins)
        if overlap:
            errors.append(
                "Plugins cannot appear in both required_plugins and optional_plugins: "
                + ", ".join(sorted(overlap))
            )
        self._validate_core_compatibility(minimum, maximum, errors)

        normalized = None
        if not errors:
            normalized = ValidatedPluginMetadata(
                plugin_id=plugin_id,
                name=name,
                version=version or "",
                author=author,
                description=description,
                category=category,
                capabilities=capabilities,
                required_plugins=required_plugins,
                optional_plugins=optional_plugins,
                minimum_core_version=minimum,
                maximum_core_version=maximum,
                license=self._optional_text(raw.get("license")),
                homepage=self._optional_text(raw.get("homepage")),
                documentation=self._optional_text(raw.get("documentation")),
                raw_metadata=MappingProxyType(dict(raw)),
            )

        status = MetadataValidationStatus.VALID
        if errors:
            status = (
                MetadataValidationStatus.INCOMPATIBLE
                if any("core version" in error.lower() for error in errors)
                else MetadataValidationStatus.INVALID
            )
        return PluginMetadataValidationRecord(
            discovered.directory_name,
            discovered.plugin_path,
            plugin_id or discovered.plugin_id,
            status,
            validated_at,
            normalized,
            tuple(errors),
            tuple(warnings),
        )

    def _validate_plugin_id(self, value: Any, errors: List[str]) -> str:
        plugin_id = self._optional_text(value).lower()
        if not plugin_id:
            errors.append("plugin_id must be a non-empty string.")
            return ""
        if not self.IDENTIFIER_PATTERN.fullmatch(plugin_id):
            errors.append(
                "plugin_id must start with a lowercase letter and contain only lowercase letters, numbers, periods, underscores, or hyphens."
            )
        if plugin_id in self._reserved_plugin_ids:
            errors.append(f"plugin_id '{plugin_id}' is reserved by the core application.")
        return plugin_id

    def _validate_category(self, value: Any, errors: List[str]) -> str:
        category = self._required_text(value, "category", errors)
        if not category:
            return ""
        lookup = {item.lower(): item for item in self._supported_categories}
        normalized = lookup.get(category.lower())
        if normalized is None:
            errors.append(
                f"Unsupported category '{category}'. Supported categories: "
                + ", ".join(self._supported_categories)
            )
            return category
        return normalized

    def _validate_capabilities(self, value: Any, errors: List[str], warnings: List[str]) -> Tuple[str, ...]:
        items = self._normalize_string_sequence(value, "capabilities", errors)
        normalized: List[str] = []
        for item in items:
            key = item.lower()
            if not self.IDENTIFIER_PATTERN.fullmatch(key):
                errors.append(f"Invalid capability identifier '{item}'.")
                continue
            if key not in self._supported_capabilities:
                warnings.append(f"Unknown capability '{item}' will be preserved.")
            if key not in normalized:
                normalized.append(key)
        return tuple(normalized)

    def _validate_dependency_list(self, value: Any, field_name: str, plugin_id: str, errors: List[str]) -> Tuple[str, ...]:
        items = self._normalize_string_sequence(value, field_name, errors)
        normalized: List[str] = []
        for item in items:
            dependency = item.lower()
            if not self.IDENTIFIER_PATTERN.fullmatch(dependency):
                errors.append(f"Invalid plugin identifier '{item}' in {field_name}.")
                continue
            if plugin_id and dependency == plugin_id:
                errors.append(f"Plugin '{plugin_id}' cannot depend on itself.")
                continue
            if dependency not in normalized:
                normalized.append(dependency)
        return tuple(normalized)

    def _validate_version(self, value: Any, field_name: str, errors: List[str], *, required: bool) -> Optional[str]:
        text = self._optional_text(value)
        if not text:
            if required:
                errors.append(f"{field_name} must be a semantic version.")
            return None
        try:
            return str(SemanticVersion.parse(text))
        except (TypeError, ValueError) as exc:
            errors.append(f"{field_name}: {exc}")
            return None

    def _validate_core_compatibility(self, minimum_version: Optional[str], maximum_version: Optional[str], errors: List[str]) -> None:
        minimum = SemanticVersion.parse(minimum_version) if minimum_version else None
        maximum = SemanticVersion.parse(maximum_version) if maximum_version else None
        if minimum and maximum and minimum.is_greater_than(maximum):
            errors.append("minimum_core_version cannot be greater than maximum_core_version.")
            return
        if minimum and self._core_version.is_less_than(minimum):
            errors.append(
                f"Core version {self._core_version} is below required core version {minimum}."
            )
        if maximum and self._core_version.is_greater_than(maximum):
            errors.append(
                f"Core version {self._core_version} exceeds maximum supported core version {maximum}."
            )

    def _mark_duplicate_ids(self, records: Sequence[PluginMetadataValidationRecord]) -> List[PluginMetadataValidationRecord]:
        positions: Dict[str, List[int]] = {}
        for index, record in enumerate(records):
            if record.plugin_id:
                positions.setdefault(record.plugin_id.lower(), []).append(index)
        updated = list(records)
        for plugin_id, indexes in positions.items():
            if len(indexes) < 2:
                continue
            directories = ", ".join(records[index].directory_name for index in indexes)
            message = f"Duplicate plugin_id '{plugin_id}' validated in: {directories}."
            for index in indexes:
                record = updated[index]
                updated[index] = PluginMetadataValidationRecord(
                    record.directory_name,
                    record.plugin_path,
                    record.plugin_id,
                    MetadataValidationStatus.DUPLICATE_ID,
                    record.validated_at,
                    None,
                    tuple(list(record.errors) + [message]),
                    record.warnings,
                )
        return updated

    @staticmethod
    def _required_text(value: Any, field_name: str, errors: List[str]) -> str:
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{field_name} must be a non-empty string.")
            return ""
        return value.strip()

    @staticmethod
    def _optional_text(value: Any) -> str:
        if value is None:
            return ""
        return value.strip() if isinstance(value, str) else str(value).strip()

    @staticmethod
    def _normalize_string_sequence(value: Any, field_name: str, errors: List[str]) -> Tuple[str, ...]:
        if value is None:
            return tuple()
        if isinstance(value, str):
            errors.append(f"{field_name} must be a list or tuple, not a string.")
            return tuple()
        if not isinstance(value, (list, tuple, set)):
            errors.append(f"{field_name} must be a list, tuple, or set.")
            return tuple()
        normalized: List[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                errors.append(f"{field_name} must contain only non-empty strings.")
                continue
            text = item.strip()
            if text not in normalized:
                normalized.append(text)
        return tuple(normalized)
