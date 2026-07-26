#!/usr/bin/env python3
"""
Phase 31.9 - Plugin SDK
On Watch Network Monitor

Developer-facing SDK utilities for creating, validating, and scaffolding
On Watch plugins without changing the running Flask application.

This module is intentionally independent of app.py. It can be compiled and
validated before any application integration takes place.
"""

from __future__ import annotations

import json
import keyword
import logging
import re
import shutil
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple


LOGGER = logging.getLogger(__name__)

PLUGIN_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
VERSION_PATTERN = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
CAPABILITY_PATTERN = re.compile(r"^[a-z][a-z0-9_.:-]{1,63}$")
CATEGORY_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9 _-]{1,63}$")


class PluginSDKError(RuntimeError):
    """Base exception for Plugin SDK failures."""


class PluginSDKValidationError(PluginSDKError):
    """Raised when a plugin project specification is invalid."""


class PluginSDKFileExistsError(PluginSDKError):
    """Raised when scaffolding would overwrite existing files."""


class PluginSDKWriteError(PluginSDKError):
    """Raised when a plugin scaffold cannot be written safely."""


@dataclass(frozen=True)
class PluginSDKValidationIssue:
    """One validation error or warning."""

    field_name: str
    message: str
    severity: str = "error"

    def to_dict(self) -> Dict[str, str]:
        return {
            "field_name": self.field_name,
            "message": self.message,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class PluginSDKValidationReport:
    """Immutable validation result for a plugin specification."""

    valid: bool
    errors: Tuple[PluginSDKValidationIssue, ...] = field(default_factory=tuple)
    warnings: Tuple[PluginSDKValidationIssue, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "errors": [issue.to_dict() for issue in self.errors],
            "warnings": [issue.to_dict() for issue in self.warnings],
        }


@dataclass(frozen=True)
class PluginProjectSpec:
    """Normalized developer specification for one plugin project."""

    plugin_id: str
    name: str
    version: str
    author: str
    description: str
    category: str = "General"
    capabilities: Tuple[str, ...] = field(default_factory=tuple)
    required_plugins: Tuple[str, ...] = field(default_factory=tuple)
    optional_plugins: Tuple[str, ...] = field(default_factory=tuple)
    minimum_core_version: Optional[str] = "1.0.0"
    maximum_core_version: Optional[str] = None
    license_name: Optional[str] = None
    homepage: Optional[str] = None
    documentation: Optional[str] = None
    api_methods: Tuple[str, ...] = field(default_factory=tuple)
    default_config: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    @property
    def class_name(self) -> str:
        parts = [part for part in self.plugin_id.split("_") if part]
        return "".join(part[:1].upper() + part[1:] for part in parts) + "Plugin"

    @property
    def package_name(self) -> str:
        return self.plugin_id

    def to_metadata_dict(self) -> Dict[str, Any]:
        metadata: Dict[str, Any] = {
            "plugin_id": self.plugin_id,
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "category": self.category,
            "capabilities": list(self.capabilities),
            "required_plugins": list(self.required_plugins),
            "optional_plugins": list(self.optional_plugins),
        }
        if self.minimum_core_version:
            metadata["minimum_core_version"] = self.minimum_core_version
        if self.maximum_core_version:
            metadata["maximum_core_version"] = self.maximum_core_version
        if self.license_name:
            metadata["license"] = self.license_name
        if self.homepage:
            metadata["homepage"] = self.homepage
        if self.documentation:
            metadata["documentation"] = self.documentation
        return metadata

    def to_dict(self) -> Dict[str, Any]:
        return {
            **self.to_metadata_dict(),
            "class_name": self.class_name,
            "package_name": self.package_name,
            "api_methods": list(self.api_methods),
            "default_config": dict(self.default_config),
        }


@dataclass(frozen=True)
class PluginScaffoldFile:
    """One file produced by a scaffold operation."""

    relative_path: str
    absolute_path: str
    created: bool
    size_bytes: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "relative_path": self.relative_path,
            "absolute_path": self.absolute_path,
            "created": self.created,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class PluginScaffoldReport:
    """Result of creating or previewing a plugin scaffold."""

    success: bool
    plugin_id: str
    destination: str
    dry_run: bool
    started_at: str
    completed_at: str
    files: Tuple[PluginScaffoldFile, ...] = field(default_factory=tuple)
    errors: Tuple[str, ...] = field(default_factory=tuple)
    warnings: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "plugin_id": self.plugin_id,
            "destination": self.destination,
            "dry_run": self.dry_run,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "files": [item.to_dict() for item in self.files],
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


class PluginSDK:
    """Developer SDK for creating Phase 31-compatible plugin packages."""

    SDK_VERSION = "31.9.0"
    DEFAULT_PLUGIN_ROOT = "plugins"
    GENERATED_MARKER = "Generated by On Watch Plugin SDK"

    def __init__(
        self,
        plugin_root: str | Path = DEFAULT_PLUGIN_ROOT,
        *,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self._plugin_root = Path(plugin_root)
        self._logger = logger or LOGGER
        self._lock = threading.RLock()

    @property
    def plugin_root(self) -> Path:
        return self._plugin_root

    @classmethod
    def normalize_spec(
        cls,
        *,
        plugin_id: str,
        name: str,
        version: str,
        author: str,
        description: str,
        category: str = "General",
        capabilities: Optional[Iterable[str]] = None,
        required_plugins: Optional[Iterable[str]] = None,
        optional_plugins: Optional[Iterable[str]] = None,
        minimum_core_version: Optional[str] = "1.0.0",
        maximum_core_version: Optional[str] = None,
        license_name: Optional[str] = None,
        homepage: Optional[str] = None,
        documentation: Optional[str] = None,
        api_methods: Optional[Iterable[str]] = None,
        default_config: Optional[Mapping[str, Any]] = None,
    ) -> PluginProjectSpec:
        return PluginProjectSpec(
            plugin_id=str(plugin_id or "").strip().lower().replace("-", "_"),
            name=str(name or "").strip(),
            version=str(version or "").strip(),
            author=str(author or "").strip(),
            description=str(description or "").strip(),
            category=str(category or "General").strip(),
            capabilities=cls._normalize_sequence(capabilities),
            required_plugins=cls._normalize_sequence(required_plugins),
            optional_plugins=cls._normalize_sequence(optional_plugins),
            minimum_core_version=cls._optional_text(minimum_core_version),
            maximum_core_version=cls._optional_text(maximum_core_version),
            license_name=cls._optional_text(license_name),
            homepage=cls._optional_text(homepage),
            documentation=cls._optional_text(documentation),
            api_methods=cls._normalize_sequence(api_methods),
            default_config=MappingProxyType(dict(default_config or {})),
        )

    @classmethod
    def validate_spec(cls, spec: PluginProjectSpec) -> PluginSDKValidationReport:
        if not isinstance(spec, PluginProjectSpec):
            raise TypeError("spec must be a PluginProjectSpec instance.")

        errors: list[PluginSDKValidationIssue] = []
        warnings: list[PluginSDKValidationIssue] = []

        cls._validate_plugin_id(spec.plugin_id, "plugin_id", errors)
        cls._validate_required_text(spec.name, "name", errors, maximum=120)
        cls._validate_version(spec.version, "version", errors, required=True)
        cls._validate_required_text(spec.author, "author", errors, maximum=120)
        cls._validate_required_text(spec.description, "description", errors, maximum=1000)

        if not CATEGORY_PATTERN.fullmatch(spec.category):
            errors.append(PluginSDKValidationIssue(
                "category",
                "Category must start with a letter and contain only letters, numbers, spaces, underscores, or hyphens.",
            ))

        cls._validate_version(spec.minimum_core_version, "minimum_core_version", errors, required=False)
        cls._validate_version(spec.maximum_core_version, "maximum_core_version", errors, required=False)

        for capability in spec.capabilities:
            if not CAPABILITY_PATTERN.fullmatch(capability):
                errors.append(PluginSDKValidationIssue("capabilities", f"Invalid capability '{capability}'."))

        for dependency in spec.required_plugins:
            cls._validate_plugin_id(dependency, "required_plugins", errors)
        for dependency in spec.optional_plugins:
            cls._validate_plugin_id(dependency, "optional_plugins", errors)

        overlap = sorted(set(spec.required_plugins).intersection(spec.optional_plugins))
        if overlap:
            errors.append(PluginSDKValidationIssue(
                "dependencies",
                "The same plugin cannot be both required and optional: " + ", ".join(overlap),
            ))

        if spec.plugin_id in set(spec.required_plugins) | set(spec.optional_plugins):
            errors.append(PluginSDKValidationIssue("dependencies", "A plugin cannot depend on itself."))

        for method_name in spec.api_methods:
            if not method_name.isidentifier() or keyword.iskeyword(method_name):
                errors.append(PluginSDKValidationIssue("api_methods", f"Invalid Python method name '{method_name}'."))
            elif method_name.startswith("_"):
                errors.append(PluginSDKValidationIssue("api_methods", f"API method '{method_name}' must be public."))

        try:
            json.dumps(dict(spec.default_config))
        except (TypeError, ValueError) as exc:
            errors.append(PluginSDKValidationIssue(
                "default_config",
                f"Default configuration must be JSON serializable: {exc}",
            ))

        if not spec.capabilities:
            warnings.append(PluginSDKValidationIssue("capabilities", "No capabilities were declared.", "warning"))
        if not spec.api_methods:
            warnings.append(PluginSDKValidationIssue("api_methods", "No Plugin API methods were declared.", "warning"))

        return PluginSDKValidationReport(valid=not errors, errors=tuple(errors), warnings=tuple(warnings))

    def preview_plugin(
        self,
        spec: PluginProjectSpec,
        *,
        include_tests: bool = True,
        include_readme: bool = True,
    ) -> Mapping[str, str]:
        report = self.validate_spec(spec)
        if not report.valid:
            raise PluginSDKValidationError(self._format_validation_errors(report))
        return MappingProxyType(dict(self._build_file_map(spec, include_tests=include_tests, include_readme=include_readme)))

    def scaffold_plugin(
        self,
        spec: PluginProjectSpec,
        *,
        destination_root: Optional[str | Path] = None,
        include_tests: bool = True,
        include_readme: bool = True,
        overwrite: bool = False,
        dry_run: bool = False,
    ) -> PluginScaffoldReport:
        started_at = self._utc_now()
        destination_base = Path(destination_root) if destination_root else self._plugin_root
        destination = destination_base / spec.package_name
        validation = self.validate_spec(spec)

        if not validation.valid:
            return PluginScaffoldReport(
                success=False,
                plugin_id=spec.plugin_id,
                destination=str(destination),
                dry_run=dry_run,
                started_at=started_at,
                completed_at=self._utc_now(),
                errors=tuple(issue.message for issue in validation.errors),
                warnings=tuple(issue.message for issue in validation.warnings),
            )

        file_map = self._build_file_map(spec, include_tests=include_tests, include_readme=include_readme)

        if dry_run:
            files = tuple(
                PluginScaffoldFile(
                    relative_path=relative_path,
                    absolute_path=str(destination / relative_path),
                    created=False,
                    size_bytes=len(content.encode("utf-8")),
                )
                for relative_path, content in sorted(file_map.items())
            )
            return PluginScaffoldReport(
                success=True,
                plugin_id=spec.plugin_id,
                destination=str(destination),
                dry_run=True,
                started_at=started_at,
                completed_at=self._utc_now(),
                files=files,
                warnings=tuple(issue.message for issue in validation.warnings),
            )

        with self._lock:
            try:
                created_files = self._write_scaffold(destination, file_map, overwrite=overwrite)
            except PluginSDKError as exc:
                return PluginScaffoldReport(
                    success=False,
                    plugin_id=spec.plugin_id,
                    destination=str(destination),
                    dry_run=False,
                    started_at=started_at,
                    completed_at=self._utc_now(),
                    errors=(str(exc),),
                    warnings=tuple(issue.message for issue in validation.warnings),
                )

        return PluginScaffoldReport(
            success=True,
            plugin_id=spec.plugin_id,
            destination=str(destination),
            dry_run=False,
            started_at=started_at,
            completed_at=self._utc_now(),
            files=created_files,
            warnings=tuple(issue.message for issue in validation.warnings),
        )

    def generate_metadata_json(self, spec: PluginProjectSpec, *, indent: int = 2) -> str:
        report = self.validate_spec(spec)
        if not report.valid:
            raise PluginSDKValidationError(self._format_validation_errors(report))
        return json.dumps(spec.to_metadata_dict(), indent=indent, sort_keys=True) + "\n"

    def generate_plugin_source(self, spec: PluginProjectSpec) -> str:
        api_methods_literal = repr(tuple(spec.api_methods))
        metadata_literal = repr(spec.to_metadata_dict())
        default_config_literal = repr(dict(spec.default_config))

        method_blocks = []
        for method_name in spec.api_methods:
            method_blocks.append(f'''
    def {method_name}(self, *args: Any, **kwargs: Any) -> Dict[str, Any]:
        """Example SDK-generated public plugin method."""
        return {{
            "plugin_id": self.plugin_id,
            "method": "{method_name}",
            "args": list(args),
            "kwargs": dict(kwargs),
            "status": "ok",
        }}
''')
        methods_text = "".join(method_blocks) or '''
    def get_status(self) -> Dict[str, Any]:
        """Return a lightweight status payload."""
        return {
            "plugin_id": self.plugin_id,
            "name": self.name,
            "version": self.version,
            "running": self.is_running,
            "state": self.state.value,
        }
'''

        return f'''#!/usr/bin/env python3
"""
{spec.name}
{self.GENERATED_MARKER} {self.SDK_VERSION}
"""

from __future__ import annotations

from typing import Any, Dict, Mapping

from plugins.base_plugin import BasePlugin, PluginContext
from plugins.plugin_metadata import PluginMetadata


PLUGIN_METADATA = {metadata_literal}
DEFAULT_CONFIG = {default_config_literal}


class {spec.class_name}(BasePlugin):
    """{spec.description}"""

    api_methods = {api_methods_literal}

    def __init__(self, config: Mapping[str, Any] | None = None) -> None:
        merged_config = dict(DEFAULT_CONFIG)
        if config:
            merged_config.update(dict(config))
        metadata = PluginMetadata.from_mapping(PLUGIN_METADATA)
        super().__init__(metadata=metadata, config=merged_config)

    def on_load(self, context: PluginContext) -> None:
        self.logger.info("Loaded plugin %s.", self.plugin_id)

    def on_start(self) -> None:
        self.logger.info("Started plugin %s.", self.plugin_id)

    def on_stop(self) -> None:
        self.logger.info("Stopped plugin %s.", self.plugin_id)

    def on_unload(self) -> None:
        self.logger.info("Unloaded plugin %s.", self.plugin_id)

    def on_health_check(self) -> Mapping[str, Any]:
        return {{
            "status": "healthy",
            "plugin_id": self.plugin_id,
            "running": self.is_running,
        }}
{methods_text}


def create_plugin(config: Mapping[str, Any] | None = None) -> {spec.class_name}:
    """Plugin loader factory entry point."""
    return {spec.class_name}(config=config)
'''

    def generate_package_init(self, spec: PluginProjectSpec) -> str:
        return f'''"""
{spec.name} plugin package.
{self.GENERATED_MARKER} {self.SDK_VERSION}
"""

from .plugin import DEFAULT_CONFIG, PLUGIN_METADATA, {spec.class_name}, create_plugin

__all__ = [
    "DEFAULT_CONFIG",
    "PLUGIN_METADATA",
    "{spec.class_name}",
    "create_plugin",
]
'''

    def generate_test_source(self, spec: PluginProjectSpec) -> str:
        return f'''#!/usr/bin/env python3
"""Smoke tests for {spec.name}."""

from __future__ import annotations

import unittest

from plugins.{spec.package_name}.plugin import {spec.class_name}, create_plugin


class {spec.class_name}Tests(unittest.TestCase):
    def test_factory_returns_plugin(self) -> None:
        plugin = create_plugin()
        self.assertIsInstance(plugin, {spec.class_name})
        self.assertEqual(plugin.plugin_id, "{spec.plugin_id}")

    def test_health_payload(self) -> None:
        plugin = create_plugin()
        health = plugin.on_health_check()
        self.assertEqual(health["status"], "healthy")
        self.assertEqual(health["plugin_id"], "{spec.plugin_id}")


if __name__ == "__main__":
    unittest.main()
'''

    def generate_readme(self, spec: PluginProjectSpec) -> str:
        capabilities = "\n".join(f"- `{item}`" for item in spec.capabilities) or "- None declared"
        api_methods = "\n".join(f"- `{item}`" for item in spec.api_methods) or "- None declared"
        return f'''# {spec.name}

Plugin ID: `{spec.plugin_id}`  
Version: `{spec.version}`  
Author: {spec.author}  
Category: {spec.category}

## Description

{spec.description}

## Capabilities

{capabilities}

## Plugin API Methods

{api_methods}

## Files

- `plugin.json` — discovery and validation metadata
- `plugin.py` — plugin implementation and factory
- `__init__.py` — package exports
- `tests/test_plugin.py` — smoke tests

## Validation

```bash
python3 -m py_compile \\
  plugins/{spec.package_name}/__init__.py \\
  plugins/{spec.package_name}/plugin.py \\
  plugins/{spec.package_name}/tests/test_plugin.py
```
'''

    def _build_file_map(self, spec: PluginProjectSpec, *, include_tests: bool, include_readme: bool) -> Dict[str, str]:
        file_map = {
            "__init__.py": self.generate_package_init(spec),
            "plugin.py": self.generate_plugin_source(spec),
            "plugin.json": self.generate_metadata_json(spec),
        }
        if include_tests:
            file_map["tests/__init__.py"] = '"""Tests for the generated plugin package."""\n'
            file_map["tests/test_plugin.py"] = self.generate_test_source(spec)
        if include_readme:
            file_map["README.md"] = self.generate_readme(spec)
        return file_map

    def _write_scaffold(self, destination: Path, file_map: Mapping[str, str], *, overwrite: bool) -> Tuple[PluginScaffoldFile, ...]:
        existing = [destination / relative_path for relative_path in file_map if (destination / relative_path).exists()]
        if existing and not overwrite:
            raise PluginSDKFileExistsError(
                "Scaffold would overwrite existing files: " + ", ".join(str(path) for path in existing)
            )

        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            with tempfile.TemporaryDirectory(prefix=f".{destination.name}-", dir=str(destination.parent)) as temporary_directory:
                staging_root = Path(temporary_directory) / destination.name
                for relative_path, content in file_map.items():
                    staged_path = staging_root / relative_path
                    staged_path.parent.mkdir(parents=True, exist_ok=True)
                    staged_path.write_text(content, encoding="utf-8")
                if destination.exists():
                    if not overwrite:
                        raise PluginSDKFileExistsError(f"Destination already exists: {destination}")
                    if destination.is_dir():
                        shutil.rmtree(destination)
                    else:
                        destination.unlink()
                shutil.move(str(staging_root), str(destination))
        except PluginSDKError:
            raise
        except (OSError, UnicodeError) as exc:
            raise PluginSDKWriteError(f"Unable to create scaffold '{destination}': {exc}") from exc

        return tuple(
            PluginScaffoldFile(
                relative_path=relative_path,
                absolute_path=str(destination / relative_path),
                created=True,
                size_bytes=(destination / relative_path).stat().st_size,
            )
            for relative_path in sorted(file_map)
        )

    @classmethod
    def _validate_plugin_id(cls, value: str, field_name: str, errors: list[PluginSDKValidationIssue]) -> None:
        if not PLUGIN_ID_PATTERN.fullmatch(value):
            errors.append(PluginSDKValidationIssue(
                field_name,
                f"'{value}' is not a valid plugin identifier. Use 3-64 lowercase letters, numbers, and underscores, beginning with a letter.",
            ))

    @classmethod
    def _validate_required_text(cls, value: str, field_name: str, errors: list[PluginSDKValidationIssue], *, maximum: int) -> None:
        if not value:
            errors.append(PluginSDKValidationIssue(field_name, f"{field_name} is required."))
        elif len(value) > maximum:
            errors.append(PluginSDKValidationIssue(field_name, f"{field_name} cannot exceed {maximum} characters."))

    @classmethod
    def _validate_version(cls, value: Optional[str], field_name: str, errors: list[PluginSDKValidationIssue], *, required: bool) -> None:
        if not value:
            if required:
                errors.append(PluginSDKValidationIssue(field_name, f"{field_name} is required."))
            return
        if not VERSION_PATTERN.fullmatch(value):
            errors.append(PluginSDKValidationIssue(field_name, f"'{value}' is not a valid semantic version."))

    @staticmethod
    def _normalize_sequence(values: Optional[Iterable[str]]) -> Tuple[str, ...]:
        if values is None:
            return tuple()
        normalized = []
        seen = set()
        for value in values:
            text = str(value or "").strip()
            if text and text not in seen:
                normalized.append(text)
                seen.add(text)
        return tuple(normalized)

    @staticmethod
    def _optional_text(value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    @staticmethod
    def _format_validation_errors(report: PluginSDKValidationReport) -> str:
        return "; ".join(f"{issue.field_name}: {issue.message}" for issue in report.errors)

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).isoformat()


def build_sample_spec() -> PluginProjectSpec:
    """Return a safe SDK demonstration specification."""
    return PluginSDK.normalize_spec(
        plugin_id="sample_health",
        name="Sample Health Plugin",
        version="1.0.0",
        author="On Watch Network Monitor",
        description=(
            "Demonstrates the Phase 31.9 Plugin SDK lifecycle, health reporting, "
            "configuration, and controlled Plugin API exposure."
        ),
        category="Monitoring",
        capabilities=("health.reporting", "sample.demonstration"),
        minimum_core_version="1.0.0",
        license_name="Internal",
        api_methods=("get_status", "echo"),
        default_config={
            "enabled": True,
            "message": "Sample plugin is operational.",
        },
    )


__all__ = [
    "PluginProjectSpec",
    "PluginScaffoldFile",
    "PluginScaffoldReport",
    "PluginSDK",
    "PluginSDKError",
    "PluginSDKFileExistsError",
    "PluginSDKValidationError",
    "PluginSDKValidationIssue",
    "PluginSDKValidationReport",
    "PluginSDKWriteError",
    "build_sample_spec",
]
