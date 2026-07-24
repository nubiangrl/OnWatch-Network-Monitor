"""
Static plugin discovery for On Watch Network Monitor.

Phase 31.2A discovers one-directory-per-plugin packages without importing or
executing plugin code.

Expected layout:

plugins/
    example_plugin/
        __init__.py
        plugin.py
        metadata.py

metadata.py must define a literal PLUGIN_METADATA or METADATA dictionary.
"""

from __future__ import annotations

import ast
import logging
import os
import threading
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


LOGGER = logging.getLogger(__name__)


class PluginDiscoveryError(RuntimeError):
    """Base exception for discovery failures."""


class DiscoveryStatus(str, Enum):
    DISCOVERED = "discovered"
    INVALID_STRUCTURE = "invalid_structure"
    INVALID_METADATA = "invalid_metadata"
    DUPLICATE_ID = "duplicate_id"
    ERROR = "error"


@dataclass(frozen=True)
class DiscoveredPluginRecord:
    directory_name: str
    plugin_path: str
    module_name: str
    plugin_id: str
    name: str
    version: str
    status: DiscoveryStatus
    discovered_at: datetime
    has_init: bool
    has_plugin_module: bool
    has_metadata_module: bool
    metadata: Mapping[str, Any] = field(default_factory=dict)
    errors: Tuple[str, ...] = field(default_factory=tuple)
    warnings: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def valid(self) -> bool:
        return self.status == DiscoveryStatus.DISCOVERED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "directory_name": self.directory_name,
            "plugin_path": self.plugin_path,
            "module_name": self.module_name,
            "plugin_id": self.plugin_id,
            "name": self.name,
            "version": self.version,
            "status": self.status.value,
            "valid": self.valid,
            "discovered_at": self.discovered_at.isoformat(),
            "has_init": self.has_init,
            "has_plugin_module": self.has_plugin_module,
            "has_metadata_module": self.has_metadata_module,
            "metadata": dict(self.metadata),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class PluginDiscoveryReport:
    plugin_root: str
    started_at: datetime
    completed_at: datetime
    scanned_directories: int
    plugins: Tuple[DiscoveredPluginRecord, ...]
    ignored_directories: Tuple[str, ...] = field(default_factory=tuple)
    errors: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def valid_plugins(self) -> Tuple[DiscoveredPluginRecord, ...]:
        return tuple(item for item in self.plugins if item.valid)

    @property
    def invalid_plugins(self) -> Tuple[DiscoveredPluginRecord, ...]:
        return tuple(item for item in self.plugins if not item.valid)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plugin_root": self.plugin_root,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "duration_ms": round(
                (self.completed_at - self.started_at).total_seconds() * 1000,
                3,
            ),
            "scanned_directories": self.scanned_directories,
            "plugin_count": len(self.plugins),
            "valid_count": len(self.valid_plugins),
            "invalid_count": len(self.invalid_plugins),
            "ignored_directories": list(self.ignored_directories),
            "errors": list(self.errors),
            "plugins": [item.to_dict() for item in self.plugins],
        }


class PluginDiscoveryService:
    """Discover plugin packages without importing plugin code."""

    DEFAULT_IGNORED_NAMES = {
        "__pycache__",
        ".git",
        ".github",
        ".idea",
        ".vscode",
        "tests",
        "test",
        "docs",
        "examples",
    }
    METADATA_VARIABLE_NAMES = ("PLUGIN_METADATA", "METADATA")

    def __init__(
        self,
        plugin_root: str | os.PathLike[str],
        *,
        logger: Optional[logging.Logger] = None,
        ignored_names: Optional[Sequence[str]] = None,
    ) -> None:
        self._plugin_root = Path(plugin_root).expanduser().resolve()
        self._logger = logger or LOGGER
        self._ignored_names = set(
            ignored_names or self.DEFAULT_IGNORED_NAMES
        )
        self._lock = threading.RLock()
        self._last_report: Optional[PluginDiscoveryReport] = None

    @property
    def plugin_root(self) -> Path:
        return self._plugin_root

    @property
    def last_report(self) -> Optional[PluginDiscoveryReport]:
        with self._lock:
            return self._last_report

    def discover(self) -> PluginDiscoveryReport:
        started_at = datetime.now(timezone.utc)
        records: List[DiscoveredPluginRecord] = []
        ignored: List[str] = []
        report_errors: List[str] = []

        with self._lock:
            if not self._plugin_root.exists():
                report_errors.append(
                    f"Plugin root does not exist: {self._plugin_root}"
                )
                return self._store_report(
                    started_at, 0, records, ignored, report_errors
                )

            if not self._plugin_root.is_dir():
                report_errors.append(
                    f"Plugin root is not a directory: {self._plugin_root}"
                )
                return self._store_report(
                    started_at, 0, records, ignored, report_errors
                )

            candidates = sorted(
                (path for path in self._plugin_root.iterdir() if path.is_dir()),
                key=lambda path: path.name.lower(),
            )

            scanned = 0
            for plugin_dir in candidates:
                if self._should_ignore(plugin_dir):
                    ignored.append(plugin_dir.name)
                    continue

                scanned += 1
                try:
                    records.append(self._discover_directory(plugin_dir))
                except Exception as exc:
                    self._logger.exception(
                        "Unexpected discovery failure for %s", plugin_dir
                    )
                    records.append(
                        self._error_record(plugin_dir, str(exc))
                    )

            records = self._mark_duplicates(records)
            return self._store_report(
                started_at, scanned, records, ignored, report_errors
            )

    def discover_paths(
        self,
        plugin_directories: Iterable[str | os.PathLike[str]],
    ) -> PluginDiscoveryReport:
        started_at = datetime.now(timezone.utc)
        records: List[DiscoveredPluginRecord] = []
        report_errors: List[str] = []
        scanned = 0

        with self._lock:
            for raw_path in plugin_directories:
                path = Path(raw_path).expanduser().resolve()
                if not path.is_dir():
                    report_errors.append(
                        f"Plugin path is not a directory: {path}"
                    )
                    continue
                scanned += 1
                try:
                    records.append(self._discover_directory(path))
                except Exception as exc:
                    records.append(self._error_record(path, str(exc)))

            records = self._mark_duplicates(records)
            return self._store_report(
                started_at, scanned, records, [], report_errors
            )

    def _store_report(
        self,
        started_at: datetime,
        scanned: int,
        records: Sequence[DiscoveredPluginRecord],
        ignored: Sequence[str],
        errors: Sequence[str],
    ) -> PluginDiscoveryReport:
        report = PluginDiscoveryReport(
            plugin_root=str(self._plugin_root),
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            scanned_directories=scanned,
            plugins=tuple(records),
            ignored_directories=tuple(ignored),
            errors=tuple(errors),
        )
        self._last_report = report
        return report

    def _discover_directory(
        self,
        plugin_dir: Path,
    ) -> DiscoveredPluginRecord:
        init_path = plugin_dir / "__init__.py"
        plugin_path = plugin_dir / "plugin.py"
        metadata_path = plugin_dir / "metadata.py"

        has_init = init_path.is_file()
        has_plugin = plugin_path.is_file()
        has_metadata = metadata_path.is_file()

        errors: List[str] = []
        warnings: List[str] = []

        if not plugin_dir.name.isidentifier():
            errors.append(
                "Plugin directory name must be a valid Python identifier."
            )
        if not has_init:
            errors.append("Missing required __init__.py file.")
        if not has_plugin:
            errors.append("Missing required plugin.py file.")
        if not has_metadata:
            errors.append("Missing required metadata.py file.")

        metadata: Dict[str, Any] = {}
        if has_metadata:
            try:
                metadata = self._read_literal_metadata(metadata_path)
            except PluginDiscoveryError as exc:
                errors.append(str(exc))
            except (OSError, UnicodeError, SyntaxError) as exc:
                errors.append(f"Unable to read metadata.py: {exc}")

        plugin_id = self._clean(
            metadata.get("plugin_id", metadata.get("id", ""))
        )
        name = self._clean(metadata.get("name", plugin_dir.name))
        version = self._clean(metadata.get("version", ""))

        if has_metadata and not plugin_id:
            errors.append(
                "Metadata must define a non-empty plugin_id field."
            )
        if has_metadata and not version:
            warnings.append("Metadata does not define a plugin version.")

        status = DiscoveryStatus.DISCOVERED
        if errors:
            status = (
                DiscoveryStatus.INVALID_METADATA
                if has_metadata and any(
                    "metadata" in message.lower() for message in errors
                )
                else DiscoveryStatus.INVALID_STRUCTURE
            )

        return DiscoveredPluginRecord(
            directory_name=plugin_dir.name,
            plugin_path=str(plugin_dir),
            module_name=f"plugins.{plugin_dir.name}",
            plugin_id=plugin_id,
            name=name,
            version=version,
            status=status,
            discovered_at=datetime.now(timezone.utc),
            has_init=has_init,
            has_plugin_module=has_plugin,
            has_metadata_module=has_metadata,
            metadata=MappingProxyType(dict(metadata)),
            errors=tuple(errors),
            warnings=tuple(warnings),
        )

    def _read_literal_metadata(self, metadata_path: Path) -> Dict[str, Any]:
        source = metadata_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(metadata_path))

        for node in tree.body:
            if isinstance(node, ast.Assign):
                targets = [
                    target.id
                    for target in node.targets
                    if isinstance(target, ast.Name)
                ]
                value_node = node.value
            elif isinstance(node, ast.AnnAssign):
                targets = (
                    [node.target.id]
                    if isinstance(node.target, ast.Name)
                    else []
                )
                value_node = node.value
            else:
                continue

            if not any(
                target in self.METADATA_VARIABLE_NAMES
                for target in targets
            ):
                continue

            if value_node is None:
                continue

            try:
                value = ast.literal_eval(value_node)
            except (ValueError, TypeError) as exc:
                raise PluginDiscoveryError(
                    "Plugin metadata must use Python literals only."
                ) from exc

            if not isinstance(value, dict):
                raise PluginDiscoveryError(
                    "Plugin metadata variable must contain a dictionary."
                )

            return dict(value)

        raise PluginDiscoveryError(
            "metadata.py must define PLUGIN_METADATA or METADATA."
        )

    def _mark_duplicates(
        self,
        records: Sequence[DiscoveredPluginRecord],
    ) -> List[DiscoveredPluginRecord]:
        indexes: Dict[str, List[int]] = {}

        for index, record in enumerate(records):
            if record.plugin_id:
                key = record.plugin_id.strip().lower()
                indexes.setdefault(key, []).append(index)

        updated = list(records)
        for plugin_id, positions in indexes.items():
            if len(positions) < 2:
                continue

            locations = ", ".join(
                records[position].directory_name
                for position in positions
            )
            message = (
                f"Duplicate plugin_id '{plugin_id}' found in: {locations}."
            )

            for position in positions:
                record = updated[position]
                updated[position] = replace(
                    record,
                    status=DiscoveryStatus.DUPLICATE_ID,
                    errors=tuple(list(record.errors) + [message]),
                )

        return updated

    def _error_record(
        self,
        plugin_dir: Path,
        error: str,
    ) -> DiscoveredPluginRecord:
        return DiscoveredPluginRecord(
            directory_name=plugin_dir.name,
            plugin_path=str(plugin_dir),
            module_name=f"plugins.{plugin_dir.name}",
            plugin_id="",
            name=plugin_dir.name,
            version="",
            status=DiscoveryStatus.ERROR,
            discovered_at=datetime.now(timezone.utc),
            has_init=(plugin_dir / "__init__.py").is_file(),
            has_plugin_module=(plugin_dir / "plugin.py").is_file(),
            has_metadata_module=(plugin_dir / "metadata.py").is_file(),
            metadata=MappingProxyType({}),
            errors=(f"Unexpected discovery error: {error}",),
            warnings=tuple(),
        )

    def _should_ignore(self, path: Path) -> bool:
        return (
            path.name in self._ignored_names
            or path.name.startswith(".")
            or path.name.startswith("_")
        )

    @staticmethod
    def _clean(value: Any) -> str:
        return "" if value is None else str(value).strip()
