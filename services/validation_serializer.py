"""
On Watch Network Monitor
Phase 33.2G - Validation Serializer

File:
    services/validation_serializer.py

Purpose:
    Provide one stable, versioned, JSON-safe serialization layer for the
    complete Validation Framework.

Responsibilities:
    - Serialize dataclasses, enums, mappings, sequences, sets, paths,
      UUID values, Decimal values, datetime/date/time values, bytes,
      exceptions, and custom objects
    - Build consistent API envelopes
    - Build error envelopes
    - Build dashboard payloads
    - Serialize execution, history, statistics, readiness, scheduler,
      and matrix data
    - Support field inclusion and exclusion
    - Protect against circular references
    - Support compact and pretty JSON output
    - Keep payload schema metadata consistent

Non-responsibilities:
    - Does not execute validations
    - Does not persist validation history
    - Does not calculate statistics or readiness
    - Does not expose Flask routes
    - Does not modify network state
"""

from __future__ import annotations

import base64
import json
import math
import threading
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import asdict, is_dataclass
from datetime import date, datetime, time, timezone
from decimal import Decimal
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple


def utc_now_iso() -> str:
    """Return a UTC RFC 3339 timestamp."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ValidationSerializationError(RuntimeError):
    """Raised when a value cannot be serialized safely."""


class ValidationCircularReferenceError(ValidationSerializationError):
    """Raised when strict circular-reference handling is enabled."""


class ValidationSerializer:
    """
    Thread-safe JSON-safe serializer for Validation Framework objects.

    The serializer is intentionally generic. It does not import every
    validation engine, which prevents circular imports and allows future
    framework components to use it without modification.
    """

    SCHEMA_NAME = "on_watch_validation"
    SCHEMA_VERSION = "1.0"

    def __init__(
        self,
        *,
        max_depth: int = 64,
        strict_circular_references: bool = False,
        include_type_metadata: bool = False,
    ) -> None:
        if max_depth < 1:
            raise ValueError("max_depth must be at least 1")

        self._max_depth = int(max_depth)
        self._strict_circular_references = bool(
            strict_circular_references
        )
        self._include_type_metadata = bool(include_type_metadata)
        self._lock = threading.RLock()
        self._custom_serializers: Dict[type, Callable[[Any], Any]] = {}

    @property
    def max_depth(self) -> int:
        return self._max_depth

    def register(
        self,
        value_type: type,
        serializer: Callable[[Any], Any],
        *,
        replace: bool = False,
    ) -> None:
        """Register a custom serializer for one Python type."""
        if not isinstance(value_type, type):
            raise TypeError("value_type must be a type")
        if not callable(serializer):
            raise TypeError("serializer must be callable")

        with self._lock:
            if value_type in self._custom_serializers and not replace:
                raise ValueError(
                    f"Serializer already registered for {value_type!r}"
                )
            self._custom_serializers[value_type] = serializer

    def unregister(self, value_type: type) -> bool:
        """Remove one custom serializer."""
        with self._lock:
            return self._custom_serializers.pop(value_type, None) is not None

    def serialize(
        self,
        value: Any,
        *,
        include_fields: Optional[Iterable[str]] = None,
        exclude_fields: Optional[Iterable[str]] = None,
    ) -> Any:
        """Convert a value into a JSON-safe Python structure."""
        include = (
            {str(field) for field in include_fields}
            if include_fields is not None
            else None
        )
        exclude = {str(field) for field in (exclude_fields or ())}

        return self._serialize_value(
            value,
            depth=0,
            active_ids=set(),
            include_fields=include,
            exclude_fields=exclude,
        )

    def dumps(
        self,
        value: Any,
        *,
        pretty: bool = False,
        sort_keys: bool = False,
        ensure_ascii: bool = False,
        include_fields: Optional[Iterable[str]] = None,
        exclude_fields: Optional[Iterable[str]] = None,
    ) -> str:
        """Serialize a value directly to JSON text."""
        payload = self.serialize(
            value,
            include_fields=include_fields,
            exclude_fields=exclude_fields,
        )

        return json.dumps(
            payload,
            indent=2 if pretty else None,
            separators=None if pretty else (",", ":"),
            sort_keys=sort_keys,
            ensure_ascii=ensure_ascii,
        )

    def api_success(
        self,
        data: Any = None,
        *,
        message: str = "",
        metadata: Optional[Mapping[str, Any]] = None,
        request_id: str = "",
    ) -> Dict[str, Any]:
        """Build a consistent successful API response envelope."""
        return {
            "ok": True,
            "schema": self._schema_metadata(),
            "generated_at": utc_now_iso(),
            "request_id": str(request_id),
            "message": str(message),
            "data": self.serialize(data),
            "metadata": self.serialize(dict(metadata or {})),
        }

    def api_error(
        self,
        error: Any,
        *,
        message: str = "",
        code: str = "VALIDATION_ERROR",
        details: Any = None,
        metadata: Optional[Mapping[str, Any]] = None,
        request_id: str = "",
    ) -> Dict[str, Any]:
        """Build a consistent failed API response envelope."""
        if isinstance(error, BaseException):
            error_type = type(error).__name__
            error_message = str(error)
        else:
            error_type = type(error).__name__
            error_message = str(error)

        return {
            "ok": False,
            "schema": self._schema_metadata(),
            "generated_at": utc_now_iso(),
            "request_id": str(request_id),
            "error": {
                "code": str(code),
                "type": error_type,
                "message": str(message or error_message),
                "details": self.serialize(details),
            },
            "metadata": self.serialize(dict(metadata or {})),
        }

    def envelope(
        self,
        payload_type: str,
        data: Any,
        *,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Build a versioned non-API export envelope."""
        return {
            "schema": self._schema_metadata(),
            "payload_type": str(payload_type),
            "generated_at": utc_now_iso(),
            "data": self.serialize(data),
            "metadata": self.serialize(dict(metadata or {})),
        }

    def matrix_payload(self, matrix_service: Any) -> Dict[str, Any]:
        """Serialize the current Validation Matrix state."""
        if hasattr(matrix_service, "dashboard_data"):
            data = matrix_service.dashboard_data()
        elif hasattr(matrix_service, "export"):
            data = matrix_service.export()
        else:
            data = matrix_service

        return self.envelope("validation_matrix", data)

    def execution_payload(
        self,
        execution: Any,
        *,
        include_records: bool = True,
    ) -> Dict[str, Any]:
        """Serialize one execution record or execution run."""
        if hasattr(execution, "to_dict"):
            try:
                data = execution.to_dict(include_records=include_records)
            except TypeError:
                data = execution.to_dict()
        else:
            data = execution

        return self.envelope(
            "validation_execution",
            data,
            metadata={"include_records": include_records},
        )

    def history_payload(
        self,
        history_engine: Any,
        *,
        include_runs: bool = True,
        include_records: bool = True,
        include_transitions: bool = True,
    ) -> Dict[str, Any]:
        """Serialize Validation History Engine data."""
        if hasattr(history_engine, "export"):
            data = history_engine.export(
                include_runs=include_runs,
                include_records=include_records,
                include_transitions=include_transitions,
            )
        else:
            data = history_engine

        return self.envelope(
            "validation_history",
            data,
            metadata={
                "include_runs": include_runs,
                "include_records": include_records,
                "include_transitions": include_transitions,
            },
        )

    def statistics_payload(self, statistics: Any) -> Dict[str, Any]:
        """Serialize a statistics snapshot or engine output."""
        if hasattr(statistics, "to_dict"):
            data = statistics.to_dict()
        elif hasattr(statistics, "snapshot"):
            data = statistics.snapshot().to_dict()
        else:
            data = statistics

        return self.envelope("validation_statistics", data)

    def readiness_payload(self, readiness: Any) -> Dict[str, Any]:
        """Serialize a readiness assessment or readiness engine."""
        if hasattr(readiness, "to_dict"):
            data = readiness.to_dict()
        elif hasattr(readiness, "assess"):
            data = readiness.assess().to_dict()
        else:
            data = readiness

        return self.envelope("validation_readiness", data)

    def scheduler_payload(
        self,
        scheduler: Any,
        *,
        include_jobs: bool = True,
        include_history: bool = True,
        history_limit: int = 100,
    ) -> Dict[str, Any]:
        """Serialize scheduler status, jobs, and history."""
        if history_limit < 0:
            raise ValueError("history_limit cannot be negative")

        if hasattr(scheduler, "status"):
            data: Dict[str, Any] = {
                "status": scheduler.status(),
            }

            if include_jobs and hasattr(scheduler, "list_jobs"):
                data["jobs"] = scheduler.list_jobs()

            if include_history and hasattr(scheduler, "history"):
                data["history"] = scheduler.history(limit=history_limit)
        else:
            data = {"value": scheduler}

        return self.envelope(
            "validation_scheduler",
            data,
            metadata={
                "include_jobs": include_jobs,
                "include_history": include_history,
                "history_limit": history_limit,
            },
        )

    def dashboard_payload(
        self,
        *,
        matrix: Any,
        statistics: Any = None,
        readiness: Any = None,
        scheduler: Any = None,
        history: Any = None,
    ) -> Dict[str, Any]:
        """Build one combined dashboard payload."""
        payload: Dict[str, Any] = {
            "matrix": self._extract_value(
                matrix,
                preferred_methods=("dashboard_data", "export"),
            ),
        }

        if statistics is not None:
            payload["statistics"] = self._extract_value(
                statistics,
                preferred_methods=("dashboard_kpis", "snapshot"),
            )

        if readiness is not None:
            payload["readiness"] = self._extract_value(
                readiness,
                preferred_methods=("dashboard_summary", "assess"),
            )

        if scheduler is not None:
            payload["scheduler"] = self._extract_value(
                scheduler,
                preferred_methods=("status",),
            )

        if history is not None:
            payload["history"] = self._extract_value(
                history,
                preferred_methods=("summary",),
            )

        return self.envelope("validation_dashboard", payload)

    def _extract_value(
        self,
        value: Any,
        *,
        preferred_methods: Sequence[str],
    ) -> Any:
        for method_name in preferred_methods:
            method = getattr(value, method_name, None)
            if not callable(method):
                continue

            try:
                result = method()
            except TypeError:
                continue

            if hasattr(result, "to_dict"):
                return result.to_dict()
            return result

        if hasattr(value, "to_dict"):
            return value.to_dict()

        return value

    def _serialize_value(
        self,
        value: Any,
        *,
        depth: int,
        active_ids: Set[int],
        include_fields: Optional[Set[str]],
        exclude_fields: Set[str],
    ) -> Any:
        if depth > self._max_depth:
            raise ValidationSerializationError(
                f"Maximum serialization depth exceeded: {self._max_depth}"
            )

        if value is None or isinstance(value, (str, bool, int)):
            return value

        if isinstance(value, float):
            if math.isfinite(value):
                return value
            return str(value)

        if isinstance(value, Decimal):
            if value.is_finite():
                return float(value)
            return str(value)

        if isinstance(value, Enum):
            return self._serialize_value(
                value.value,
                depth=depth + 1,
                active_ids=active_ids,
                include_fields=None,
                exclude_fields=set(),
            )

        if isinstance(value, datetime):
            resolved = value
            if resolved.tzinfo is None:
                resolved = resolved.replace(tzinfo=timezone.utc)
            return resolved.astimezone(timezone.utc).isoformat().replace(
                "+00:00",
                "Z",
            )

        if isinstance(value, (date, time)):
            return value.isoformat()

        if isinstance(value, uuid.UUID):
            return str(value)

        if isinstance(value, Path):
            return str(value)

        if isinstance(value, bytes):
            return {
                "encoding": "base64",
                "data": base64.b64encode(value).decode("ascii"),
            }

        custom = self._custom_serializer_for(value)
        if custom is not None:
            return self._serialize_value(
                custom(value),
                depth=depth + 1,
                active_ids=active_ids,
                include_fields=include_fields,
                exclude_fields=exclude_fields,
            )

        track_identity = self._should_track_identity(value)
        object_id = id(value)

        if track_identity and object_id in active_ids:
            if self._strict_circular_references:
                raise ValidationCircularReferenceError(
                    f"Circular reference detected for {type(value).__name__}"
                )
            return {
                "$ref": f"circular:{type(value).__name__}:{object_id}"
            }

        if track_identity:
            active_ids.add(object_id)

        try:
            if is_dataclass(value) and not isinstance(value, type):
                return self._serialize_mapping(
                    asdict(value),
                    depth=depth,
                    active_ids=active_ids,
                    include_fields=include_fields,
                    exclude_fields=exclude_fields,
                    object_type=type(value).__name__,
                )

            if isinstance(value, MappingProxyType):
                value = dict(value)

            if isinstance(value, Mapping):
                return self._serialize_mapping(
                    value,
                    depth=depth,
                    active_ids=active_ids,
                    include_fields=include_fields,
                    exclude_fields=exclude_fields,
                    object_type=type(value).__name__,
                )

            if isinstance(value, (list, tuple)):
                return [
                    self._serialize_value(
                        item,
                        depth=depth + 1,
                        active_ids=active_ids,
                        include_fields=None,
                        exclude_fields=set(),
                    )
                    for item in value
                ]

            if isinstance(value, (set, frozenset)):
                serialized = [
                    self._serialize_value(
                        item,
                        depth=depth + 1,
                        active_ids=active_ids,
                        include_fields=None,
                        exclude_fields=set(),
                    )
                    for item in value
                ]
                try:
                    return sorted(serialized)
                except TypeError:
                    return serialized

            if isinstance(value, BaseException):
                return {
                    "type": type(value).__name__,
                    "message": str(value),
                    "args": self._serialize_value(
                        list(value.args),
                        depth=depth + 1,
                        active_ids=active_ids,
                        include_fields=None,
                        exclude_fields=set(),
                    ),
                }

            to_dict = getattr(value, "to_dict", None)
            if callable(to_dict):
                return self._serialize_value(
                    to_dict(),
                    depth=depth + 1,
                    active_ids=active_ids,
                    include_fields=include_fields,
                    exclude_fields=exclude_fields,
                )

            if hasattr(value, "__dict__"):
                public = {
                    key: item
                    for key, item in vars(value).items()
                    if not key.startswith("_")
                }

                if public:
                    return self._serialize_mapping(
                        public,
                        depth=depth,
                        active_ids=active_ids,
                        include_fields=include_fields,
                        exclude_fields=exclude_fields,
                        object_type=type(value).__name__,
                    )

            return str(value)
        finally:
            if track_identity:
                active_ids.discard(object_id)

    def _serialize_mapping(
        self,
        value: Mapping[Any, Any],
        *,
        depth: int,
        active_ids: Set[int],
        include_fields: Optional[Set[str]],
        exclude_fields: Set[str],
        object_type: str,
    ) -> Dict[str, Any]:
        output: Dict[str, Any] = {}

        if self._include_type_metadata:
            output["$type"] = object_type

        for raw_key, raw_value in value.items():
            key = str(raw_key)

            if include_fields is not None and key not in include_fields:
                continue
            if key in exclude_fields:
                continue

            output[key] = self._serialize_value(
                raw_value,
                depth=depth + 1,
                active_ids=active_ids,
                include_fields=None,
                exclude_fields=set(),
            )

        return output

    def _custom_serializer_for(
        self,
        value: Any,
    ) -> Optional[Callable[[Any], Any]]:
        with self._lock:
            serializers = list(self._custom_serializers.items())

        for value_type, serializer in serializers:
            if isinstance(value, value_type):
                return serializer

        return None

    @staticmethod
    def _should_track_identity(value: Any) -> bool:
        return isinstance(
            value,
            (
                Mapping,
                list,
                tuple,
                set,
                frozenset,
            ),
        ) or (
            is_dataclass(value)
            and not isinstance(value, type)
        ) or hasattr(value, "__dict__")

    def _schema_metadata(self) -> Dict[str, str]:
        return {
            "name": self.SCHEMA_NAME,
            "version": self.SCHEMA_VERSION,
        }


validation_serializer = ValidationSerializer()


__all__ = [
    "ValidationCircularReferenceError",
    "ValidationSerializationError",
    "ValidationSerializer",
    "validation_serializer",
]
