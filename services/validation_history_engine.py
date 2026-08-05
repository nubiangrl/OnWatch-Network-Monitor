"""
On Watch Network Monitor
Phase 33.2C - Validation History Engine
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import tempfile
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from services.validation_execution_engine import (
    ValidationExecutionRecord,
    ValidationExecutionRun,
)
from services.validation_matrix_service import ValidationStatus


LOGGER = logging.getLogger(__name__)


def utc_now_iso() -> str:
    """Return a UTC RFC 3339 timestamp."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(value: str) -> Optional[datetime]:
    """Parse common ISO/RFC 3339 timestamps safely."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class ValidationStatusTransition:
    """One observed status change for a validation item."""

    transition_id: str
    item_id: str
    module_id: str
    run_id: str
    previous_status: str
    current_status: str
    changed_at: str
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ValidationHistorySnapshot:
    """Serializable history state."""

    schema_version: int
    generated_at: str
    runs: Sequence[Mapping[str, Any]]
    records: Sequence[Mapping[str, Any]]
    transitions: Sequence[Mapping[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "runs": [dict(value) for value in self.runs],
            "records": [dict(value) for value in self.records],
            "transitions": [dict(value) for value in self.transitions],
        }


class ValidationHistoryEngine:
    """Thread-safe persistent history store for the Validation Framework."""

    SCHEMA_VERSION = 1

    def __init__(
        self,
        *,
        history_file: str | os.PathLike[str] = "history/validation_history.json",
        backup_file: str | os.PathLike[str] = "history/validation_history.backup.json",
        max_runs: int = 500,
        max_records: int = 10000,
        max_transitions: int = 5000,
        auto_persist: bool = True,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        if max_runs < 1:
            raise ValueError("max_runs must be at least 1")
        if max_records < 1:
            raise ValueError("max_records must be at least 1")
        if max_transitions < 1:
            raise ValueError("max_transitions must be at least 1")

        self._history_file = Path(history_file)
        self._backup_file = Path(backup_file)
        self._max_runs = int(max_runs)
        self._max_records = int(max_records)
        self._max_transitions = int(max_transitions)
        self._auto_persist = bool(auto_persist)
        self._logger = logger or LOGGER
        self._lock = threading.RLock()

        self._runs: List[Dict[str, Any]] = []
        self._records: List[Dict[str, Any]] = []
        self._transitions: List[Dict[str, Any]] = []
        self._latest_status_by_item: Dict[str, str] = {}
        self._load_warnings: List[str] = []
        self._last_persisted_at = ""

        self._ensure_directories()
        self.load()

    @property
    def history_file(self) -> Path:
        return self._history_file

    @property
    def backup_file(self) -> Path:
        return self._backup_file

    @property
    def auto_persist(self) -> bool:
        return self._auto_persist

    @property
    def load_warnings(self) -> List[str]:
        with self._lock:
            return list(self._load_warnings)

    @property
    def last_persisted_at(self) -> str:
        with self._lock:
            return self._last_persisted_at

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "schema_version": self.SCHEMA_VERSION,
                "history_file": str(self._history_file),
                "backup_file": str(self._backup_file),
                "runs": len(self._runs),
                "records": len(self._records),
                "transitions": len(self._transitions),
                "max_runs": self._max_runs,
                "max_records": self._max_records,
                "max_transitions": self._max_transitions,
                "auto_persist": self._auto_persist,
                "last_persisted_at": self._last_persisted_at,
                "load_warnings": list(self._load_warnings),
            }

    def load(self) -> Dict[str, Any]:
        with self._lock:
            self._load_warnings = []
            payload = self._read_payload(self._history_file)
            source = "primary"

            if payload is None:
                payload = self._read_payload(self._backup_file)
                if payload is not None:
                    source = "backup"
                    self._load_warnings.append(
                        "Primary history was unavailable; backup history was loaded."
                    )
                else:
                    self._runs = []
                    self._records = []
                    self._transitions = []
                    self._latest_status_by_item = {}
                    return {"loaded": True, "source": "empty", **self.summary()}

            self._apply_payload(payload)
            self._enforce_retention()
            self._rebuild_latest_status_index()
            return {"loaded": True, "source": source, **self.summary()}

    def persist(self) -> Dict[str, Any]:
        with self._lock:
            snapshot = self.snapshot().to_dict()

            if self._history_file.exists():
                try:
                    shutil.copy2(self._history_file, self._backup_file)
                except OSError as exc:
                    self._logger.warning(
                        "Unable to update validation history backup: %s", exc
                    )

            self._atomic_write_json(self._history_file, snapshot)
            try:
                self._atomic_write_json(self._backup_file, snapshot)
            except OSError as exc:
                self._logger.warning(
                    "Unable to persist validation history backup: %s", exc
                )

            self._last_persisted_at = utc_now_iso()
            return {
                "persisted": True,
                "history_file": str(self._history_file),
                "backup_file": str(self._backup_file),
                "last_persisted_at": self._last_persisted_at,
                "runs": len(self._runs),
                "records": len(self._records),
                "transitions": len(self._transitions),
            }

    def snapshot(self) -> ValidationHistorySnapshot:
        with self._lock:
            return ValidationHistorySnapshot(
                schema_version=self.SCHEMA_VERSION,
                generated_at=utc_now_iso(),
                runs=tuple(dict(value) for value in self._runs),
                records=tuple(dict(value) for value in self._records),
                transitions=tuple(dict(value) for value in self._transitions),
            )

    def record_run(
        self,
        execution_run: ValidationExecutionRun,
        *,
        source: str = "manual",
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not isinstance(execution_run, ValidationExecutionRun):
            raise TypeError("execution_run must be a ValidationExecutionRun")

        run_payload = execution_run.to_dict(include_records=False)
        run_payload["source"] = str(source or "manual")
        run_payload["metadata"] = dict(metadata or {})
        run_payload["recorded_at"] = utc_now_iso()
        record_payloads = [record.to_dict() for record in execution_run.records]

        with self._lock:
            self._remove_existing_run(execution_run.run_id)
            self._runs.append(run_payload)
            for record_payload in record_payloads:
                self._records.append(record_payload)
                self._track_transition(record_payload)
            self._enforce_retention()
            if self._auto_persist:
                self.persist()
            return {
                "recorded": True,
                "run_id": execution_run.run_id,
                "records_added": len(record_payloads),
                "runs": len(self._runs),
                "records": len(self._records),
                "transitions": len(self._transitions),
            }

    def record_execution(
        self,
        record: ValidationExecutionRecord,
        *,
        source: str = "manual",
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not isinstance(record, ValidationExecutionRecord):
            raise TypeError("record must be a ValidationExecutionRecord")

        payload = record.to_dict()
        payload["source"] = str(source or "manual")
        payload["metadata"] = dict(metadata or {})
        payload["recorded_at"] = utc_now_iso()

        with self._lock:
            self._records = [
                item for item in self._records
                if item.get("execution_id") != record.execution_id
            ]
            self._records.append(payload)
            self._track_transition(payload)
            self._enforce_retention()
            if self._auto_persist:
                self.persist()
            return {
                "recorded": True,
                "execution_id": record.execution_id,
                "run_id": record.run_id,
                "records": len(self._records),
                "transitions": len(self._transitions),
            }

    def list_runs(
        self,
        *,
        run_id: Optional[str] = None,
        source: Optional[str] = None,
        started_after: Optional[str] = None,
        started_before: Optional[str] = None,
        limit: Optional[int] = None,
        newest_first: bool = True,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            values = [dict(value) for value in self._runs]

        if run_id:
            values = [value for value in values if value.get("run_id") == run_id]
        if source:
            values = [value for value in values if value.get("source") == source]

        values = self._filter_time_range(
            values,
            field_name="started_at",
            after=started_after,
            before=started_before,
        )
        values.sort(
            key=lambda value: value.get("started_at", ""),
            reverse=newest_first,
        )
        return self._apply_limit(values, limit)

    def list_records(
        self,
        *,
        run_id: Optional[str] = None,
        item_id: Optional[str] = None,
        module_id: Optional[str] = None,
        provider_name: Optional[str] = None,
        status: Optional[str | ValidationStatus] = None,
        tested_after: Optional[str] = None,
        tested_before: Optional[str] = None,
        limit: Optional[int] = None,
        newest_first: bool = True,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            values = [dict(value) for value in self._records]

        if run_id:
            values = [value for value in values if value.get("run_id") == run_id]
        if item_id:
            values = [value for value in values if value.get("item_id") == item_id]
        if module_id:
            values = [value for value in values if value.get("module_id") == module_id]
        if provider_name:
            values = [
                value for value in values
                if value.get("provider_name") == provider_name
            ]
        if status:
            normalized = (
                status.value if isinstance(status, ValidationStatus)
                else str(status).upper()
            )
            values = [
                value for value in values
                if value.get("status") == normalized
            ]

        values = self._filter_time_range(
            values,
            field_name="started_at",
            after=tested_after,
            before=tested_before,
        )
        values.sort(
            key=lambda value: value.get("started_at", ""),
            reverse=newest_first,
        )
        return self._apply_limit(values, limit)

    def list_transitions(
        self,
        *,
        run_id: Optional[str] = None,
        item_id: Optional[str] = None,
        module_id: Optional[str] = None,
        current_status: Optional[str | ValidationStatus] = None,
        changed_after: Optional[str] = None,
        changed_before: Optional[str] = None,
        limit: Optional[int] = None,
        newest_first: bool = True,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            values = [dict(value) for value in self._transitions]

        if run_id:
            values = [value for value in values if value.get("run_id") == run_id]
        if item_id:
            values = [value for value in values if value.get("item_id") == item_id]
        if module_id:
            values = [value for value in values if value.get("module_id") == module_id]
        if current_status:
            normalized = (
                current_status.value
                if isinstance(current_status, ValidationStatus)
                else str(current_status).upper()
            )
            values = [
                value for value in values
                if value.get("current_status") == normalized
            ]

        values = self._filter_time_range(
            values,
            field_name="changed_at",
            after=changed_after,
            before=changed_before,
        )
        values.sort(
            key=lambda value: value.get("changed_at", ""),
            reverse=newest_first,
        )
        return self._apply_limit(values, limit)

    def timeline(
        self,
        *,
        module_id: Optional[str] = None,
        item_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        if limit < 0:
            raise ValueError("limit cannot be negative")

        records = self.list_records(
            module_id=module_id,
            item_id=item_id,
            limit=limit,
            newest_first=True,
        )
        return [
            {
                "type": "VALIDATION_EXECUTION",
                "timestamp": (
                    record.get("completed_at")
                    or record.get("started_at")
                    or ""
                ),
                "run_id": record.get("run_id", ""),
                "execution_id": record.get("execution_id", ""),
                "item_id": record.get("item_id", ""),
                "module_id": record.get("module_id", ""),
                "provider_name": record.get("provider_name", ""),
                "status": record.get("status", ""),
                "duration_ms": record.get("duration_ms", 0.0),
                "notes": record.get("notes", ""),
                "cancelled": bool(record.get("cancelled", False)),
                "skipped": bool(record.get("skipped", False)),
            }
            for record in records
        ]

    def latest_record(self, item_id: str) -> Optional[Dict[str, Any]]:
        records = self.list_records(item_id=item_id, limit=1)
        return records[0] if records else None

    def latest_run(self) -> Optional[Dict[str, Any]]:
        runs = self.list_runs(limit=1)
        return runs[0] if runs else None

    def run_details(self, run_id: str) -> Optional[Dict[str, Any]]:
        runs = self.list_runs(run_id=run_id, limit=1)
        if not runs:
            return None
        return {
            "run": runs[0],
            "records": self.list_records(
                run_id=run_id,
                newest_first=False,
            ),
        }

    def clear(self, *, persist: Optional[bool] = None) -> Dict[str, Any]:
        with self._lock:
            removed = {
                "runs": len(self._runs),
                "records": len(self._records),
                "transitions": len(self._transitions),
            }
            self._runs = []
            self._records = []
            self._transitions = []
            self._latest_status_by_item = {}

            should_persist = (
                self._auto_persist if persist is None else bool(persist)
            )
            if should_persist:
                self.persist()
            return {"cleared": True, "removed": removed}

    def prune(self) -> Dict[str, Any]:
        with self._lock:
            before = {
                "runs": len(self._runs),
                "records": len(self._records),
                "transitions": len(self._transitions),
            }
            self._enforce_retention()
            self._rebuild_latest_status_index()
            after = {
                "runs": len(self._runs),
                "records": len(self._records),
                "transitions": len(self._transitions),
            }
            if self._auto_persist:
                self.persist()
            return {"pruned": True, "before": before, "after": after}

    def export(
        self,
        *,
        include_runs: bool = True,
        include_records: bool = True,
        include_transitions: bool = True,
    ) -> Dict[str, Any]:
        with self._lock:
            payload: Dict[str, Any] = {
                "schema_version": self.SCHEMA_VERSION,
                "generated_at": utc_now_iso(),
                "summary": self.summary(),
            }
            if include_runs:
                payload["runs"] = [dict(value) for value in self._runs]
            if include_records:
                payload["records"] = [dict(value) for value in self._records]
            if include_transitions:
                payload["transitions"] = [
                    dict(value) for value in self._transitions
                ]
            return payload

    def _ensure_directories(self) -> None:
        self._history_file.parent.mkdir(parents=True, exist_ok=True)
        self._backup_file.parent.mkdir(parents=True, exist_ok=True)

    def _read_payload(self, path: Path) -> Optional[Dict[str, Any]]:
        if not path.exists():
            return None
        try:
            with path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            warning = f"Unable to load validation history from {path}: {exc}"
            self._load_warnings.append(warning)
            self._logger.warning(warning)
            return None
        if not isinstance(payload, Mapping):
            warning = f"Validation history payload is not an object: {path}"
            self._load_warnings.append(warning)
            self._logger.warning(warning)
            return None
        return dict(payload)

    def _apply_payload(self, payload: Mapping[str, Any]) -> None:
        schema_version = int(payload.get("schema_version", 0) or 0)
        if schema_version not in (0, self.SCHEMA_VERSION):
            warning = (
                f"Validation history schema version {schema_version} differs "
                f"from supported version {self.SCHEMA_VERSION}."
            )
            self._load_warnings.append(warning)
            self._logger.warning(warning)

        self._runs = [
            dict(value)
            for value in payload.get("runs", [])
            if isinstance(value, Mapping)
        ]
        self._records = [
            dict(value)
            for value in payload.get("records", [])
            if isinstance(value, Mapping)
        ]
        self._transitions = [
            dict(value)
            for value in payload.get("transitions", [])
            if isinstance(value, Mapping)
        ]

    def _atomic_write_json(
        self,
        destination: Path,
        payload: Mapping[str, Any],
    ) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(destination.parent),
                prefix=f".{destination.name}.",
                suffix=".tmp",
                delete=False,
            ) as handle:
                temporary_path = Path(handle.name)
                json.dump(
                    payload,
                    handle,
                    indent=2,
                    sort_keys=True,
                    ensure_ascii=False,
                )
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_path, destination)
        finally:
            if temporary_path is not None and temporary_path.exists():
                try:
                    temporary_path.unlink()
                except OSError:
                    pass

    def _remove_existing_run(self, run_id: str) -> None:
        self._runs = [
            run for run in self._runs
            if run.get("run_id") != run_id
        ]
        self._records = [
            record for record in self._records
            if record.get("run_id") != run_id
        ]
        self._transitions = [
            transition for transition in self._transitions
            if transition.get("run_id") != run_id
        ]
        self._rebuild_latest_status_index()

    def _track_transition(self, record: Mapping[str, Any]) -> None:
        item_id = str(record.get("item_id", "")).strip()
        module_id = str(record.get("module_id", "")).strip()
        run_id = str(record.get("run_id", "")).strip()
        current_status = str(record.get("status", "")).upper().strip()
        if not item_id or not current_status:
            return

        previous_status = self._latest_status_by_item.get(item_id, "")
        if previous_status and previous_status != current_status:
            transition = ValidationStatusTransition(
                transition_id=(
                    f"{item_id}:{run_id}:{record.get('execution_id', '')}"
                ),
                item_id=item_id,
                module_id=module_id,
                run_id=run_id,
                previous_status=previous_status,
                current_status=current_status,
                changed_at=str(
                    record.get("completed_at")
                    or record.get("started_at")
                    or utc_now_iso()
                ),
                notes=str(record.get("notes", "")),
            )
            self._transitions.append(transition.to_dict())

        self._latest_status_by_item[item_id] = current_status

    def _rebuild_latest_status_index(self) -> None:
        self._latest_status_by_item = {}
        ordered_records = sorted(
            self._records,
            key=lambda value: (
                value.get("completed_at")
                or value.get("started_at")
                or ""
            ),
        )
        for record in ordered_records:
            item_id = str(record.get("item_id", "")).strip()
            status = str(record.get("status", "")).upper().strip()
            if item_id and status:
                self._latest_status_by_item[item_id] = status

    def _enforce_retention(self) -> None:
        self._runs.sort(key=lambda value: value.get("started_at", ""))
        self._records.sort(
            key=lambda value: (
                value.get("completed_at")
                or value.get("started_at")
                or ""
            )
        )
        self._transitions.sort(
            key=lambda value: value.get("changed_at", "")
        )

        if len(self._runs) > self._max_runs:
            self._runs = self._runs[-self._max_runs:]

        retained_run_ids = {
            str(value.get("run_id", ""))
            for value in self._runs
            if value.get("run_id")
        }

        if retained_run_ids:
            self._records = [
                value for value in self._records
                if not value.get("run_id")
                or value.get("run_id") in retained_run_ids
            ]
            self._transitions = [
                value for value in self._transitions
                if not value.get("run_id")
                or value.get("run_id") in retained_run_ids
            ]

        if len(self._records) > self._max_records:
            self._records = self._records[-self._max_records:]
        if len(self._transitions) > self._max_transitions:
            self._transitions = self._transitions[-self._max_transitions:]

    @staticmethod
    def _filter_time_range(
        values: Iterable[Dict[str, Any]],
        *,
        field_name: str,
        after: Optional[str],
        before: Optional[str],
    ) -> List[Dict[str, Any]]:
        after_value = parse_timestamp(after or "")
        before_value = parse_timestamp(before or "")
        output: List[Dict[str, Any]] = []

        for value in values:
            timestamp = parse_timestamp(str(value.get(field_name, "")))
            if after_value and (timestamp is None or timestamp < after_value):
                continue
            if before_value and (timestamp is None or timestamp > before_value):
                continue
            output.append(value)

        return output

    @staticmethod
    def _apply_limit(
        values: List[Dict[str, Any]],
        limit: Optional[int],
    ) -> List[Dict[str, Any]]:
        if limit is None:
            return values
        if limit < 0:
            raise ValueError("limit cannot be negative")
        return values[:limit]


__all__ = [
    "ValidationHistoryEngine",
    "ValidationHistorySnapshot",
    "ValidationStatusTransition",
    "parse_timestamp",
    "utc_now_iso",
]
