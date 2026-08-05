"""
On Watch Network Monitor
Phase 33.2D - Validation Statistics Engine

File:
    services/validation_statistics_engine.py

Purpose:
    Transform validation execution history into engineering statistics,
    trends, timing metrics, module performance, and dashboard KPIs.

Responsibilities:
    - Calculate total execution counts
    - Calculate PASS, WARNING, FAIL, PENDING, BLOCKED, and NOT_TESTED rates
    - Calculate average, minimum, maximum, median, and percentile durations
    - Identify fastest and slowest validation items
    - Rank modules by health and failure activity
    - Produce rolling-window statistics
    - Produce item and module trend summaries
    - Detect status stability and status changes
    - Produce dashboard-ready KPI payloads
    - Read data through ValidationHistoryEngine query APIs

Non-responsibilities:
    - Does not execute validation providers
    - Does not persist validation history
    - Does not determine release readiness policy
    - Does not expose Flask routes
    - Does not modify monitored devices, configuration, or topology
"""

from __future__ import annotations

import math
import statistics
import threading
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from services.validation_history_engine import (
    ValidationHistoryEngine,
    parse_timestamp,
    utc_now_iso,
)
from services.validation_matrix_service import ValidationStatus


STATUS_ORDER: Tuple[str, ...] = tuple(
    status.value for status in ValidationStatus
)

HEALTHY_STATUSES = {
    ValidationStatus.PASS.value,
    ValidationStatus.WARNING.value,
}

UNHEALTHY_STATUSES = {
    ValidationStatus.FAIL.value,
    ValidationStatus.BLOCKED.value,
}

STATUS_SCORES: Dict[str, float] = {
    ValidationStatus.PASS.value: 1.00,
    ValidationStatus.WARNING.value: 0.70,
    ValidationStatus.PENDING.value: 0.35,
    ValidationStatus.BLOCKED.value: 0.15,
    ValidationStatus.FAIL.value: 0.00,
    ValidationStatus.NOT_TESTED.value: 0.00,
}


@dataclass(frozen=True)
class DurationStatistics:
    """Descriptive execution-duration statistics."""

    count: int = 0
    total_ms: float = 0.0
    average_ms: float = 0.0
    minimum_ms: float = 0.0
    maximum_ms: float = 0.0
    median_ms: float = 0.0
    p90_ms: float = 0.0
    p95_ms: float = 0.0
    p99_ms: float = 0.0
    standard_deviation_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ValidationStatisticsSnapshot:
    """Immutable statistics snapshot for API and dashboard use."""

    generated_at: str
    window: Mapping[str, Any]
    totals: Mapping[str, Any]
    counts: Mapping[str, int]
    rates: Mapping[str, float]
    durations: DurationStatistics
    fastest: Optional[Mapping[str, Any]]
    slowest: Optional[Mapping[str, Any]]
    modules: Sequence[Mapping[str, Any]]
    items: Sequence[Mapping[str, Any]]
    transitions: Mapping[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "window": dict(self.window),
            "totals": dict(self.totals),
            "counts": dict(self.counts),
            "rates": dict(self.rates),
            "durations": self.durations.to_dict(),
            "fastest": dict(self.fastest) if self.fastest else None,
            "slowest": dict(self.slowest) if self.slowest else None,
            "modules": [dict(value) for value in self.modules],
            "items": [dict(value) for value in self.items],
            "transitions": dict(self.transitions),
        }


class ValidationStatisticsEngine:
    """
    Thread-safe analytics layer over ValidationHistoryEngine.

    Statistics are calculated on demand from persisted history. The engine
    maintains no independent source of truth.
    """

    def __init__(
        self,
        history_engine: ValidationHistoryEngine,
    ) -> None:
        if not isinstance(history_engine, ValidationHistoryEngine):
            raise TypeError(
                "history_engine must be a ValidationHistoryEngine"
            )

        self._history_engine = history_engine
        self._lock = threading.RLock()
        self._last_snapshot: Optional[ValidationStatisticsSnapshot] = None

    @property
    def history_engine(self) -> ValidationHistoryEngine:
        return self._history_engine

    @property
    def last_snapshot(self) -> Optional[ValidationStatisticsSnapshot]:
        with self._lock:
            return self._last_snapshot

    # ------------------------------------------------------------------
    # Primary statistics APIs
    # ------------------------------------------------------------------

    def snapshot(
        self,
        *,
        hours: Optional[float] = None,
        days: Optional[float] = None,
        started_after: Optional[str] = None,
        started_before: Optional[str] = None,
        module_id: Optional[str] = None,
        item_id: Optional[str] = None,
        provider_name: Optional[str] = None,
    ) -> ValidationStatisticsSnapshot:
        """
        Calculate a complete statistics snapshot.

        A caller may supply either a rolling window through hours/days or
        explicit timestamps. Explicit timestamps take precedence.
        """
        after, before, window = self._resolve_window(
            hours=hours,
            days=days,
            started_after=started_after,
            started_before=started_before,
        )

        records = self._history_engine.list_records(
            module_id=module_id,
            item_id=item_id,
            provider_name=provider_name,
            tested_after=after,
            tested_before=before,
            newest_first=False,
        )

        transitions = self._history_engine.list_transitions(
            module_id=module_id,
            item_id=item_id,
            changed_after=after,
            changed_before=before,
            newest_first=False,
        )

        counts = self._status_counts(records)
        rates = self._status_rates(counts, len(records))
        duration_stats = self.duration_statistics(records)
        fastest, slowest = self._duration_extremes(records)
        module_stats = self.module_statistics(records=records)
        item_stats = self.item_statistics(records=records)
        transition_stats = self.transition_statistics(
            transitions=transitions
        )

        snapshot = ValidationStatisticsSnapshot(
            generated_at=utc_now_iso(),
            window=window,
            totals={
                "executions": len(records),
                "modules": len(
                    {
                        str(record.get("module_id", ""))
                        for record in records
                        if record.get("module_id")
                    }
                ),
                "items": len(
                    {
                        str(record.get("item_id", ""))
                        for record in records
                        if record.get("item_id")
                    }
                ),
                "providers": len(
                    {
                        str(record.get("provider_name", ""))
                        for record in records
                        if record.get("provider_name")
                    }
                ),
                "transitions": len(transitions),
                "cancelled": sum(
                    1
                    for record in records
                    if bool(record.get("cancelled", False))
                ),
                "skipped": sum(
                    1
                    for record in records
                    if bool(record.get("skipped", False))
                ),
            },
            counts=counts,
            rates=rates,
            durations=duration_stats,
            fastest=fastest,
            slowest=slowest,
            modules=tuple(module_stats),
            items=tuple(item_stats),
            transitions=transition_stats,
        )

        with self._lock:
            self._last_snapshot = snapshot

        return snapshot

    def dashboard_kpis(
        self,
        *,
        hours: Optional[float] = 24.0,
    ) -> Dict[str, Any]:
        """Return compact KPI values for the Validation Matrix dashboard."""
        snapshot = self.snapshot(hours=hours)
        data = snapshot.to_dict()

        counts = data["counts"]
        rates = data["rates"]
        totals = data["totals"]
        durations = data["durations"]
        transition_data = data["transitions"]

        return {
            "generated_at": data["generated_at"],
            "window": data["window"],
            "executions": totals["executions"],
            "modules_observed": totals["modules"],
            "items_observed": totals["items"],
            "providers_observed": totals["providers"],
            "pass_count": counts[ValidationStatus.PASS.value],
            "warning_count": counts[ValidationStatus.WARNING.value],
            "fail_count": counts[ValidationStatus.FAIL.value],
            "blocked_count": counts[ValidationStatus.BLOCKED.value],
            "pending_count": counts[ValidationStatus.PENDING.value],
            "not_tested_count": counts[ValidationStatus.NOT_TESTED.value],
            "pass_rate": rates["pass_rate"],
            "warning_rate": rates["warning_rate"],
            "failure_rate": rates["failure_rate"],
            "healthy_rate": rates["healthy_rate"],
            "weighted_health_score": rates["weighted_health_score"],
            "average_duration_ms": durations["average_ms"],
            "p95_duration_ms": durations["p95_ms"],
            "slowest_validation": data["slowest"],
            "fastest_validation": data["fastest"],
            "status_changes": transition_data["total"],
            "recoveries": transition_data["recoveries"],
            "regressions": transition_data["regressions"],
            "cancelled": totals["cancelled"],
            "skipped": totals["skipped"],
        }

    # ------------------------------------------------------------------
    # Duration statistics
    # ------------------------------------------------------------------

    def duration_statistics(
        self,
        records: Optional[Sequence[Mapping[str, Any]]] = None,
        *,
        module_id: Optional[str] = None,
        item_id: Optional[str] = None,
        provider_name: Optional[str] = None,
        tested_after: Optional[str] = None,
        tested_before: Optional[str] = None,
    ) -> DurationStatistics:
        """Calculate descriptive timing statistics."""
        if records is None:
            records = self._history_engine.list_records(
                module_id=module_id,
                item_id=item_id,
                provider_name=provider_name,
                tested_after=tested_after,
                tested_before=tested_before,
                newest_first=False,
            )

        durations = sorted(
            self._safe_duration(record.get("duration_ms", 0.0))
            for record in records
            if self._safe_duration(record.get("duration_ms", 0.0)) >= 0.0
        )

        if not durations:
            return DurationStatistics()

        total = float(sum(durations))
        count = len(durations)

        return DurationStatistics(
            count=count,
            total_ms=round(total, 3),
            average_ms=round(total / count, 3),
            minimum_ms=round(durations[0], 3),
            maximum_ms=round(durations[-1], 3),
            median_ms=round(statistics.median(durations), 3),
            p90_ms=round(self._percentile(durations, 90.0), 3),
            p95_ms=round(self._percentile(durations, 95.0), 3),
            p99_ms=round(self._percentile(durations, 99.0), 3),
            standard_deviation_ms=round(
                statistics.pstdev(durations) if count > 1 else 0.0,
                3,
            ),
        )

    # ------------------------------------------------------------------
    # Module and item analytics
    # ------------------------------------------------------------------

    def module_statistics(
        self,
        records: Optional[Sequence[Mapping[str, Any]]] = None,
        *,
        tested_after: Optional[str] = None,
        tested_before: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Calculate execution and health statistics grouped by module."""
        if records is None:
            records = self._history_engine.list_records(
                tested_after=tested_after,
                tested_before=tested_before,
                newest_first=False,
            )

        grouped: Dict[str, List[Mapping[str, Any]]] = defaultdict(list)

        for record in records:
            module_id = str(record.get("module_id", "")).strip()
            if module_id:
                grouped[module_id].append(record)

        output = [
            self._group_statistics(
                group_id=module_id,
                group_name="module_id",
                records=group_records,
            )
            for module_id, group_records in grouped.items()
        ]

        output.sort(
            key=lambda value: (
                -value["failure_count"],
                value["weighted_health_score"],
                value["module_id"],
            )
        )
        return output

    def item_statistics(
        self,
        records: Optional[Sequence[Mapping[str, Any]]] = None,
        *,
        module_id: Optional[str] = None,
        tested_after: Optional[str] = None,
        tested_before: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Calculate execution and stability statistics grouped by item."""
        if records is None:
            records = self._history_engine.list_records(
                module_id=module_id,
                tested_after=tested_after,
                tested_before=tested_before,
                newest_first=False,
            )

        grouped: Dict[str, List[Mapping[str, Any]]] = defaultdict(list)

        for record in records:
            item_id = str(record.get("item_id", "")).strip()
            if item_id:
                grouped[item_id].append(record)

        output: List[Dict[str, Any]] = []

        for item_id, group_records in grouped.items():
            stats = self._group_statistics(
                group_id=item_id,
                group_name="item_id",
                records=group_records,
            )
            statuses = [
                str(record.get("status", "")).upper()
                for record in group_records
            ]
            stats["module_id"] = str(
                group_records[-1].get("module_id", "")
            )
            stats["provider_name"] = str(
                group_records[-1].get("provider_name", "")
            )
            stats["status_changes"] = sum(
                1
                for previous, current in zip(statuses, statuses[1:])
                if previous != current
            )
            stats["stability_rate"] = self._stability_rate(statuses)
            stats["current_status"] = statuses[-1] if statuses else ""
            stats["previous_status"] = (
                statuses[-2] if len(statuses) > 1 else ""
            )
            output.append(stats)

        output.sort(
            key=lambda value: (
                -value["failure_count"],
                value["stability_rate"],
                value["item_id"],
            )
        )
        return output

    def top_failing_modules(
        self,
        *,
        limit: int = 10,
        hours: Optional[float] = 24.0,
    ) -> List[Dict[str, Any]]:
        """Return modules with the most FAIL and BLOCKED executions."""
        if limit < 0:
            raise ValueError("limit cannot be negative")

        after, before, _ = self._resolve_window(hours=hours)
        records = self._history_engine.list_records(
            tested_after=after,
            tested_before=before,
            newest_first=False,
        )
        modules = self.module_statistics(records=records)

        failing = [
            module
            for module in modules
            if module["failure_count"] > 0
        ]
        return failing[:limit]

    def slowest_items(
        self,
        *,
        limit: int = 10,
        hours: Optional[float] = 24.0,
    ) -> List[Dict[str, Any]]:
        """Return items ranked by average execution duration."""
        if limit < 0:
            raise ValueError("limit cannot be negative")

        after, before, _ = self._resolve_window(hours=hours)
        records = self._history_engine.list_records(
            tested_after=after,
            tested_before=before,
            newest_first=False,
        )
        items = self.item_statistics(records=records)
        items.sort(
            key=lambda value: value["durations"]["average_ms"],
            reverse=True,
        )
        return items[:limit]

    # ------------------------------------------------------------------
    # Trend and rolling-window analytics
    # ------------------------------------------------------------------

    def rolling_windows(
        self,
        *,
        windows: Sequence[Tuple[str, float]] = (
            ("24_hours", 24.0),
            ("7_days", 168.0),
            ("30_days", 720.0),
        ),
    ) -> Dict[str, Dict[str, Any]]:
        """Return comparable statistics for several rolling windows."""
        output: Dict[str, Dict[str, Any]] = {}

        for name, hours in windows:
            if hours <= 0:
                raise ValueError("rolling-window hours must be positive")
            snapshot = self.snapshot(hours=hours)
            output[str(name)] = {
                "window": snapshot.to_dict()["window"],
                "totals": dict(snapshot.totals),
                "counts": dict(snapshot.counts),
                "rates": dict(snapshot.rates),
                "durations": snapshot.durations.to_dict(),
                "transitions": dict(snapshot.transitions),
            }

        return output

    def trend(
        self,
        *,
        module_id: Optional[str] = None,
        item_id: Optional[str] = None,
        bucket_hours: float = 24.0,
        bucket_count: int = 7,
    ) -> List[Dict[str, Any]]:
        """Aggregate historical records into fixed UTC time buckets."""
        if bucket_hours <= 0:
            raise ValueError("bucket_hours must be positive")
        if bucket_count < 1:
            raise ValueError("bucket_count must be at least 1")

        now = datetime.now(timezone.utc)
        total_hours = bucket_hours * bucket_count
        start = now - timedelta(hours=total_hours)

        records = self._history_engine.list_records(
            module_id=module_id,
            item_id=item_id,
            tested_after=start.isoformat().replace("+00:00", "Z"),
            tested_before=now.isoformat().replace("+00:00", "Z"),
            newest_first=False,
        )

        buckets: List[Dict[str, Any]] = []

        for index in range(bucket_count):
            bucket_start = start + timedelta(hours=bucket_hours * index)
            bucket_end = bucket_start + timedelta(hours=bucket_hours)

            bucket_records = [
                record
                for record in records
                if self._timestamp_in_range(
                    record.get("started_at", ""),
                    bucket_start,
                    bucket_end,
                    include_end=index == bucket_count - 1,
                )
            ]

            counts = self._status_counts(bucket_records)
            rates = self._status_rates(counts, len(bucket_records))
            durations = self.duration_statistics(bucket_records)

            buckets.append(
                {
                    "bucket_start": bucket_start.isoformat().replace(
                        "+00:00",
                        "Z",
                    ),
                    "bucket_end": bucket_end.isoformat().replace(
                        "+00:00",
                        "Z",
                    ),
                    "executions": len(bucket_records),
                    "counts": counts,
                    "rates": rates,
                    "average_duration_ms": durations.average_ms,
                    "p95_duration_ms": durations.p95_ms,
                }
            )

        return buckets

    # ------------------------------------------------------------------
    # Transition analytics
    # ------------------------------------------------------------------

    def transition_statistics(
        self,
        transitions: Optional[Sequence[Mapping[str, Any]]] = None,
        *,
        changed_after: Optional[str] = None,
        changed_before: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Summarize status transitions, regressions, and recoveries."""
        if transitions is None:
            transitions = self._history_engine.list_transitions(
                changed_after=changed_after,
                changed_before=changed_before,
                newest_first=False,
            )

        pair_counts: Counter[str] = Counter()
        regressions = 0
        recoveries = 0
        warnings_introduced = 0

        for transition in transitions:
            previous = str(
                transition.get("previous_status", "")
            ).upper()
            current = str(
                transition.get("current_status", "")
            ).upper()

            pair_counts[f"{previous}->{current}"] += 1

            if previous in HEALTHY_STATUSES and current in UNHEALTHY_STATUSES:
                regressions += 1

            if previous in UNHEALTHY_STATUSES and current in HEALTHY_STATUSES:
                recoveries += 1

            if (
                current == ValidationStatus.WARNING.value
                and previous != ValidationStatus.WARNING.value
            ):
                warnings_introduced += 1

        return {
            "total": len(transitions),
            "regressions": regressions,
            "recoveries": recoveries,
            "warnings_introduced": warnings_introduced,
            "pairs": dict(sorted(pair_counts.items())),
        }

    # ------------------------------------------------------------------
    # Internal calculations
    # ------------------------------------------------------------------

    def _group_statistics(
        self,
        *,
        group_id: str,
        group_name: str,
        records: Sequence[Mapping[str, Any]],
    ) -> Dict[str, Any]:
        ordered_records = sorted(
            records,
            key=lambda value: str(value.get("started_at", "")),
        )
        counts = self._status_counts(ordered_records)
        rates = self._status_rates(counts, len(ordered_records))
        durations = self.duration_statistics(ordered_records)
        latest = ordered_records[-1] if ordered_records else {}

        return {
            group_name: group_id,
            "executions": len(ordered_records),
            "counts": counts,
            "pass_count": counts[ValidationStatus.PASS.value],
            "warning_count": counts[ValidationStatus.WARNING.value],
            "failure_count": (
                counts[ValidationStatus.FAIL.value]
                + counts[ValidationStatus.BLOCKED.value]
            ),
            "pass_rate": rates["pass_rate"],
            "warning_rate": rates["warning_rate"],
            "failure_rate": rates["failure_rate"],
            "healthy_rate": rates["healthy_rate"],
            "weighted_health_score": rates["weighted_health_score"],
            "durations": durations.to_dict(),
            "latest_status": str(latest.get("status", "")),
            "latest_tested_at": str(
                latest.get("completed_at")
                or latest.get("started_at")
                or ""
            ),
            "latest_notes": str(latest.get("notes", "")),
        }

    @staticmethod
    def _status_counts(
        records: Iterable[Mapping[str, Any]],
    ) -> Dict[str, int]:
        counts = {status: 0 for status in STATUS_ORDER}

        for record in records:
            status = str(record.get("status", "")).upper()
            if status in counts:
                counts[status] += 1

        return counts

    @staticmethod
    def _status_rates(
        counts: Mapping[str, int],
        total: int,
    ) -> Dict[str, float]:
        if total <= 0:
            return {
                "pass_rate": 0.0,
                "warning_rate": 0.0,
                "failure_rate": 0.0,
                "blocked_rate": 0.0,
                "pending_rate": 0.0,
                "not_tested_rate": 0.0,
                "healthy_rate": 0.0,
                "weighted_health_score": 0.0,
            }

        pass_count = counts.get(ValidationStatus.PASS.value, 0)
        warning_count = counts.get(ValidationStatus.WARNING.value, 0)
        fail_count = counts.get(ValidationStatus.FAIL.value, 0)
        blocked_count = counts.get(ValidationStatus.BLOCKED.value, 0)
        pending_count = counts.get(ValidationStatus.PENDING.value, 0)
        not_tested_count = counts.get(
            ValidationStatus.NOT_TESTED.value,
            0,
        )

        weighted_points = sum(
            counts.get(status, 0) * score
            for status, score in STATUS_SCORES.items()
        )

        return {
            "pass_rate": round(pass_count / total * 100.0, 2),
            "warning_rate": round(warning_count / total * 100.0, 2),
            "failure_rate": round(
                (fail_count + blocked_count) / total * 100.0,
                2,
            ),
            "blocked_rate": round(blocked_count / total * 100.0, 2),
            "pending_rate": round(pending_count / total * 100.0, 2),
            "not_tested_rate": round(
                not_tested_count / total * 100.0,
                2,
            ),
            "healthy_rate": round(
                (pass_count + warning_count) / total * 100.0,
                2,
            ),
            "weighted_health_score": round(
                weighted_points / total * 100.0,
                2,
            ),
        }

    @staticmethod
    def _duration_extremes(
        records: Sequence[Mapping[str, Any]],
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        if not records:
            return None, None

        normalized: List[Tuple[float, Mapping[str, Any]]] = [
            (
                ValidationStatisticsEngine._safe_duration(
                    record.get("duration_ms", 0.0)
                ),
                record,
            )
            for record in records
        ]

        fastest_duration, fastest_record = min(
            normalized,
            key=lambda value: value[0],
        )
        slowest_duration, slowest_record = max(
            normalized,
            key=lambda value: value[0],
        )

        def build_payload(
            duration: float,
            record: Mapping[str, Any],
        ) -> Dict[str, Any]:
            return {
                "item_id": str(record.get("item_id", "")),
                "module_id": str(record.get("module_id", "")),
                "provider_name": str(record.get("provider_name", "")),
                "status": str(record.get("status", "")),
                "duration_ms": round(duration, 3),
                "tested_at": str(
                    record.get("completed_at")
                    or record.get("started_at")
                    or ""
                ),
                "run_id": str(record.get("run_id", "")),
            }

        return (
            build_payload(fastest_duration, fastest_record),
            build_payload(slowest_duration, slowest_record),
        )

    @staticmethod
    def _percentile(
        sorted_values: Sequence[float],
        percentile: float,
    ) -> float:
        if not sorted_values:
            return 0.0
        if percentile <= 0:
            return float(sorted_values[0])
        if percentile >= 100:
            return float(sorted_values[-1])

        position = (len(sorted_values) - 1) * percentile / 100.0
        lower_index = math.floor(position)
        upper_index = math.ceil(position)

        if lower_index == upper_index:
            return float(sorted_values[lower_index])

        lower_value = sorted_values[lower_index]
        upper_value = sorted_values[upper_index]
        fraction = position - lower_index

        return float(
            lower_value + (upper_value - lower_value) * fraction
        )

    @staticmethod
    def _safe_duration(value: Any) -> float:
        try:
            duration = float(value)
        except (TypeError, ValueError):
            return 0.0

        if not math.isfinite(duration) or duration < 0:
            return 0.0

        return duration

    @staticmethod
    def _stability_rate(statuses: Sequence[str]) -> float:
        if len(statuses) <= 1:
            return 100.0 if statuses else 0.0

        unchanged = sum(
            1
            for previous, current in zip(statuses, statuses[1:])
            if previous == current
        )
        comparisons = len(statuses) - 1
        return round(unchanged / comparisons * 100.0, 2)

    @staticmethod
    def _timestamp_in_range(
        value: Any,
        start: datetime,
        end: datetime,
        *,
        include_end: bool,
    ) -> bool:
        parsed = parse_timestamp(str(value or ""))
        if parsed is None:
            return False

        if include_end:
            return start <= parsed <= end

        return start <= parsed < end

    @staticmethod
    def _resolve_window(
        *,
        hours: Optional[float] = None,
        days: Optional[float] = None,
        started_after: Optional[str] = None,
        started_before: Optional[str] = None,
    ) -> Tuple[Optional[str], Optional[str], Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        after = started_after
        before = started_before

        if started_after is None:
            if hours is not None:
                if hours <= 0:
                    raise ValueError("hours must be positive")
                after = (
                    now - timedelta(hours=float(hours))
                ).isoformat().replace("+00:00", "Z")
            elif days is not None:
                if days <= 0:
                    raise ValueError("days must be positive")
                after = (
                    now - timedelta(days=float(days))
                ).isoformat().replace("+00:00", "Z")

        if started_before is None and after is not None:
            before = now.isoformat().replace("+00:00", "Z")

        return (
            after,
            before,
            {
                "started_after": after or "",
                "started_before": before or "",
                "hours": float(hours) if hours is not None else None,
                "days": float(days) if days is not None else None,
            },
        )


__all__ = [
    "DurationStatistics",
    "ValidationStatisticsEngine",
    "ValidationStatisticsSnapshot",
]
