"""
On Watch Network Monitor
Phase 33.2E - Validation Readiness Engine

File:
    services/validation_readiness_engine.py

Purpose:
    Convert validation statistics into operational readiness decisions,
    risk scores, release gates, blocking reasons, and remediation guidance.

Responsibilities:
    - Calculate enterprise readiness
    - Calculate validation coverage
    - Calculate stability, performance, regression, and failure risk
    - Evaluate critical modules and critical validation items
    - Produce release decisions:
        READY
        READY_WITH_WARNINGS
        NOT_READY
        BLOCKED
        INSUFFICIENT_DATA
    - Produce release-gate reasons
    - Produce remediation recommendations
    - Produce dashboard-ready readiness summaries

Non-responsibilities:
    - Does not execute validation providers
    - Does not persist validation history
    - Does not calculate raw statistics
    - Does not expose Flask routes
    - Does not modify monitored devices, configuration, or topology
"""

from __future__ import annotations

import threading
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set

from services.validation_matrix_service import ValidationStatus
from services.validation_statistics_engine import (
    ValidationStatisticsEngine,
    ValidationStatisticsSnapshot,
)


class ReadinessDecision(str, Enum):
    """Supported platform readiness decisions."""

    READY = "READY"
    READY_WITH_WARNINGS = "READY_WITH_WARNINGS"
    NOT_READY = "NOT_READY"
    BLOCKED = "BLOCKED"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


class ReadinessSeverity(str, Enum):
    """Severity assigned to readiness findings."""

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class ReadinessPolicy:
    """
    Configurable enterprise readiness policy.

    Default values are conservative enough for engineering validation while
    still allowing READY_WITH_WARNINGS when the platform is usable but not
    completely clean.
    """

    minimum_executions: int = 1
    minimum_coverage_percent: float = 80.0
    ready_health_score: float = 95.0
    warning_health_score: float = 80.0
    maximum_failure_rate_percent: float = 0.0
    maximum_warning_rate_percent: float = 20.0
    maximum_blocked_count: int = 0
    maximum_fail_count: int = 0
    maximum_regressions: int = 0
    minimum_stability_percent: float = 85.0
    maximum_p95_duration_ms: float = 5000.0
    require_critical_modules_observed: bool = True
    require_critical_items_passing: bool = True

    def __post_init__(self) -> None:
        if self.minimum_executions < 0:
            raise ValueError("minimum_executions cannot be negative")

        percent_fields = (
            "minimum_coverage_percent",
            "ready_health_score",
            "warning_health_score",
            "maximum_failure_rate_percent",
            "maximum_warning_rate_percent",
            "minimum_stability_percent",
        )

        for field_name in percent_fields:
            value = float(getattr(self, field_name))
            if value < 0.0 or value > 100.0:
                raise ValueError(f"{field_name} must be between 0 and 100")

        if self.warning_health_score > self.ready_health_score:
            raise ValueError(
                "warning_health_score cannot exceed ready_health_score"
            )

        if self.maximum_blocked_count < 0:
            raise ValueError("maximum_blocked_count cannot be negative")
        if self.maximum_fail_count < 0:
            raise ValueError("maximum_fail_count cannot be negative")
        if self.maximum_regressions < 0:
            raise ValueError("maximum_regressions cannot be negative")
        if self.maximum_p95_duration_ms < 0:
            raise ValueError(
                "maximum_p95_duration_ms cannot be negative"
            )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ReadinessFinding:
    """One readiness observation, warning, or release blocker."""

    code: str
    severity: ReadinessSeverity
    message: str
    category: str
    evidence: Mapping[str, Any] = field(default_factory=dict)
    recommendation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["severity"] = self.severity.value
        payload["evidence"] = dict(self.evidence)
        return payload


@dataclass(frozen=True)
class ReadinessAssessment:
    """Immutable enterprise readiness assessment."""

    generated_at: str
    decision: ReadinessDecision
    enterprise_readiness: float
    validation_coverage: float
    health_score: float
    stability_score: float
    performance_score: float
    regression_score: float
    failure_risk: float
    release_gate_passed: bool
    findings: Sequence[ReadinessFinding]
    blockers: Sequence[ReadinessFinding]
    warnings: Sequence[ReadinessFinding]
    recommendations: Sequence[str]
    critical_modules: Sequence[Mapping[str, Any]]
    critical_items: Sequence[Mapping[str, Any]]
    statistics: Mapping[str, Any]
    policy: ReadinessPolicy

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "decision": self.decision.value,
            "enterprise_readiness": self.enterprise_readiness,
            "validation_coverage": self.validation_coverage,
            "health_score": self.health_score,
            "stability_score": self.stability_score,
            "performance_score": self.performance_score,
            "regression_score": self.regression_score,
            "failure_risk": self.failure_risk,
            "release_gate_passed": self.release_gate_passed,
            "findings": [
                finding.to_dict()
                for finding in self.findings
            ],
            "blockers": [
                finding.to_dict()
                for finding in self.blockers
            ],
            "warnings": [
                finding.to_dict()
                for finding in self.warnings
            ],
            "recommendations": list(self.recommendations),
            "critical_modules": [
                dict(value)
                for value in self.critical_modules
            ],
            "critical_items": [
                dict(value)
                for value in self.critical_items
            ],
            "statistics": dict(self.statistics),
            "policy": self.policy.to_dict(),
        }


class ValidationReadinessEngine:
    """
    Interpret validation statistics as an enterprise readiness decision.

    The engine uses ValidationStatisticsEngine as its source of truth and may
    optionally receive the current Validation Matrix catalog so it can evaluate
    critical modules and items even when they have not yet appeared in history.
    """

    DEFAULT_CRITICAL_MODULES: Set[str] = {
        "dashboard",
        "monitoring_engine",
        "discovery",
        "topology",
        "root_cause",
        "alerts",
        "system_services",
    }

    def __init__(
        self,
        statistics_engine: ValidationStatisticsEngine,
        *,
        policy: Optional[ReadinessPolicy] = None,
        critical_modules: Optional[Iterable[str]] = None,
    ) -> None:
        if not isinstance(
            statistics_engine,
            ValidationStatisticsEngine,
        ):
            raise TypeError(
                "statistics_engine must be a ValidationStatisticsEngine"
            )

        self._statistics_engine = statistics_engine
        self._policy = policy or ReadinessPolicy()
        self._critical_modules = {
            str(value).strip()
            for value in (
                critical_modules or self.DEFAULT_CRITICAL_MODULES
            )
            if str(value).strip()
        }
        self._lock = threading.RLock()
        self._last_assessment: Optional[ReadinessAssessment] = None

    @property
    def policy(self) -> ReadinessPolicy:
        return self._policy

    @property
    def last_assessment(self) -> Optional[ReadinessAssessment]:
        with self._lock:
            return self._last_assessment

    def assess(
        self,
        *,
        hours: Optional[float] = 24.0,
        days: Optional[float] = None,
        started_after: Optional[str] = None,
        started_before: Optional[str] = None,
        expected_item_count: Optional[int] = None,
        critical_items: Optional[
            Sequence[Mapping[str, Any]]
        ] = None,
    ) -> ReadinessAssessment:
        """
        Calculate a complete readiness assessment.

        expected_item_count should normally be the number of enabled validation
        items in the Validation Matrix catalog. When omitted, observed items are
        used, which makes coverage 100% for any non-empty history window.
        """
        snapshot = self._statistics_engine.snapshot(
            hours=hours,
            days=days,
            started_after=started_after,
            started_before=started_before,
        )
        snapshot_data = snapshot.to_dict()

        totals = snapshot_data["totals"]
        counts = snapshot_data["counts"]
        rates = snapshot_data["rates"]
        durations = snapshot_data["durations"]
        transition_data = snapshot_data["transitions"]
        module_stats = snapshot_data["modules"]
        item_stats = snapshot_data["items"]

        observed_items = int(totals.get("items", 0))
        expected_items = (
            observed_items
            if expected_item_count is None
            else max(0, int(expected_item_count))
        )

        validation_coverage = self._coverage_percent(
            observed_items,
            expected_items,
        )
        health_score = float(
            rates.get("weighted_health_score", 0.0)
        )
        stability_score = self._stability_score(item_stats)
        performance_score = self._performance_score(
            float(durations.get("p95_ms", 0.0))
        )
        regression_score = self._regression_score(
            int(transition_data.get("regressions", 0)),
            int(transition_data.get("total", 0)),
        )
        failure_risk = self._failure_risk(
            failure_rate=float(
                rates.get("failure_rate", 0.0)
            ),
            blocked_count=int(
                counts.get(
                    ValidationStatus.BLOCKED.value,
                    0,
                )
            ),
            regressions=int(
                transition_data.get("regressions", 0)
            ),
            stability_score=stability_score,
        )

        findings: List[ReadinessFinding] = []

        findings.extend(
            self._evaluate_data_sufficiency(
                executions=int(totals.get("executions", 0)),
                coverage=validation_coverage,
                expected_items=expected_items,
                observed_items=observed_items,
            )
        )
        findings.extend(
            self._evaluate_status_health(
                counts=counts,
                rates=rates,
                health_score=health_score,
            )
        )
        findings.extend(
            self._evaluate_stability(
                stability_score=stability_score,
                transition_data=transition_data,
            )
        )
        findings.extend(
            self._evaluate_performance(
                durations=durations,
                performance_score=performance_score,
            )
        )

        critical_module_results = self._critical_module_results(
            module_stats
        )
        findings.extend(
            self._evaluate_critical_modules(
                critical_module_results
            )
        )

        critical_item_results = self._critical_item_results(
            item_stats,
            critical_items=critical_items,
        )
        findings.extend(
            self._evaluate_critical_items(
                critical_item_results
            )
        )

        blockers = [
            finding
            for finding in findings
            if finding.severity == ReadinessSeverity.CRITICAL
        ]
        warnings = [
            finding
            for finding in findings
            if finding.severity == ReadinessSeverity.WARNING
        ]

        decision = self._determine_decision(
            executions=int(totals.get("executions", 0)),
            coverage=validation_coverage,
            health_score=health_score,
            counts=counts,
            blockers=blockers,
            warnings=warnings,
        )
        release_gate_passed = decision in {
            ReadinessDecision.READY,
            ReadinessDecision.READY_WITH_WARNINGS,
        }

        enterprise_readiness = self._enterprise_readiness(
            coverage=validation_coverage,
            health=health_score,
            stability=stability_score,
            performance=performance_score,
            regression=regression_score,
        )

        recommendations = self._recommendations(findings)

        assessment = ReadinessAssessment(
            generated_at=snapshot.generated_at,
            decision=decision,
            enterprise_readiness=enterprise_readiness,
            validation_coverage=validation_coverage,
            health_score=round(health_score, 2),
            stability_score=round(stability_score, 2),
            performance_score=round(performance_score, 2),
            regression_score=round(regression_score, 2),
            failure_risk=round(failure_risk, 2),
            release_gate_passed=release_gate_passed,
            findings=tuple(findings),
            blockers=tuple(blockers),
            warnings=tuple(warnings),
            recommendations=tuple(recommendations),
            critical_modules=tuple(critical_module_results),
            critical_items=tuple(critical_item_results),
            statistics=snapshot_data,
            policy=self._policy,
        )

        with self._lock:
            self._last_assessment = assessment

        return assessment

    def dashboard_summary(
        self,
        *,
        hours: Optional[float] = 24.0,
        expected_item_count: Optional[int] = None,
        critical_items: Optional[
            Sequence[Mapping[str, Any]]
        ] = None,
    ) -> Dict[str, Any]:
        """Return a compact readiness payload for dashboard rendering."""
        assessment = self.assess(
            hours=hours,
            expected_item_count=expected_item_count,
            critical_items=critical_items,
        )
        payload = assessment.to_dict()

        return {
            "generated_at": payload["generated_at"],
            "decision": payload["decision"],
            "release_gate_passed": payload[
                "release_gate_passed"
            ],
            "enterprise_readiness": payload[
                "enterprise_readiness"
            ],
            "validation_coverage": payload[
                "validation_coverage"
            ],
            "health_score": payload["health_score"],
            "stability_score": payload["stability_score"],
            "performance_score": payload[
                "performance_score"
            ],
            "regression_score": payload["regression_score"],
            "failure_risk": payload["failure_risk"],
            "blocker_count": len(payload["blockers"]),
            "warning_count": len(payload["warnings"]),
            "blockers": payload["blockers"],
            "warnings": payload["warnings"],
            "recommendations": payload["recommendations"],
        }

    # ------------------------------------------------------------------
    # Evaluation helpers
    # ------------------------------------------------------------------

    def _evaluate_data_sufficiency(
        self,
        *,
        executions: int,
        coverage: float,
        expected_items: int,
        observed_items: int,
    ) -> List[ReadinessFinding]:
        findings: List[ReadinessFinding] = []

        if executions < self._policy.minimum_executions:
            findings.append(
                ReadinessFinding(
                    code="INSUFFICIENT_EXECUTIONS",
                    severity=ReadinessSeverity.CRITICAL,
                    category="COVERAGE",
                    message=(
                        "Not enough validation executions are available "
                        "to determine platform readiness."
                    ),
                    evidence={
                        "executions": executions,
                        "minimum_executions": (
                            self._policy.minimum_executions
                        ),
                    },
                    recommendation=(
                        "Run the full Validation Matrix before evaluating "
                        "release readiness."
                    ),
                )
            )

        if coverage < self._policy.minimum_coverage_percent:
            findings.append(
                ReadinessFinding(
                    code="INSUFFICIENT_COVERAGE",
                    severity=ReadinessSeverity.CRITICAL,
                    category="COVERAGE",
                    message=(
                        "Validation coverage is below the required "
                        "release threshold."
                    ),
                    evidence={
                        "coverage_percent": coverage,
                        "minimum_coverage_percent": (
                            self._policy.minimum_coverage_percent
                        ),
                        "expected_items": expected_items,
                        "observed_items": observed_items,
                    },
                    recommendation=(
                        "Assign providers and execute all enabled "
                        "validation items."
                    ),
                )
            )

        return findings

    def _evaluate_status_health(
        self,
        *,
        counts: Mapping[str, int],
        rates: Mapping[str, float],
        health_score: float,
    ) -> List[ReadinessFinding]:
        findings: List[ReadinessFinding] = []

        fail_count = int(
            counts.get(ValidationStatus.FAIL.value, 0)
        )
        blocked_count = int(
            counts.get(ValidationStatus.BLOCKED.value, 0)
        )
        warning_count = int(
            counts.get(ValidationStatus.WARNING.value, 0)
        )
        pending_count = int(
            counts.get(ValidationStatus.PENDING.value, 0)
        )
        not_tested_count = int(
            counts.get(ValidationStatus.NOT_TESTED.value, 0)
        )
        failure_rate = float(rates.get("failure_rate", 0.0))
        warning_rate = float(rates.get("warning_rate", 0.0))

        if fail_count > self._policy.maximum_fail_count:
            findings.append(
                ReadinessFinding(
                    code="VALIDATION_FAILURES_PRESENT",
                    severity=ReadinessSeverity.CRITICAL,
                    category="HEALTH",
                    message="One or more validations are failing.",
                    evidence={
                        "fail_count": fail_count,
                        "maximum_fail_count": (
                            self._policy.maximum_fail_count
                        ),
                    },
                    recommendation=(
                        "Resolve all failed validation items and rerun "
                        "the Validation Matrix."
                    ),
                )
            )

        if blocked_count > self._policy.maximum_blocked_count:
            findings.append(
                ReadinessFinding(
                    code="VALIDATIONS_BLOCKED",
                    severity=ReadinessSeverity.CRITICAL,
                    category="HEALTH",
                    message=(
                        "One or more validations are blocked by missing "
                        "providers or unavailable dependencies."
                    ),
                    evidence={
                        "blocked_count": blocked_count,
                        "maximum_blocked_count": (
                            self._policy.maximum_blocked_count
                        ),
                    },
                    recommendation=(
                        "Restore required dependencies and confirm every "
                        "validation provider is registered."
                    ),
                )
            )

        if (
            failure_rate
            > self._policy.maximum_failure_rate_percent
        ):
            findings.append(
                ReadinessFinding(
                    code="FAILURE_RATE_EXCEEDED",
                    severity=ReadinessSeverity.CRITICAL,
                    category="HEALTH",
                    message=(
                        "Validation failure rate exceeds the release "
                        "policy threshold."
                    ),
                    evidence={
                        "failure_rate_percent": failure_rate,
                        "maximum_failure_rate_percent": (
                            self._policy
                            .maximum_failure_rate_percent
                        ),
                    },
                    recommendation=(
                        "Investigate failed and blocked modules before "
                        "release."
                    ),
                )
            )

        if warning_rate > self._policy.maximum_warning_rate_percent:
            findings.append(
                ReadinessFinding(
                    code="WARNING_RATE_HIGH",
                    severity=ReadinessSeverity.WARNING,
                    category="HEALTH",
                    message=(
                        "Validation warning rate exceeds the preferred "
                        "threshold."
                    ),
                    evidence={
                        "warning_count": warning_count,
                        "warning_rate_percent": warning_rate,
                        "maximum_warning_rate_percent": (
                            self._policy.maximum_warning_rate_percent
                        ),
                    },
                    recommendation=(
                        "Review warning results and document accepted risk "
                        "before release."
                    ),
                )
            )

        if pending_count > 0:
            findings.append(
                ReadinessFinding(
                    code="VALIDATIONS_PENDING",
                    severity=ReadinessSeverity.WARNING,
                    category="HEALTH",
                    message="Some validation items are still pending.",
                    evidence={"pending_count": pending_count},
                    recommendation=(
                        "Allow pending validations to complete and rerun "
                        "the assessment."
                    ),
                )
            )

        if not_tested_count > 0:
            findings.append(
                ReadinessFinding(
                    code="VALIDATIONS_NOT_TESTED",
                    severity=ReadinessSeverity.WARNING,
                    category="COVERAGE",
                    message="Some validation items have not been tested.",
                    evidence={
                        "not_tested_count": not_tested_count
                    },
                    recommendation=(
                        "Execute all enabled validation items before "
                        "production release."
                    ),
                )
            )

        if health_score < self._policy.warning_health_score:
            findings.append(
                ReadinessFinding(
                    code="HEALTH_SCORE_LOW",
                    severity=ReadinessSeverity.CRITICAL,
                    category="HEALTH",
                    message=(
                        "Weighted validation health is below the minimum "
                        "acceptable threshold."
                    ),
                    evidence={
                        "health_score": health_score,
                        "minimum_score": (
                            self._policy.warning_health_score
                        ),
                    },
                    recommendation=(
                        "Correct failed, blocked, and untested validation "
                        "items."
                    ),
                )
            )
        elif health_score < self._policy.ready_health_score:
            findings.append(
                ReadinessFinding(
                    code="HEALTH_SCORE_WARNING",
                    severity=ReadinessSeverity.WARNING,
                    category="HEALTH",
                    message=(
                        "Weighted validation health is acceptable but "
                        "below the READY threshold."
                    ),
                    evidence={
                        "health_score": health_score,
                        "ready_threshold": (
                            self._policy.ready_health_score
                        ),
                    },
                    recommendation=(
                        "Resolve remaining warnings to achieve full READY "
                        "status."
                    ),
                )
            )

        return findings

    def _evaluate_stability(
        self,
        *,
        stability_score: float,
        transition_data: Mapping[str, Any],
    ) -> List[ReadinessFinding]:
        findings: List[ReadinessFinding] = []
        regressions = int(
            transition_data.get("regressions", 0)
        )

        if regressions > self._policy.maximum_regressions:
            findings.append(
                ReadinessFinding(
                    code="RECENT_REGRESSIONS",
                    severity=ReadinessSeverity.CRITICAL,
                    category="STABILITY",
                    message=(
                        "Recent validation regressions exceed the release "
                        "policy."
                    ),
                    evidence={
                        "regressions": regressions,
                        "maximum_regressions": (
                            self._policy.maximum_regressions
                        ),
                    },
                    recommendation=(
                        "Review status transitions and correct modules "
                        "that moved from healthy to unhealthy."
                    ),
                )
            )

        if stability_score < self._policy.minimum_stability_percent:
            findings.append(
                ReadinessFinding(
                    code="STABILITY_SCORE_LOW",
                    severity=ReadinessSeverity.WARNING,
                    category="STABILITY",
                    message=(
                        "Validation results are changing more frequently "
                        "than the stability policy allows."
                    ),
                    evidence={
                        "stability_score": stability_score,
                        "minimum_stability_percent": (
                            self._policy.minimum_stability_percent
                        ),
                    },
                    recommendation=(
                        "Investigate intermittent validations and repeat "
                        "testing until results stabilize."
                    ),
                )
            )

        return findings

    def _evaluate_performance(
        self,
        *,
        durations: Mapping[str, Any],
        performance_score: float,
    ) -> List[ReadinessFinding]:
        p95_ms = float(durations.get("p95_ms", 0.0))

        if (
            p95_ms
            <= self._policy.maximum_p95_duration_ms
        ):
            return []

        return [
            ReadinessFinding(
                code="VALIDATION_PERFORMANCE_SLOW",
                severity=ReadinessSeverity.WARNING,
                category="PERFORMANCE",
                message=(
                    "Validation execution latency exceeds the preferred "
                    "P95 threshold."
                ),
                evidence={
                    "p95_duration_ms": p95_ms,
                    "maximum_p95_duration_ms": (
                        self._policy.maximum_p95_duration_ms
                    ),
                    "performance_score": performance_score,
                },
                recommendation=(
                    "Review the slowest validation providers and reduce "
                    "blocking I/O or repeated work."
                ),
            )
        ]

    def _evaluate_critical_modules(
        self,
        modules: Sequence[Mapping[str, Any]],
    ) -> List[ReadinessFinding]:
        if not self._policy.require_critical_modules_observed:
            return []

        findings: List[ReadinessFinding] = []

        for module in modules:
            module_id = str(module.get("module_id", ""))
            observed = bool(module.get("observed", False))
            healthy = bool(module.get("healthy", False))

            if not observed:
                findings.append(
                    ReadinessFinding(
                        code="CRITICAL_MODULE_NOT_OBSERVED",
                        severity=ReadinessSeverity.CRITICAL,
                        category="CRITICAL_MODULE",
                        message=(
                            f"Critical module '{module_id}' has no "
                            "validation history in the selected window."
                        ),
                        evidence=dict(module),
                        recommendation=(
                            f"Run validation for critical module "
                            f"'{module_id}'."
                        ),
                    )
                )
            elif not healthy:
                findings.append(
                    ReadinessFinding(
                        code="CRITICAL_MODULE_UNHEALTHY",
                        severity=ReadinessSeverity.CRITICAL,
                        category="CRITICAL_MODULE",
                        message=(
                            f"Critical module '{module_id}' is not "
                            "healthy."
                        ),
                        evidence=dict(module),
                        recommendation=(
                            f"Resolve validation failures in "
                            f"'{module_id}' before release."
                        ),
                    )
                )

        return findings

    def _evaluate_critical_items(
        self,
        items: Sequence[Mapping[str, Any]],
    ) -> List[ReadinessFinding]:
        if not self._policy.require_critical_items_passing:
            return []

        findings: List[ReadinessFinding] = []

        for item in items:
            status = str(item.get("current_status", "")).upper()
            item_id = str(item.get("item_id", ""))

            if status != ValidationStatus.PASS.value:
                findings.append(
                    ReadinessFinding(
                        code="CRITICAL_ITEM_NOT_PASSING",
                        severity=ReadinessSeverity.CRITICAL,
                        category="CRITICAL_ITEM",
                        message=(
                            f"Critical validation item '{item_id}' is "
                            f"not passing."
                        ),
                        evidence=dict(item),
                        recommendation=(
                            f"Correct and rerun critical validation "
                            f"'{item_id}'."
                        ),
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Scoring and decision logic
    # ------------------------------------------------------------------

    def _determine_decision(
        self,
        *,
        executions: int,
        coverage: float,
        health_score: float,
        counts: Mapping[str, int],
        blockers: Sequence[ReadinessFinding],
        warnings: Sequence[ReadinessFinding],
    ) -> ReadinessDecision:
        if executions < self._policy.minimum_executions:
            return ReadinessDecision.INSUFFICIENT_DATA

        if coverage < self._policy.minimum_coverage_percent:
            return ReadinessDecision.INSUFFICIENT_DATA

        blocked_count = int(
            counts.get(ValidationStatus.BLOCKED.value, 0)
        )

        if blocked_count > self._policy.maximum_blocked_count:
            return ReadinessDecision.BLOCKED

        if blockers:
            return ReadinessDecision.NOT_READY

        if health_score >= self._policy.ready_health_score:
            if warnings:
                return ReadinessDecision.READY_WITH_WARNINGS
            return ReadinessDecision.READY

        if health_score >= self._policy.warning_health_score:
            return ReadinessDecision.READY_WITH_WARNINGS

        return ReadinessDecision.NOT_READY

    @staticmethod
    def _coverage_percent(
        observed_items: int,
        expected_items: int,
    ) -> float:
        if expected_items <= 0:
            return 0.0
        return round(
            min(100.0, observed_items / expected_items * 100.0),
            2,
        )

    @staticmethod
    def _stability_score(
        item_stats: Sequence[Mapping[str, Any]],
    ) -> float:
        values = [
            float(item.get("stability_rate", 0.0))
            for item in item_stats
        ]
        if not values:
            return 0.0
        return round(sum(values) / len(values), 2)

    def _performance_score(self, p95_ms: float) -> float:
        maximum = self._policy.maximum_p95_duration_ms

        if maximum <= 0.0:
            return 100.0 if p95_ms <= 0.0 else 0.0
        if p95_ms <= maximum:
            return 100.0

        excess_ratio = (p95_ms - maximum) / maximum
        return round(
            max(0.0, 100.0 - excess_ratio * 100.0),
            2,
        )

    @staticmethod
    def _regression_score(
        regressions: int,
        transitions: int,
    ) -> float:
        if transitions <= 0:
            return 100.0
        return round(
            max(
                0.0,
                100.0 - regressions / transitions * 100.0,
            ),
            2,
        )

    @staticmethod
    def _failure_risk(
        *,
        failure_rate: float,
        blocked_count: int,
        regressions: int,
        stability_score: float,
    ) -> float:
        blocked_penalty = min(30.0, blocked_count * 10.0)
        regression_penalty = min(25.0, regressions * 8.0)
        instability_penalty = max(
            0.0,
            (100.0 - stability_score) * 0.25,
        )

        return min(
            100.0,
            round(
                failure_rate * 0.55
                + blocked_penalty
                + regression_penalty
                + instability_penalty,
                2,
            ),
        )

    @staticmethod
    def _enterprise_readiness(
        *,
        coverage: float,
        health: float,
        stability: float,
        performance: float,
        regression: float,
    ) -> float:
        """
        Calculate the executive readiness score.

        Weights:
            health       40%
            coverage     25%
            stability    15%
            performance  10%
            regression   10%
        """
        return round(
            health * 0.40
            + coverage * 0.25
            + stability * 0.15
            + performance * 0.10
            + regression * 0.10,
            2,
        )

    # ------------------------------------------------------------------
    # Critical module and item helpers
    # ------------------------------------------------------------------

    def _critical_module_results(
        self,
        module_stats: Sequence[Mapping[str, Any]],
    ) -> List[Dict[str, Any]]:
        index = {
            str(value.get("module_id", "")): value
            for value in module_stats
        }

        output: List[Dict[str, Any]] = []

        for module_id in sorted(self._critical_modules):
            value = index.get(module_id)
            if value is None:
                output.append(
                    {
                        "module_id": module_id,
                        "observed": False,
                        "healthy": False,
                        "latest_status": "",
                        "failure_count": 0,
                        "weighted_health_score": 0.0,
                    }
                )
                continue

            latest_status = str(
                value.get("latest_status", "")
            ).upper()
            output.append(
                {
                    "module_id": module_id,
                    "observed": True,
                    "healthy": latest_status
                    in {
                        ValidationStatus.PASS.value,
                        ValidationStatus.WARNING.value,
                    },
                    "latest_status": latest_status,
                    "failure_count": int(
                        value.get("failure_count", 0)
                    ),
                    "weighted_health_score": float(
                        value.get(
                            "weighted_health_score",
                            0.0,
                        )
                    ),
                    "latest_tested_at": str(
                        value.get("latest_tested_at", "")
                    ),
                    "latest_notes": str(
                        value.get("latest_notes", "")
                    ),
                }
            )

        return output

    @staticmethod
    def _critical_item_results(
        item_stats: Sequence[Mapping[str, Any]],
        *,
        critical_items: Optional[
            Sequence[Mapping[str, Any]]
        ],
    ) -> List[Dict[str, Any]]:
        if not critical_items:
            return []

        index = {
            str(value.get("item_id", "")): value
            for value in item_stats
        }
        output: List[Dict[str, Any]] = []

        for definition in critical_items:
            item_id = str(
                definition.get("item_id")
                or definition.get("id")
                or ""
            ).strip()
            if not item_id:
                continue

            observed = index.get(item_id)
            if observed is None:
                output.append(
                    {
                        "item_id": item_id,
                        "module_id": str(
                            definition.get("module_id", "")
                        ),
                        "observed": False,
                        "current_status": (
                            ValidationStatus.NOT_TESTED.value
                        ),
                        "priority": str(
                            definition.get(
                                "priority",
                                "CRITICAL",
                            )
                        ),
                    }
                )
                continue

            output.append(
                {
                    "item_id": item_id,
                    "module_id": str(
                        observed.get("module_id", "")
                    ),
                    "observed": True,
                    "current_status": str(
                        observed.get("current_status", "")
                    ).upper(),
                    "previous_status": str(
                        observed.get("previous_status", "")
                    ).upper(),
                    "stability_rate": float(
                        observed.get("stability_rate", 0.0)
                    ),
                    "status_changes": int(
                        observed.get("status_changes", 0)
                    ),
                    "latest_tested_at": str(
                        observed.get("latest_tested_at", "")
                    ),
                    "latest_notes": str(
                        observed.get("latest_notes", "")
                    ),
                    "priority": str(
                        definition.get(
                            "priority",
                            "CRITICAL",
                        )
                    ),
                }
            )

        return output

    @staticmethod
    def _recommendations(
        findings: Sequence[ReadinessFinding],
    ) -> List[str]:
        output: List[str] = []
        seen: Set[str] = set()

        for finding in findings:
            recommendation = finding.recommendation.strip()
            if not recommendation or recommendation in seen:
                continue
            seen.add(recommendation)
            output.append(recommendation)

        return output


__all__ = [
    "ReadinessAssessment",
    "ReadinessDecision",
    "ReadinessFinding",
    "ReadinessPolicy",
    "ReadinessSeverity",
    "ValidationReadinessEngine",
]
