"""Phase 31.7 plugin event bus service."""

from __future__ import annotations

import inspect
import logging
import threading
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Tuple


LOGGER = logging.getLogger(__name__)


class PluginEventBusError(RuntimeError):
    """Base exception for event bus failures."""


class InvalidEventTopicError(PluginEventBusError):
    """Raised when an event topic is invalid."""


class EventDispatchStatus(str, Enum):
    DELIVERED = "delivered"
    PARTIAL = "partial"
    FAILED = "failed"
    NO_SUBSCRIBERS = "no_subscribers"


@dataclass(frozen=True)
class PluginEvent:
    event_id: str
    topic: str
    payload: Mapping[str, Any]
    source: str
    created_at: datetime
    correlation_id: Optional[str] = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "topic": self.topic,
            "payload": dict(self.payload),
            "source": self.source,
            "created_at": self.created_at.isoformat(),
            "correlation_id": self.correlation_id,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class PluginEventSubscriber:
    subscription_id: str
    topic_pattern: str
    handler_name: str
    priority: int
    owner: str
    subscribed_at: datetime
    once: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "subscription_id": self.subscription_id,
            "topic_pattern": self.topic_pattern,
            "handler_name": self.handler_name,
            "priority": self.priority,
            "owner": self.owner,
            "subscribed_at": self.subscribed_at.isoformat(),
            "once": self.once,
        }


@dataclass(frozen=True)
class PluginEventDeliveryResult:
    subscription_id: str
    handler_name: str
    owner: str
    success: bool
    started_at: datetime
    completed_at: datetime
    error: Optional[str] = None


@dataclass(frozen=True)
class PluginEventDispatchReport:
    event: PluginEvent
    status: EventDispatchStatus
    started_at: datetime
    completed_at: datetime
    deliveries: Tuple[PluginEventDeliveryResult, ...]
    errors: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def successful_deliveries(self) -> Tuple[PluginEventDeliveryResult, ...]:
        return tuple(item for item in self.deliveries if item.success)

    @property
    def failed_deliveries(self) -> Tuple[PluginEventDeliveryResult, ...]:
        return tuple(item for item in self.deliveries if not item.success)

    @property
    def success(self) -> bool:
        return self.status in {
            EventDispatchStatus.DELIVERED,
            EventDispatchStatus.NO_SUBSCRIBERS,
        }


@dataclass
class _SubscriptionEntry:
    descriptor: PluginEventSubscriber
    handler: Callable[..., Any]


class PluginEventBusService:
    """Thread-safe synchronous publish/subscribe event bus."""

    def __init__(
        self,
        *,
        logger: Optional[logging.Logger] = None,
        history_limit: int = 500,
    ) -> None:
        if not isinstance(history_limit, int):
            raise TypeError("history_limit must be an integer.")
        if history_limit < 0:
            raise ValueError("history_limit cannot be negative.")

        self._logger = logger or LOGGER
        self._history_limit = history_limit
        self._subscriptions: Dict[str, _SubscriptionEntry] = {}
        self._history: Deque[PluginEventDispatchReport] = deque(
            maxlen=history_limit if history_limit > 0 else None
        )
        self._published_count = 0
        self._delivery_count = 0
        self._failure_count = 0
        self._lock = threading.RLock()

    def subscribe(
        self,
        topic_pattern: str,
        handler: Callable[..., Any],
        *,
        owner: str = "application",
        priority: int = 100,
        once: bool = False,
    ) -> str:
        topic = self._normalize_topic(topic_pattern, allow_wildcard=True)
        if not callable(handler):
            raise TypeError("handler must be callable.")
        if not isinstance(priority, int):
            raise TypeError("priority must be an integer.")

        subscription_id = uuid.uuid4().hex
        descriptor = PluginEventSubscriber(
            subscription_id=subscription_id,
            topic_pattern=topic,
            handler_name=self._handler_name(handler),
            priority=priority,
            owner=str(owner).strip() or "application",
            subscribed_at=datetime.now(timezone.utc),
            once=bool(once),
        )

        with self._lock:
            self._subscriptions[subscription_id] = _SubscriptionEntry(
                descriptor=descriptor,
                handler=handler,
            )
        return subscription_id

    def unsubscribe(self, subscription_id: str) -> bool:
        key = str(subscription_id).strip()
        if not key:
            raise ValueError("subscription_id cannot be empty.")
        with self._lock:
            return self._subscriptions.pop(key, None) is not None

    def unsubscribe_owner(self, owner: str) -> int:
        normalized = str(owner).strip()
        if not normalized:
            raise ValueError("owner cannot be empty.")

        with self._lock:
            ids = [
                key
                for key, entry in self._subscriptions.items()
                if entry.descriptor.owner == normalized
            ]
            for key in ids:
                self._subscriptions.pop(key, None)
            return len(ids)

    def publish(
        self,
        topic: str,
        payload: Optional[Mapping[str, Any]] = None,
        *,
        source: str = "application",
        correlation_id: Optional[str] = None,
        metadata: Optional[Mapping[str, Any]] = None,
        fail_fast: bool = False,
    ) -> PluginEventDispatchReport:
        normalized_topic = self._normalize_topic(
            topic,
            allow_wildcard=False,
        )

        event = PluginEvent(
            event_id=uuid.uuid4().hex,
            topic=normalized_topic,
            payload=MappingProxyType(dict(payload or {})),
            source=str(source).strip() or "application",
            created_at=datetime.now(timezone.utc),
            correlation_id=correlation_id,
            metadata=MappingProxyType(dict(metadata or {})),
        )

        started_at = datetime.now(timezone.utc)
        deliveries: List[PluginEventDeliveryResult] = []
        errors: List[str] = []
        once_ids: List[str] = []

        with self._lock:
            subscribers = sorted(
                (
                    entry
                    for entry in self._subscriptions.values()
                    if self._matches(
                        entry.descriptor.topic_pattern,
                        normalized_topic,
                    )
                ),
                key=lambda entry: (
                    entry.descriptor.priority,
                    entry.descriptor.subscribed_at,
                    entry.descriptor.subscription_id,
                ),
            )

        for entry in subscribers:
            delivery_started = datetime.now(timezone.utc)
            try:
                self._invoke_handler(entry.handler, event)
                deliveries.append(
                    PluginEventDeliveryResult(
                        subscription_id=entry.descriptor.subscription_id,
                        handler_name=entry.descriptor.handler_name,
                        owner=entry.descriptor.owner,
                        success=True,
                        started_at=delivery_started,
                        completed_at=datetime.now(timezone.utc),
                    )
                )
                if entry.descriptor.once:
                    once_ids.append(entry.descriptor.subscription_id)
            except Exception as exc:
                message = (
                    f"Subscriber '{entry.descriptor.handler_name}' failed "
                    f"for event '{normalized_topic}': {exc}"
                )
                errors.append(message)
                deliveries.append(
                    PluginEventDeliveryResult(
                        subscription_id=entry.descriptor.subscription_id,
                        handler_name=entry.descriptor.handler_name,
                        owner=entry.descriptor.owner,
                        success=False,
                        started_at=delivery_started,
                        completed_at=datetime.now(timezone.utc),
                        error=str(exc),
                    )
                )
                self._logger.exception(message)
                if fail_fast:
                    break

        for subscription_id in once_ids:
            self.unsubscribe(subscription_id)

        if not subscribers:
            status = EventDispatchStatus.NO_SUBSCRIBERS
        elif errors and len(errors) == len(deliveries):
            status = EventDispatchStatus.FAILED
        elif errors:
            status = EventDispatchStatus.PARTIAL
        else:
            status = EventDispatchStatus.DELIVERED

        report = PluginEventDispatchReport(
            event=event,
            status=status,
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            deliveries=tuple(deliveries),
            errors=tuple(errors),
        )

        with self._lock:
            self._published_count += 1
            self._delivery_count += len(deliveries)
            self._failure_count += len(errors)
            if self._history_limit > 0:
                self._history.append(report)

        return report

    def list_subscribers(
        self,
        topic: Optional[str] = None,
    ) -> Tuple[PluginEventSubscriber, ...]:
        normalized = (
            self._normalize_topic(topic, allow_wildcard=False)
            if topic is not None
            else None
        )

        with self._lock:
            items = [
                entry.descriptor
                for entry in self._subscriptions.values()
                if normalized is None
                or self._matches(entry.descriptor.topic_pattern, normalized)
            ]

        return tuple(
            sorted(
                items,
                key=lambda item: (
                    item.priority,
                    item.topic_pattern,
                    item.owner,
                    item.subscription_id,
                ),
            )
        )

    def history(
        self,
        *,
        limit: Optional[int] = None,
        topic: Optional[str] = None,
    ) -> Tuple[PluginEventDispatchReport, ...]:
        normalized = (
            self._normalize_topic(topic, allow_wildcard=False)
            if topic is not None
            else None
        )

        with self._lock:
            reports = list(reversed(self._history))

        if normalized is not None:
            reports = [
                report
                for report in reports
                if report.event.topic == normalized
            ]
        if limit is not None:
            reports = reports[:limit]

        return tuple(reports)

    def clear_history(self) -> int:
        with self._lock:
            count = len(self._history)
            self._history.clear()
            return count

    def health_snapshot(self) -> Mapping[str, Any]:
        with self._lock:
            return {
                "subscriber_count": len(self._subscriptions),
                "history_count": len(self._history),
                "history_limit": self._history_limit,
                "published_count": self._published_count,
                "delivery_count": self._delivery_count,
                "failure_count": self._failure_count,
            }

    @staticmethod
    def _invoke_handler(
        handler: Callable[..., Any],
        event: PluginEvent,
    ) -> Any:
        signature = inspect.signature(handler)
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

        if not required:
            return handler()
        if len(required) == 1:
            return handler(event)
        raise PluginEventBusError(
            "Event handlers must accept zero or one required argument."
        )

    @staticmethod
    def _matches(pattern: str, topic: str) -> bool:
        if pattern == "*":
            return True
        if pattern.endswith(".*"):
            return topic.startswith(pattern[:-1])
        return pattern == topic

    @staticmethod
    def _handler_name(handler: Callable[..., Any]) -> str:
        module = getattr(handler, "__module__", "")
        name = getattr(
            handler,
            "__qualname__",
            getattr(handler, "__name__", type(handler).__name__),
        )
        return f"{module}.{name}" if module else str(name)

    @staticmethod
    def _normalize_topic(
        topic: str,
        *,
        allow_wildcard: bool,
    ) -> str:
        if not isinstance(topic, str):
            raise TypeError("Event topic must be a string.")

        normalized = topic.strip().lower()
        if not normalized:
            raise InvalidEventTopicError("Event topic cannot be empty.")

        if normalized == "*":
            if allow_wildcard:
                return normalized
            raise InvalidEventTopicError(
                "Wildcard topics cannot be published."
            )

        wildcard = normalized.endswith(".*")
        core = normalized[:-2] if wildcard else normalized

        if "*" in core:
            raise InvalidEventTopicError(
                "Wildcard is supported only as a trailing '.*'."
            )

        allowed = set("abcdefghijklmnopqrstuvwxyz0123456789._-")
        if any(character not in allowed for character in core):
            raise InvalidEventTopicError(
                "Event topics contain unsupported characters."
            )

        if core.startswith(".") or core.endswith(".") or ".." in core:
            raise InvalidEventTopicError("Event topic format is invalid.")

        if wildcard and not allow_wildcard:
            raise InvalidEventTopicError(
                "Wildcard topics cannot be published."
            )

        return normalized
