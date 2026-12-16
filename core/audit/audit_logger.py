from collections import deque
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import threading
from typing import Any
from uuid import uuid4


class AuditLogger:
    def __init__(
        self,
        path: str | Path | None = None,
        max_events: int = 1000,
    ):
        if (
            not isinstance(max_events, int)
            or isinstance(max_events, bool)
            or max_events <= 0
        ):
            raise ValueError("max_events must be a positive integer")

        self._path = Path(path) if path is not None else None
        self._events: deque[dict[str, Any]] = deque(maxlen=max_events)
        self._lock = threading.Lock()

    @property
    def path(self) -> Path | None:
        return self._path

    def record_event(
        self,
        *,
        event_type: str,
        decision: str,
        reason: str | None = None,
        source_type: str | None = None,
        origin: str | None = None,
        requested_effect: str | None = None,
        risk_score: int | None = None,
        detected_categories: list[str] | None = None,
        enforcement_action: str | None = None,
        request_forwarding_allowed: bool | None = None,
        privileged_execution_allowed: bool | None = None,
        authenticated_developer: bool | None = None,
        request_id: str | None = None,
        text: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")

        if not isinstance(decision, str) or not decision.strip():
            raise ValueError("decision must be a non-empty string")

        if text is not None and not isinstance(text, str):
            raise TypeError("text must be a string when provided")

        if detected_categories is not None and (
            not isinstance(detected_categories, list)
            or not all(
                isinstance(category, str)
                for category in detected_categories
            )
        ):
            raise TypeError("detected_categories must be a list of strings")

        if origin is not None and not isinstance(origin, str):
            raise TypeError("origin must be a string when provided")

        event: dict[str, Any] = {
            "event_id": str(uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "request_id": request_id,
            "decision": decision,
            "reason": reason,
            "source_type": source_type,
            "origin": origin[:256] if origin is not None else None,
            "requested_effect": requested_effect,
            "risk_score": risk_score,
            "detected_categories": sorted(
                set(detected_categories or [])
            ),
            "enforcement_action": enforcement_action,
            "request_forwarding_allowed": request_forwarding_allowed,
            "privileged_execution_allowed": privileged_execution_allowed,
            "authenticated_developer": authenticated_developer,
        }

        if text is not None:
            event["text_sha256"] = hashlib.sha256(
                text.encode("utf-8")
            ).hexdigest()
            event["text_length"] = len(text)

        with self._lock:
            if self._path is not None:
                try:
                    self._path.parent.mkdir(parents=True, exist_ok=True)

                    with self._path.open("a", encoding="utf-8") as handle:
                        handle.write(
                            json.dumps(
                                event,
                                ensure_ascii=False,
                                sort_keys=True,
                            )
                            + "\n"
                        )
                except OSError as error:
                    event["audit_write_error"] = type(error).__name__

            self._events.append(event)
            return dict(event)

    def recent(self, limit: int | None = None) -> list[dict[str, Any]]:
        if limit is not None and (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or limit <= 0
        ):
            raise ValueError("limit must be a positive integer")

        with self._lock:
            events = [dict(event) for event in self._events]

        if limit is None:
            return events

        return events[-limit:]

    def search(
        self,
        *,
        limit: int = 50,
        event_type: str | None = None,
        decision: str | None = None,
        category: str | None = None,
        request_id: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> list[dict[str, Any]]:
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or limit <= 0
            or limit > 500
        ):
            raise ValueError("limit must be an integer from 1 to 500")

        for name, value in (
            ("event_type", event_type),
            ("decision", decision),
            ("category", category),
            ("request_id", request_id),
        ):
            if value is not None and (
                not isinstance(value, str) or not value
            ):
                raise ValueError(f"{name} must be a non-empty string")

        def parse_bound(name: str, value: str | None) -> datetime | None:
            if value is None:
                return None
            if not isinstance(value, str):
                raise ValueError(f"{name} must be an ISO timestamp")
            try:
                parsed = datetime.fromisoformat(value)
            except ValueError as error:
                raise ValueError(
                    f"{name} must be an ISO timestamp"
                ) from error
            if parsed.tzinfo is None:
                raise ValueError(
                    f"{name} must be a timezone-aware ISO timestamp"
                )
            return parsed

        since_dt = parse_bound("since", since)
        until_dt = parse_bound("until", until)
        if since_dt is not None and until_dt is not None:
            if since_dt > until_dt:
                raise ValueError("since must not be after until")

        with self._lock:
            events = [dict(event) for event in reversed(self._events)]

        matches: list[dict[str, Any]] = []
        for event in events:
            if event_type is not None and event.get("event_type") != event_type:
                continue
            if decision is not None and event.get("decision") != decision:
                continue
            if request_id is not None and event.get("request_id") != request_id:
                continue
            if category is not None and category not in (
                event.get("detected_categories") or []
            ):
                continue
            if since_dt is not None or until_dt is not None:
                raw_timestamp = event.get("timestamp")
                try:
                    timestamp = datetime.fromisoformat(raw_timestamp)
                except (TypeError, ValueError):
                    continue
                if since_dt is not None and timestamp < since_dt:
                    continue
                if until_dt is not None and timestamp > until_dt:
                    continue
            matches.append(event)
            if len(matches) >= limit:
                break

        return matches

    def stats(self) -> dict[str, Any]:
        with self._lock:
            events = list(self._events)

        by_event_type: dict[str, int] = {}
        by_decision: dict[str, int] = {}
        by_category: dict[str, int] = {}

        for event in events:
            event_type = event.get("event_type")
            if isinstance(event_type, str):
                by_event_type[event_type] = (
                    by_event_type.get(event_type, 0) + 1
                )
            decision = event.get("decision")
            if isinstance(decision, str):
                by_decision[decision] = by_decision.get(decision, 0) + 1
            for category in event.get("detected_categories") or []:
                by_category[category] = by_category.get(category, 0) + 1

        return {
            "total_events": len(events),
            "by_event_type": by_event_type,
            "by_decision": by_decision,
            "by_category": by_category,
        }

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
