from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta
from time import monotonic
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, select, text, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .auth import digest
from .db import Alert, AlertEvent, Event, Execution, Rule, utcnow
from .ingestion import Severity

BATCH_SIZE = 512
LOOKBACK = timedelta(days=7)
MAX_EVALUATIONS = 250_000
MAX_DURATION_SECONDS = 30
DETECTION_LOCK = 0x534F43444554


class DetectionBusy(Exception):
    pass


class DetectionBudgetExceeded(Exception):
    pass


Mode = Literal[
    "count", "failure_then_success", "off_hours", "distinct_accounts", "frequency"
]


class Condition(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    mode: Mode
    kind: str = Field(max_length=32)
    group_by: Literal["source", "ip", "username"] = "source"
    threshold: int = Field(default=1, ge=1, le=50)
    window_minutes: int = Field(default=15, ge=1, le=1440)
    allowed_start: int = Field(default=8, ge=0, le=23)
    allowed_end: int = Field(default=18, ge=1, le=24)

    @model_validator(mode="after")
    def validate_condition(self):
        from .ingestion import KINDS

        if self.kind not in KINDS:
            raise ValueError("Unknown event kind")
        if self.allowed_start >= self.allowed_end:
            raise ValueError("Allowed hours must form a nonempty UTC interval")
        expected = {
            "failure_then_success": "auth_failure",
            "distinct_accounts": "auth_failure",
            "off_hours": "auth_success",
        }
        if self.mode in expected and self.kind != expected[self.mode]:
            raise ValueError("Event kind is incompatible with mode")
        return self


class RuleInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    name: Annotated[str, Field(min_length=1, max_length=100)]
    description: Annotated[str, Field(min_length=1, max_length=500)]
    severity: Severity
    enabled: bool = True
    conditions: Condition


def evaluate(events: Iterable[Event], config: Condition) -> Iterator[list[Event]]:
    window = timedelta(minutes=config.window_minutes)
    groups: dict[object, deque[Event]] = defaultdict(deque)
    last_hit: dict[object, datetime] = {}
    for event in events:
        key = (
            event.source_id
            if config.group_by == "source"
            else (event.source_id, getattr(event, config.group_by))
        )
        if isinstance(key, tuple) and key[1] is None:
            continue
        if config.mode == "off_hours":
            if event.kind == config.kind and not (
                config.allowed_start <= event.timestamp.hour < config.allowed_end
            ):
                yield [event]
            continue
        recent = groups[key]
        history = window * (2 if config.mode == "frequency" else 1)
        while recent and event.timestamp - recent[0].timestamp > history:
            recent.popleft()
        if event.kind == config.kind:
            recent.append(event)
        if key in last_hit and event.timestamp - last_hit[key] <= window:
            continue
        evidence = []
        if config.mode == "failure_then_success":
            if event.kind == "auth_success" and (
                len(recent) >= config.threshold
                and recent[-1].timestamp < event.timestamp
            ):
                evidence = [*list(recent)[-config.threshold :], event]
                recent.clear()
        elif event.kind == config.kind:
            if config.mode == "distinct_accounts":
                unique = {
                    item.username: item for item in recent if item.username is not None
                }
                if len(unique) >= config.threshold:
                    evidence = list(unique.values())[-config.threshold :]
            elif config.mode == "frequency":
                recent_window = [
                    item
                    for item in recent
                    if event.timestamp - item.timestamp <= window
                ]
                baseline = len(recent) - len(recent_window)
                if len(recent_window) >= max(config.threshold, 2 * baseline):
                    evidence = recent_window[-50:]
            elif len(recent) >= config.threshold:
                evidence = list(recent)[-config.threshold :]
        if evidence:
            last_hit[key] = event.timestamp
            yield evidence


def rule_events(
    db: Session, config: Condition, start: datetime, end: datetime
) -> Iterator[Event]:
    context = timedelta(
        minutes=config.window_minutes * (2 if config.mode == "frequency" else 1)
    )
    kinds = [config.kind]
    if config.mode == "failure_then_success":
        kinds.append("auth_success")
    stmt = (
        select(Event)
        .where(
            Event.kind.in_(kinds),
            Event.timestamp >= start - context,
            Event.timestamp <= end,
        )
        .order_by(Event.timestamp, Event.id)
        .limit(BATCH_SIZE)
    )
    cursor: tuple[datetime, int] | None = None
    while True:
        page = (
            stmt
            if cursor is None
            else stmt.where(tuple_(Event.timestamp, Event.id) > cursor)
        )
        rows = db.scalars(page).all()
        yield from rows
        if len(rows) < BATCH_SIZE:
            return
        cursor = (rows[-1].timestamp, rows[-1].id)


def run(db: Session, *, lookback: timedelta = LOOKBACK) -> dict[str, int]:
    if not timedelta(minutes=15) <= lookback <= timedelta(days=7):
        raise ValueError("Detection lookback must be between 15 minutes and 7 days")
    if not db.scalar(select(func.pg_try_advisory_xact_lock(DETECTION_LOCK))):
        raise DetectionBusy()
    db.execute(text("SET LOCAL statement_timeout = '10s'"))
    db.execute(text("SET LOCAL lock_timeout = '2s'"))
    end = utcnow()
    start = end - lookback
    deadline = monotonic() + MAX_DURATION_SECONDS
    rules = db.scalars(
        select(Rule).where(Rule.enabled).order_by(Rule.id).limit(101)
    ).all()
    if len(rules) > 100:
        raise DetectionBudgetExceeded("At most 100 enabled rules can run together")
    total = 0
    evaluations = 0

    def checked(events: Iterable[Event]) -> Iterator[Event]:
        nonlocal evaluations
        for event in events:
            evaluations += 1
            if evaluations > MAX_EVALUATIONS or monotonic() >= deadline:
                raise DetectionBudgetExceeded(
                    "Run exceeded its evaluation or time budget"
                )
            yield event

    for rule in rules:
        before = evaluations
        count = 0
        config = Condition.model_validate(rule.conditions)
        for evidence in evaluate(checked(rule_events(db, config, start, end)), config):
            if evidence[-1].timestamp < start:
                continue
            key = digest(f"{rule.id}:" + ",".join(str(item.id) for item in evidence))
            alert_id = db.scalar(
                insert(Alert)
                .values(
                    fingerprint=key,
                    rule_id=rule.id,
                    title=rule.name,
                    description=rule.description,
                    severity=rule.severity,
                )
                .on_conflict_do_nothing(index_elements=[Alert.fingerprint])
                .returning(Alert.id)
            )
            if alert_id is None:
                continue
            db.execute(
                insert(AlertEvent),
                [{"alert_id": alert_id, "event_id": item.id} for item in evidence],
            )
            count += 1
        rule.last_execution = end
        rule.detection_count += count
        db.add(
            Execution(
                rule_id=rule.id, scanned=evaluations - before, created_alerts=count
            )
        )
        total += count
    return {"scanned": evaluations, "created_alerts": total, "rules": len(rules)}
