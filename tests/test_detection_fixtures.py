from datetime import UTC, datetime, timedelta

import pytest

from app.bootstrap import DEFAULT_RULES
from app.db import Event
from app.detection import Condition, evaluate

START = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def events(inputs, *, anchor=START):
    return [
        Event(
            id=i,
            kind=kind,
            source_id=1,
            username=user,
            ip=ip,
            timestamp=anchor + timedelta(seconds=seconds),
        )
        for i, (kind, seconds, user, ip) in enumerate(inputs, 1)
    ]


def burst(kind, count, *, interval=60, unique=False):
    return [
        (kind, i * interval, f"account{i}" if unique else "account1", "192.0.2.14")
        for i in range(count)
    ]


@pytest.mark.parametrize(
    ("name", "severity", "mode", "kind", "group", "threshold"), DEFAULT_RULES
)
def test_default_rules_match_synthetic_case_only(
    name, severity, mode, kind, group, threshold
):
    anchor = START
    if mode == "failure_then_success":
        positive = burst(kind, 4) + [("auth_success", 241, "account1", "192.0.2.14")]
        negative = burst(kind, 4) + [("auth_success", 241, "account2", "192.0.2.14")]
    elif mode == "off_hours":
        anchor = START.replace(hour=17, minute=59)
        positive = [(kind, 60, "account1", "192.0.2.14")]
        negative = [(kind, 59, "account1", "192.0.2.14")]
    elif mode == "distinct_accounts":
        positive = burst(kind, 4, unique=True)
        negative = burst(kind, 5)
    elif threshold == 1:
        positive = burst(kind, 1)
        negative = burst("activity", 1)
    else:
        positive = burst(kind, threshold)
        negative = burst(kind, threshold, interval=901)
    config = Condition.model_validate(
        {
            "mode": mode,
            "kind": kind,
            "group_by": group,
            "threshold": threshold,
            "window_minutes": 15,
        }
    )
    assert list(evaluate(events(positive, anchor=anchor), config)), name
    assert not list(evaluate(events(negative, anchor=anchor), config)), name


def test_frequency_distinguishes_steady_baseline():
    config = Condition(mode="frequency", kind="activity", threshold=8, window_minutes=5)
    # First window warms the evaluator with sparse traffic that never reaches threshold.
    baseline = [("activity", n * 45, "account1", "192.0.2.14") for n in range(7)]
    current = [("activity", 301 + n * 20, "account1", "192.0.2.14") for n in range(8)]
    steady = [("activity", n * 45, "account1", "192.0.2.14") for n in range(25)]
    assert list(evaluate(events(baseline + current), config))
    assert not list(evaluate(events(steady), config))
