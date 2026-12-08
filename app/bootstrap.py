import os
from datetime import timedelta
from random import Random
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .auth import hasher
from .db import (
    Alert,
    History,
    Incident,
    IncidentAlert,
    Rule,
    Source,
    User,
    engine,
    utcnow,
)
from .detection import Condition, run
from .ingestion import persist

DEFAULT_RULES = [
    ("Repeated authentication failures", "High", "count", "auth_failure", "ip", 5),
    (
        "Success after repeated failures",
        "Critical",
        "failure_then_success",
        "auth_failure",
        "username",
        4,
    ),
    (
        "Outside scheduled login hours",
        "Low",
        "off_hours",
        "auth_success",
        "username",
        1,
    ),
    (
        "Failures across multiple accounts",
        "High",
        "distinct_accounts",
        "auth_failure",
        "ip",
        4,
    ),
    ("Privilege activity", "Medium", "count", "privilege", "source", 1),
    ("Burst of access denials", "Medium", "count", "access_denied", "source", 5),
    ("Application error burst", "Medium", "count", "app_error", "source", 5),
    ("HTTP error burst", "Medium", "count", "http_error", "source", 5),
    ("Increase in event frequency", "Low", "frequency", "activity", "source", 8),
]


def demo(db: Session, owner: int) -> None:
    for i in range(1, 4):
        # Demo analysts require an explicit shared local password to enable sign-in.
        password = os.getenv("DEMO_ANALYST_PASSWORD")
        if password and len(password) >= 14:
            db.execute(
                insert(User)
                .values(
                    username=f"analyst{i}",
                    role="analyst",
                    password_hash=hasher.hash(password),
                )
                .on_conflict_do_nothing()
            )
    marker = db.execute(
        insert(Source)
        .values(name="Demo Identity Gateway")
        .on_conflict_do_nothing()
        .returning(Source.id)
    ).scalar_one_or_none()
    if marker is None:
        print("Demo already initialized")
        return
    sources = [marker]
    for name in ("Demo Edge Proxy", "Demo API", "Demo Auth Service", "Demo Worker"):
        source = Source(name=name)
        db.add(source)
        db.flush()
        sources.append(source.id)
    for name, severity, mode, kind, group, threshold in DEFAULT_RULES:
        config = Condition.model_validate(
            {
                "mode": mode,
                "kind": kind,
                "group_by": group,
                "threshold": threshold,
                "window_minutes": 15,
            }
        )
        db.execute(
            insert(Rule)
            .values(
                name=name,
                description=f"Review correlated evidence for {name.lower()}.",
                severity=severity,
                enabled=True,
                conditions=config.model_dump(),
                detection_count=0,
            )
            .on_conflict_do_nothing()
        )
    now = utcnow().replace(microsecond=0)
    random = Random(31)
    buckets: list[list[dict[str, Any]]] = [[] for _ in sources]

    def record(index: int, timestamp, kind: str, host: int, account: int) -> None:
        buckets[index].append(
            {
                "timestamp": timestamp,
                "kind": kind,
                "severity": "Informational",
                "ip": f"192.0.2.{host}",
                "username": f"operator{account:02}",
                "hostname": f"demo-{index}.example",
            }
        )

    for i in range(2400):
        index = i % len(sources)
        record(
            index,
            now - timedelta(minutes=random.randrange(10080), seconds=i % 60),
            "http_ok" if index == 1 else "activity",
            1 + i % 220,
            i % 30,
        )
    for batch in range(10):
        anchor = now - timedelta(hours=5 * batch + 1)
        for step in range(6):
            record(
                0,
                anchor + timedelta(seconds=step * 30),
                "auth_failure",
                200 + batch,
                batch,
            )
            record(1, anchor + timedelta(seconds=step * 75), "http_error", 201, batch)
            record(2, anchor + timedelta(seconds=step * 90), "app_error", 202, batch)
        record(0, anchor + timedelta(minutes=4), "auth_success", 200 + batch, batch)
        record(3, anchor, "privilege", 205, batch)
    for source_id, rows in zip(sources, buckets, strict=True):
        result = persist(db, source_id, owner, rows, 0)
        print(f"Source {source_id}: {result.summary}")
    print(f"Detection: {run(db)}")
    recent_alerts = db.scalars(select(Alert).order_by(Alert.id.desc()).limit(10)).all()
    for i, alert in enumerate(recent_alerts):
        done = i % 3 == 0
        incident = Incident(
            title=f"{alert.title} review",
            description="Synthetic investigation exercise.",
            severity=alert.severity,
            assigned_to=owner,
            status="Resolved" if done else "Investigating",
            created=now - timedelta(hours=8),
            resolved=now if done else None,
            resolution="Synthetic activity verified." if done else "",
            defensive_actions="Review identity telemetry and confirm the audit trail.",
        )
        db.add(incident)
        db.flush()
        db.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id))
        db.add(
            History(
                incident_id=incident.id,
                user_id=owner,
                status=incident.status,
                note="Collected evidence from the simulated log source.",
            )
        )


def main() -> None:
    import sys

    with Session(engine()) as db, db.begin():
        owner = db.scalar(select(User.id).where(User.username == "admin"))
        if owner is None:
            password = os.getenv("ADMIN_PASSWORD", "")
            if len(password) < 14:
                raise SystemExit("Set ADMIN_PASSWORD to at least 14 characters.")
            db.execute(
                insert(User)
                .values(
                    username="admin", role="admin", password_hash=hasher.hash(password)
                )
                .on_conflict_do_nothing()
            )
            owner = db.scalar(select(User.id).where(User.username == "admin"))
        assert owner is not None
        if "--demo" in sys.argv:
            demo(db, owner)


if __name__ == "__main__":
    main()
