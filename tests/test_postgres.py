import os
from datetime import timedelta

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.auth import hasher
from app.db import Alert, Event, LoginLimit, Source, User, engine, utcnow
from app.detection import Condition
from app.ingestion import persist
from app.main import app

ORIGIN = "http://localhost:18473"
PASSWORD = "synthetic credential only"


@pytest.fixture
def postgres(monkeypatch):
    url = os.getenv("TEST_DATABASE_URL")
    if not url:
        pytest.skip(
            "Set TEST_DATABASE_URL to a dedicated PostgreSQL database ending in _test"
        )
    parsed = make_url(url)
    assert parsed.get_backend_name() == "postgresql" and parsed.database
    assert parsed.database.endswith("_test")
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("AI_PROVIDER", "mock")
    engine.cache_clear()
    config = Config("alembic.ini")
    command.upgrade(config, "head")
    with Session(engine()) as db, db.begin():
        db.query(LoginLimit).delete()
        for username, role in (("test-admin", "admin"), ("test-analyst", "analyst")):
            if not db.scalar(select(User).where(User.username == username)):
                db.add(
                    User(
                        username=username,
                        role=role,
                        password_hash=hasher.hash(PASSWORD),
                    )
                )
    yield
    engine().dispose()
    engine.cache_clear()


def login(client, username):
    result = client.post(
        "/api/login",
        json={"username": username, "password": PASSWORD},
        headers={"Origin": ORIGIN},
    )
    assert result.status_code == 200, result.text
    return {"Origin": ORIGIN, "X-CSRF-Token": result.json()["csrf"]}


def test_postgres_login_authorization_revocation_and_limit(postgres):
    admin, analyst = TestClient(app), TestClient(app)
    aheader = login(admin, "test-admin")
    lheader = login(analyst, "test-analyst")
    assert analyst.get("/api/rules").status_code == 403
    assert analyst.get("/api/overview").status_code == 200
    assert analyst.post("/api/logout", headers={"Origin": ORIGIN}).status_code == 403
    analyst_id = analyst.get("/api/session").json()["id"]
    assert (
        admin.delete(f"/api/users/{analyst_id}/sessions", headers=aheader).status_code
        == 200
    )
    assert analyst.post("/api/logout", headers=lheader).status_code == 401
    for _ in range(8):
        result = analyst.post(
            "/api/login",
            json={"username": "test-analyst", "password": "no"},
            headers={"Origin": ORIGIN},
        )
        assert result.status_code == 401
    assert (
        analyst.post(
            "/api/login",
            json={"username": "test-analyst", "password": "no"},
            headers={"Origin": ORIGIN},
        ).status_code
        == 429
    )


def test_postgres_ingest_detection_incidents_and_ai(postgres, monkeypatch):
    import uuid

    client = TestClient(app)
    headers = login(client, "test-admin")
    source = client.post(
        "/api/sources",
        json={"name": "integration-" + uuid.uuid4().hex},
        headers=headers,
    ).json()["id"]
    bulk_headers = {**headers, "Content-Type": "application/octet-stream"}
    path = f"/api/import?source={source}&format=csv"
    assert (
        client.post(path, content=b"x" * 2_000_001, headers=bulk_headers).status_code
        == 413
    )
    now = utcnow()
    body = (
        "timestamp,kind,ip\n"
        + "\n".join(
            f"{(now - timedelta(seconds=i)).isoformat()},auth_failure,192.0.2.17"
            for i in range(5)
        )
        + "\ninvalid\n"
    )
    result = client.post(path, content=body.encode(), headers=bulk_headers)
    assert result.status_code == 200, result.text
    assert result.json()["inserted"] == 5 and result.json()["malformed"] == 1
    assert (
        client.post(path, content=body.encode(), headers=bulk_headers).json()[
            "duplicates"
        ]
        == 5
    )
    rule = client.post(
        "/api/rules",
        headers=headers,
        json={
            "name": f"Integration rule {source}",
            "description": "Review evidence",
            "severity": "High",
            "conditions": Condition(
                mode="count", kind="auth_failure", threshold=5
            ).model_dump(),
        },
    ).json()["id"]
    assert client.post("/api/rules/run", headers=headers).json()["created_alerts"] >= 1
    assert client.post("/api/rules/run", headers=headers).json()["created_alerts"] == 0
    with Session(engine()) as db:
        alert = db.scalar(
            select(Alert.id).where(Alert.rule_id == rule).order_by(Alert.id.desc())
        )
    assert alert is not None
    assert (
        client.patch(
            f"/api/alerts/{alert}", headers=headers, json={"status": "Acknowledged"}
        ).status_code
        == 200
    )
    inc = client.post(
        "/api/incidents",
        headers=headers,
        json={
            "title": "Synthetic investigation",
            "description": "Authorized test",
            "severity": "High",
            "alert_ids": [alert],
        },
    ).json()["id"]
    endpoint = f"/api/incidents/{inc}"
    assert (
        client.patch(endpoint, headers=headers, json={"status": "Closed"}).status_code
        == 409
    )
    for status in ("Triage", "Investigating", "Resolved", "Closed"):
        result = client.patch(
            endpoint, headers=headers, json={"status": status, "resolution": "Reviewed"}
        )
        assert result.status_code == 200, result.text
    assert client.get(endpoint).json()["events"]
    req = {"target": "incident", "id": inc}
    result = client.post("/api/assistant", headers=headers, json=req)
    assert result.json()["label"] == "Simulated AI response."
    monkeypatch.setenv("AI_PROVIDER", "openai")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert client.post("/api/assistant", headers=headers, json=req).status_code == 503


def test_postgres_import_rolls_back(postgres):
    with Session(engine()) as db:
        before = db.scalar(select(func.count(Event.id)))
        with pytest.raises(RuntimeError), db.begin_nested():
            actor = db.scalar(select(User.id).where(User.username == "test-admin"))
            source = Source(name="rollback fixture")
            db.add(source)
            db.flush()
            persist(
                db,
                source.id,
                actor,
                [
                    {
                        "timestamp": utcnow(),
                        "kind": "activity",
                        "severity": "Low",
                    }
                ],
                0,
            )
            raise RuntimeError("Force transaction rollback")
        assert db.scalar(select(func.count(Event.id))) == before


def test_scheduler_and_manual_lock_and_keyset_batches(postgres, monkeypatch):
    from app import detection
    from app.db import Rule

    monkeypatch.setattr(detection, "BATCH_SIZE", 2)
    client = TestClient(app)
    headers = login(client, "test-admin")
    from uuid import uuid4

    sample = client.post(
        "/api/rules",
        headers=headers,
        json={
            "name": "Concurrent fixture " + uuid4().hex,
            "description": "Fixture",
            "severity": "Low",
            "conditions": Condition(
                mode="count", kind="activity", threshold=50
            ).model_dump(),
        },
    )
    assert sample.status_code == 201
    with Session(engine()) as first, first.begin():
        result = detection.run(first)
        assert result["rules"] > 0
        # The request uses another database session while the first transaction holds the lock.
        rejected = client.post("/api/rules/run", headers=headers)
        assert rejected.status_code == 409
        assert rejected.json()["detail"] == "Detection is already running"
    assert client.post("/api/rules/run", headers=headers).json()["created_alerts"] == 0
    with Session(engine()) as db:
        assert db.scalar(select(func.count()).select_from(Rule)) >= 1


def test_conversation_privacy_csv_and_untrusted_fields(postgres, monkeypatch):
    import csv
    import io
    from datetime import UTC, datetime
    from uuid import uuid4

    from app.assistant import MockAIProvider
    from app.db import Rule

    admin, analyst, guest = TestClient(app), TestClient(app), TestClient(app)
    headers = login(admin, "test-admin")
    analyst_headers = login(analyst, "test-analyst")
    observed = {}
    original = MockAIProvider.analyze

    def capture(self, evidence):
        observed.update(evidence)
        return original(self, evidence)

    monkeypatch.setattr(MockAIProvider, "analyze", capture)
    assert (
        admin.post(
            "/api/sources",
            json={"name": "csrf"},
            headers={**headers, "Origin": "http://untrusted.invalid"},
        ).status_code
        == 403
    )
    assert (
        admin.post(
            "/api/sources",
            json={"name": "csrf"},
            headers={**headers, "X-CSRF-Token": "invalid"},
        ).status_code
        == 403
    )
    assert (
        analyst.post(
            "/api/sources", json={"name": "restricted"}, headers=analyst_headers
        ).status_code
        == 403
    )
    incident = admin.post(
        "/api/incidents",
        headers=headers,
        json={
            "title": "Synthetic privacy case",
            "description": "Untrusted notes do not leave this record",
            "severity": "High",
        },
    ).json()["id"]
    path = f"/api/incidents/{incident}/conversation"
    assert guest.get(path).status_code == 401
    assert (
        admin.post(
            "/api/assistant",
            headers=headers,
            json={
                "target": "incident",
                "id": incident,
                "focus": "evidence",
            },
        ).status_code
        == 200
    )
    assert list(observed) == [
        "target",
        "id",
        "severity",
        "state",
        "focus",
        "linked_alerts",
        "linked_events",
    ]
    assert admin.get(path).json()["messages"][0]["focus"] == "evidence"
    assert analyst.get(path).json()["messages"] == []
    assert analyst.get(f"/api/incidents/{incident}").status_code == 200
    assert (
        analyst.post(
            "/api/assistant",
            headers=analyst_headers,
            json={
                "target": "incident",
                "id": incident,
                "focus": "next_steps",
            },
        ).status_code
        == 200
    )
    assert analyst.get(path).json()["messages"][0]["focus"] == "next_steps"
    assert len(admin.get(path).json()["messages"]) == 1
    name = "=synthetic-" + uuid4().hex
    with Session(engine()) as db, db.begin():
        rule = Rule(
            name=name,
            description="CSV cell fixture",
            severity="Low",
            enabled=False,
            conditions=Condition(mode="count", kind="activity").model_dump(),
        )
        db.add(rule)
        db.flush()
        from app.db import Execution

        db.add(Execution(rule_id=rule.id, scanned=2, created_alerts=1))
    date = datetime.now(UTC).date().isoformat()
    result = admin.get(
        "/api/reports",
        params={
            "kind": "detection",
            "start": date,
            "end": date,
            "csv_export": "true",
        },
    )
    assert result.status_code == 200
    assert ["'" + name, "1"] in list(csv.reader(io.StringIO(result.text)))


def test_invalid_credentials_are_not_reflected(postgres):
    client = TestClient(app)
    password = "synthetic-validation-fixture-" * 8
    response = client.post(
        "/api/login",
        json={"username": "test-admin", "password": password},
        headers={"Origin": ORIGIN},
    )
    assert response.status_code == 422
    assert "synthetic-validation-fixture" not in response.text


def test_keyset_rule_links_evidence_across_pages(postgres, monkeypatch):
    from datetime import UTC, datetime, timedelta
    from uuid import uuid4

    from app import detection
    from app.db import AlertEvent, Rule

    monkeypatch.setattr(detection, "BATCH_SIZE", 2)
    owner = TestClient(app)
    headers = login(owner, "test-admin")
    source = owner.post(
        "/api/sources",
        json={"name": "Cross-page fixture " + uuid4().hex},
        headers=headers,
    ).json()["id"]
    now = datetime.now(UTC)
    with Session(engine()) as db, db.begin():
        actor = db.scalar(select(User.id).where(User.username == "test-admin"))
        for age in (timedelta(days=8), timedelta()):
            persist(
                db,
                source,
                actor,
                [
                    {
                        "timestamp": now - age,
                        "kind": "access_denied",
                        "severity": "Low",
                        "username": f"account{i}",
                    }
                    for i in range(5)
                ],
                0,
            )
        rule = Rule(
            name="Cross-page rule " + uuid4().hex,
            description="Batch fixture",
            severity="Low",
            enabled=True,
            conditions=Condition(
                mode="count", kind="access_denied", threshold=5
            ).model_dump(),
        )
        db.add(rule)
        db.flush()
        rule_id = rule.id
        detection.run(db)
    with Session(engine()) as db:
        evidence = db.execute(
            select(Event.id, Event.timestamp, Alert.id)
            .select_from(Event)
            .join(AlertEvent, AlertEvent.event_id == Event.id)
            .join(Alert, Alert.id == AlertEvent.alert_id)
            .where(Alert.rule_id == rule_id, Event.source_id == source)
        ).all()
        assert len(evidence) == 5
        assert {timestamp for _, timestamp, _ in evidence} == {now}
        assert len({alert_id for _, _, alert_id in evidence}) == 1
