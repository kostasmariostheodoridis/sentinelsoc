import csv
import os
from datetime import timedelta
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Body, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import Field
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError

from . import assistant, auth, reports, workflows
from .auth import Actor, Admin, Db, audit, hasher
from .db import (
    Alert,
    Audit,
    Event,
    Execution,
    Import,
    Incident,
    LoginSession,
    Rule,
    Source,
    User,
    utcnow,
)
from .detection import DetectionBudgetExceeded, DetectionBusy, RuleInput, run
from .ingestion import BYTE_LIMIT, Format, Severity, parse, persist
from .workflows import Strict, alert_data, event_data, fields, get_record, incident_data

app = FastAPI(
    title="SentinelSOC",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
api = APIRouter(prefix="/api")
api.include_router(auth.router)
api.include_router(workflows.router)
api.include_router(assistant.router)
api.include_router(reports.router)


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return
        limit = BYTE_LIMIT if scope["path"] == "/api/import" else 32_768
        data = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(data) + len(chunk) > limit:
                await Response(
                    '{"detail":"Request exceeds size limit"}',
                    413,
                    media_type="application/json",
                )(scope, receive, send)
                return
            data.extend(chunk)
            if not message.get("more_body"):
                break

        async def replay():
            return {"type": "http.request", "body": bytes(data), "more_body": False}

        await self.app(scope, replay, send)


app.add_middleware(BodyLimit)


@app.middleware("http")
async def headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    if os.getenv("SERVE_WEB") == "1":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
            "base-uri 'none'; object-src 'none'; form-action 'self'"
        )
    return response


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError):
    # FastAPI's default validation response includes the submitted input.
    return JSONResponse({"detail": "Invalid request fields or values"}, status_code=422)


@app.exception_handler(IntegrityError)
async def conflict(request: Request, exc: IntegrityError):
    return Response(
        '{"detail":"Conflicting record"}', 409, media_type="application/json"
    )


@api.get("/health")
def health(db: Db):
    db.execute(select(1))
    return {"status": "ok"}


@api.get("/sources")
def sources(db: Db, user: Actor):
    return [
        fields(row, "id", "name")
        for row in db.scalars(select(Source).order_by(Source.name))
    ]


class NewSource(Strict):
    name: str = Field(min_length=1, max_length=100)


@api.post("/sources", status_code=201)
def create_source(data: NewSource, db: Db, user: Admin):
    row = Source(name=data.name)
    db.add(row)
    db.flush()
    audit(db, user.id, "source_created", str(row.id))
    return fields(row, "id", "name")


@api.get("/imports")
def imports(db: Db, user: Actor):
    return [
        fields(row, "id", "source_id", "created", "summary")
        for row in db.scalars(select(Import).order_by(Import.id.desc()).limit(50))
    ]


@api.post("/import")
def ingest(
    db: Db,
    user: Admin,
    source: int,
    format: Format,
    content: bytes = Body(media_type="application/octet-stream"),
):
    get_record(db, Source, source)
    try:
        rows, malformed = parse(content, format)
    except (ValueError, csv.Error):
        raise HTTPException(422, "Invalid import format, encoding or size") from None
    record = persist(db, source, user.id, rows, malformed)
    audit(db, user.id, "logs_imported", str(record.id))
    return {"id": record.id, **record.summary}


@api.get("/events")
def events(
    db: Db,
    user: Actor,
    page: int = Query(1, ge=1, le=10000),
    q: str = Query("", max_length=100),
    category: str = Query("", max_length=24),
    severity: Severity | None = None,
    source: int | None = None,
):
    stmt = select(Event)
    if category:
        stmt = stmt.where(Event.category == category)
    if severity:
        stmt = stmt.where(Event.severity == severity)
    if source:
        stmt = stmt.where(Event.source_id == source)
    if q:
        stmt = stmt.where(
            or_(
                *(
                    col.icontains(q, autoescape=True)
                    for col in (Event.message, Event.username, Event.ip, Event.hostname)
                )
            )
        )
    rows = db.scalars(
        stmt.order_by(Event.timestamp.desc(), Event.id.desc())
        .offset((page - 1) * 25)
        .limit(26)
    ).all()
    return {"items": [event_data(row) for row in rows[:25]], "has_next": len(rows) > 25}


@api.get("/rules")
def rules(db: Db, user: Admin):
    return [
        fields(
            row,
            "id",
            "name",
            "description",
            "severity",
            "enabled",
            "conditions",
            "last_execution",
            "detection_count",
        )
        for row in db.scalars(select(Rule).order_by(Rule.id))
    ]


@api.get("/executions")
def executions(db: Db, user: Admin):
    return [
        fields(row, "id", "rule_id", "created", "scanned", "created_alerts")
        for row in db.scalars(select(Execution).order_by(Execution.id.desc()).limit(30))
    ]


@api.post("/rules", status_code=201)
def create_rule(data: RuleInput, db: Db, user: Admin):
    row = Rule(**data.model_dump())
    db.add(row)
    db.flush()
    audit(db, user.id, "rule_created", str(row.id))
    return {"id": row.id}


@api.put("/rules/{item_id}")
def edit_rule(item_id: int, data: RuleInput, db: Db, user: Admin):
    row = get_record(db, Rule, item_id, locked=True)
    for name, value in data.model_dump().items():
        setattr(row, name, value)
    audit(db, user.id, "rule_updated", str(item_id))
    return {"id": item_id}


@api.post("/rules/run")
def execute(db: Db, user: Admin):
    try:
        result = run(db)
    except DetectionBusy:
        raise HTTPException(409, "Detection is already running") from None
    except DetectionBudgetExceeded as exc:
        raise HTTPException(422, str(exc)) from None
    audit(db, user.id, "rules_executed", "detection")
    return result


@api.get("/users")
def users(db: Db, user: Actor):
    return [
        fields(row, "id", "username", "role")
        for row in db.scalars(select(User).order_by(User.username).limit(200))
    ]


class NewUser(auth.Login):
    password: str = Field(min_length=14, max_length=128)
    role: Literal["admin", "analyst"]


@api.post("/users", status_code=201)
def add_user(data: NewUser, db: Db, user: Admin):
    row = User(
        username=data.username.lower(),
        role=data.role,
        password_hash=hasher.hash(data.password),
    )
    db.add(row)
    db.flush()
    audit(db, user.id, "user_created", str(row.id))
    return fields(row, "id", "username", "role")


@api.delete("/users/{item_id}/sessions")
def revoke(item_id: int, db: Db, user: Admin):
    get_record(db, User, item_id)
    db.execute(delete(LoginSession).where(LoginSession.user_id == item_id))
    audit(db, user.id, "sessions_revoked", str(item_id))
    return {"revoked": True}


@api.get("/audit")
def audit_log(db: Db, user: Admin, page: int = Query(1, ge=1, le=10000)):
    rows = db.scalars(
        select(Audit).order_by(Audit.id.desc()).offset((page - 1) * 25).limit(26)
    ).all()
    return {
        "items": [
            fields(row, "id", "created", "user_id", "action", "target")
            for row in rows[:25]
        ],
        "has_next": len(rows) > 25,
    }


@api.get("/overview")
def overview(db: Db, user: Actor):
    now = utcnow()
    active_alerts = Alert.status.in_(("New", "Acknowledged", "Investigating"))
    resolved_incidents = Incident.status.in_(("Resolved", "Closed"))

    def count(model, *where):
        return db.scalar(select(func.count()).select_from(model).where(*where))

    def breakdown(model, col, *where):
        return [
            {"name": name, "value": value}
            for name, value in db.execute(
                select(col, func.count())
                .select_from(model)
                .where(*where)
                .group_by(col)
                .order_by(col)
            )
        ]

    def mean(start, end):
        return db.scalar(
            select(func.avg(func.extract("epoch", end - start))).where(end.is_not(None))
        )

    day = func.date_trunc("day", Event.timestamp, "UTC")
    trend = breakdown(Event, day, Event.timestamp >= now - timedelta(days=6, hours=23))
    source_counts = db.execute(
        select(Source.name, func.count(Event.id))
        .outerjoin(Event)
        .group_by(Source.id)
        .order_by(func.count(Event.id).desc())
        .limit(8)
    )
    return {
        "metrics": {
            "Total security events": count(Event),
            "Events in last 24h": count(
                Event,
                Event.timestamp >= now - timedelta(hours=24),
                Event.timestamp <= now,
            ),
            "Open alerts": count(Alert, active_alerts),
            "Critical alerts": count(
                Alert, active_alerts, Alert.severity == "Critical"
            ),
            "Active incidents": count(Incident, ~resolved_incidents),
            "Resolved incidents": count(Incident, resolved_incidents),
            "Failed authentications": count(Event, Event.kind == "auth_failure"),
            "Monitored log sources": count(Source),
            "Mean acknowledgment (s)": mean(Alert.created, Alert.acknowledged),
            "Mean resolution (s)": mean(Incident.created, Incident.resolved),
        },
        "charts": {
            "Events over time": trend,
            "Alerts by severity": breakdown(Alert, Alert.severity),
            "Events by category": breakdown(Event, Event.category),
            "Incident status": breakdown(Incident, Incident.status),
            "Authentication outcomes": breakdown(
                Event, Event.kind, Event.category == "authentication"
            ),
            "Most active log sources": [
                {"name": name, "value": value} for name, value in source_counts
            ],
            "Detection activity": [
                {"name": name, "value": value}
                for name, value in db.execute(
                    select(Rule.name, Rule.detection_count)
                    .order_by(Rule.detection_count.desc())
                    .limit(9)
                )
            ],
        },
        "alerts": [
            alert_data(row)
            for row in db.scalars(
                select(Alert).order_by(Alert.created.desc(), Alert.id.desc()).limit(5)
            )
        ],
        "incidents": [
            incident_data(row)
            for row in db.scalars(
                select(Incident)
                .where(~resolved_incidents)
                .order_by(Incident.id.desc())
                .limit(5)
            )
        ],
        "activity": [
            fields(row, "id", "created", "status")
            for row in db.scalars(
                select(workflows.History).order_by(workflows.History.id.desc()).limit(8)
            )
        ],
    }


app.include_router(api)
if os.getenv("SERVE_WEB") == "1":
    app.mount("/", StaticFiles(directory=Path("web/dist"), html=True), name="frontend")
