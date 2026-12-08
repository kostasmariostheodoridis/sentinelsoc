from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select

from .auth import Actor, Db, audit
from .db import Alert, AlertEvent, Event, History, Incident, IncidentAlert, User, utcnow
from .ingestion import Severity

router = APIRouter()

ALERT_FLOW = {
    "New": ["Acknowledged", "False Positive"],
    "Acknowledged": ["Investigating", "Resolved", "False Positive"],
    "Investigating": ["Resolved", "False Positive"],
    "Resolved": [],
    "False Positive": [],
}
INCIDENT_FLOW = {
    "Open": ["Triage"],
    "Triage": ["Investigating"],
    "Investigating": ["Containment Planning", "Remediation Planning", "Resolved"],
    "Containment Planning": ["Remediation Planning", "Resolved"],
    "Remediation Planning": ["Resolved"],
    "Resolved": ["Closed"],
    "Closed": [],
}


def fields(row, *names):
    return {name: getattr(row, name) for name in names}


def alert_data(row):
    return fields(
        row,
        "id",
        "title",
        "description",
        "severity",
        "status",
        "created",
        "rule_id",
        "assigned_to",
        "acknowledged",
        "resolved",
    )


def incident_data(row):
    return fields(
        row,
        "id",
        "title",
        "description",
        "severity",
        "status",
        "created",
        "assigned_to",
        "defensive_actions",
        "resolution",
        "hypotheses",
        "resolved",
    )


def event_data(row):
    return fields(
        row,
        "id",
        "timestamp",
        "source_id",
        "category",
        "kind",
        "severity",
        "ip",
        "username",
        "hostname",
        "message",
        "ingested",
    )


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Update(Strict):
    status: str | None = Field(default=None, max_length=24)
    assigned_to: int | None = Field(default=None, gt=0)
    note: str = Field(default="", max_length=1500)


class IncidentUpdate(Update):
    defensive_actions: str | None = Field(default=None, max_length=3000)
    resolution: str | None = Field(default=None, max_length=3000)
    hypotheses: str | None = Field(default=None, max_length=3000)


class NewIncident(Strict):
    title: str = Field(min_length=1, max_length=100)
    description: str = Field(min_length=1, max_length=3000)
    severity: Severity
    alert_ids: list[int] = Field(default_factory=list, max_length=50)


def get_record(db, model, item_id, *, locked=False):
    row = db.get(model, item_id, with_for_update=locked)
    if row is None:
        raise HTTPException(404, "Record not found")
    return row


def listing(db, model, encode, q, severity, status, page, order):
    stmt = select(model)
    if q:
        stmt = stmt.where(
            or_(
                model.title.icontains(q, autoescape=True),
                model.description.icontains(q, autoescape=True),
            )
        )
    if severity:
        stmt = stmt.where(model.severity == severity)
    if status:
        stmt = stmt.where(model.status == status)
    sort = model.created.asc() if order == "oldest" else model.created.desc()
    rows = db.scalars(
        stmt.order_by(sort, model.id.desc()).offset((page - 1) * 25).limit(26)
    ).all()
    return {"items": [encode(row) for row in rows[:25]], "has_next": len(rows) > 25}


@router.get("/alerts")
def list_alerts(
    db: Db,
    user: Actor,
    q: str = Query("", max_length=100),
    severity: Severity | None = None,
    status: str = Query("", max_length=24),
    page: int = Query(1, ge=1, le=10000),
    order: Literal["newest", "oldest"] = "newest",
):
    return listing(db, Alert, alert_data, q, severity, status, page, order)


@router.get("/incidents")
def list_incidents(
    db: Db,
    user: Actor,
    q: str = Query("", max_length=100),
    severity: Severity | None = None,
    status: str = Query("", max_length=24),
    page: int = Query(1, ge=1, le=10000),
    order: Literal["newest", "oldest"] = "newest",
):
    return listing(db, Incident, incident_data, q, severity, status, page, order)


def details(db, row, relation, evidence, flow):
    history = db.scalars(
        select(History).where(relation == row.id).order_by(History.id.desc()).limit(100)
    )
    return {
        "history": [
            fields(item, "id", "user_id", "created", "status", "note")
            for item in history
        ],
        "events": [
            event_data(item)
            for item in db.scalars(
                evidence.distinct()
                .order_by(Event.timestamp.desc(), Event.id.desc())
                .limit(100)
            )
        ],
        "transitions": flow[row.status],
    }


@router.get("/alerts/{item_id}")
def alert_detail(item_id: int, db: Db, user: Actor):
    row = get_record(db, Alert, item_id)
    evidence = select(Event).join(AlertEvent).where(AlertEvent.alert_id == item_id)
    return {
        **alert_data(row),
        **details(db, row, History.alert_id, evidence, ALERT_FLOW),
    }


@router.get("/incidents/{item_id}")
def incident_detail(item_id: int, db: Db, user: Actor):
    row = get_record(db, Incident, item_id)
    evidence = (
        select(Event)
        .join(AlertEvent)
        .join(IncidentAlert, IncidentAlert.alert_id == AlertEvent.alert_id)
        .where(IncidentAlert.incident_id == item_id)
    )
    alerts = db.scalars(
        select(Alert)
        .join(IncidentAlert)
        .where(IncidentAlert.incident_id == item_id)
        .order_by(Alert.id)
    ).all()
    return {
        **incident_data(row),
        "alert_ids": [alert.id for alert in alerts],
        "alerts": [alert_data(alert) for alert in alerts],
        **details(db, row, History.incident_id, evidence, INCIDENT_FLOW),
    }


@router.post("/incidents", status_code=201)
def create_incident(data: NewIncident, db: Db, user: Actor):
    ids = set(data.alert_ids)
    found = set(db.scalars(select(Alert.id).where(Alert.id.in_(ids))))
    if ids != found:
        raise HTTPException(422, "Unknown alert")
    row = Incident(
        title=data.title,
        description=data.description,
        severity=data.severity,
        assigned_to=user.id,
    )
    db.add(row)
    db.flush()
    db.add_all(IncidentAlert(incident_id=row.id, alert_id=i) for i in sorted(ids))
    db.add(
        History(
            incident_id=row.id,
            user_id=user.id,
            status=row.status,
            note="Incident opened",
        )
    )
    audit(db, user.id, "incident_created", str(row.id))
    return incident_data(row)


def apply_update(db, row, data, user_id, flow, parent):
    if data.status is not None and data.status != row.status:
        if data.status not in flow[row.status]:
            raise HTTPException(409, "Invalid status transition")
        row.status = data.status
        if data.status == "Acknowledged" and row.acknowledged is None:
            row.acknowledged = utcnow()
        if data.status == "Resolved":
            row.resolved = utcnow()
    if "assigned_to" in data.model_fields_set:
        if data.assigned_to is not None:
            get_record(db, User, data.assigned_to)
        row.assigned_to = data.assigned_to
    db.add(
        History(
            **{parent + "_id": row.id},
            user_id=user_id,
            status=row.status,
            note=data.note,
        )
    )
    audit(db, user_id, parent + "_updated", str(row.id))


@router.patch("/alerts/{item_id}")
def update_alert(item_id: int, data: Update, db: Db, user: Actor):
    row = get_record(db, Alert, item_id, locked=True)
    apply_update(db, row, data, user.id, ALERT_FLOW, "alert")
    return alert_data(row)


@router.patch("/incidents/{item_id}")
def update_incident(item_id: int, data: IncidentUpdate, db: Db, user: Actor):
    row = get_record(db, Incident, item_id, locked=True)
    if data.hypotheses is not None:
        row.hypotheses = data.hypotheses
    if data.resolution is not None:
        row.resolution = data.resolution
    if data.defensive_actions is not None:
        row.defensive_actions = data.defensive_actions
    if data.status == "Resolved" and not row.resolution:
        raise HTTPException(422, "Enter a resolution summary before resolving")
    apply_update(db, row, data, user.id, INCIDENT_FLOW, "incident")
    return incident_data(row)
