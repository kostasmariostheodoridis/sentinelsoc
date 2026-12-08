import csv
import io
from datetime import UTC, date, datetime, time, timedelta
from typing import Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response
from sqlalchemy import func, select

from .auth import Actor, Db
from .db import Alert, Event, Execution, Incident, Rule

router = APIRouter()
Report = Literal["overview", "incidents", "authentication", "detection", "severity"]


def safe_cell(value):
    text = str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(
        ("\r", "\t", "\n")
    ):
        return "'" + text
    return text


@router.get("/reports")
def report(
    db: Db, user: Actor, kind: Report, start: date, end: date, csv_export: bool = False
):
    if start > end or (end - start).days > 365 or end == date.max:
        raise HTTPException(422, "Select a date range of at most 366 days")
    lower = datetime.combine(start, time.min, UTC)
    upper = datetime.combine(end + timedelta(days=1), time.min, UTC)
    if kind == "detection":
        label, metric, timestamp = (
            Rule.name,
            func.sum(Execution.created_alerts),
            Execution.created,
        )
        stmt = select(label, metric).join(Execution)
    else:
        label, timestamp = {
            "overview": (Event.category, Event.timestamp),
            "incidents": (Incident.status, Incident.created),
            "authentication": (Event.kind, Event.timestamp),
            "severity": (Alert.severity, Alert.created),
        }[kind]
        stmt = select(label, func.count())
        if kind == "authentication":
            stmt = stmt.where(Event.category == "authentication")
    result = db.execute(
        stmt.where(timestamp >= lower, timestamp < upper)
        .group_by(label)
        .order_by(label)
        .limit(500)
    ).all()
    if csv_export:
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        writer.writerow(["Group", "Count"])
        writer.writerows((safe_cell(key), count) for key, count in result)
        return Response(
            buffer.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{kind}.csv"'},
        )
    return {"items": [{"group": key, "count": count} for key, count in result]}
