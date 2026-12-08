import csv
import io
import json
import re
from collections import Counter
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .auth import digest
from .db import Event, Import, utcnow

BYTE_LIMIT = 2_000_000
RECORD_LIMIT = 5_000
Format = Literal["jsonl", "csv", "auth", "access"]
Severity = Literal["Informational", "Low", "Medium", "High", "Critical"]
KINDS = {
    "auth_failure": "authentication",
    "auth_success": "authentication",
    "privilege": "authorization",
    "access_denied": "authorization",
    "app_error": "application",
    "http_error": "web",
    "http_ok": "web",
    "activity": "application",
}


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timestamp: datetime
    kind: Literal[
        "auth_failure",
        "auth_success",
        "privilege",
        "access_denied",
        "app_error",
        "http_error",
        "http_ok",
        "activity",
    ]
    severity: Severity = "Informational"
    ip: str | None = Field(default=None, max_length=45)
    username: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9._@-]{1,64}$")
    hostname: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9.-]{1,128}$")


AUTH = re.compile(
    r"(?P<timestamp>\S+) (?P<hostname>[\w.-]+) sshd(?:\[\d+\])?: "
    r"(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(?P<username>[\w.@-]+) from (?P<ip>[a-fA-F0-9:.]+) port \d+(?: ssh2)?"
)
ACCESS = re.compile(
    r'(?P<ip>[\da-fA-F.:]+) \S+ \S+ \[(?P<date>[^\]]+)\] "[^"]*" (?P<code>\d{3}) .*'
)
MONTHS = {
    month: i
    for i, month in enumerate(
        (
            "Jan",
            "Feb",
            "Mar",
            "Apr",
            "May",
            "Jun",
            "Jul",
            "Aug",
            "Sep",
            "Oct",
            "Nov",
            "Dec",
        ),
        1,
    )
}
ACCESS_DATE = re.compile(
    r"(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})"
)
LEGACY_AUTH_DATE = re.compile(r"([A-Za-z]{3}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) (.*)")


def parse_line(line: str, kind: Format, now: datetime) -> Record:
    if kind == "jsonl":
        raw = json.loads(line)
        if not isinstance(raw, dict):
            raise ValueError("Expected object")
        raw.pop("message", None)
        raw.pop("metadata", None)
        return Record.model_validate(raw)
    if kind == "auth":
        legacy = LEGACY_AUTH_DATE.fullmatch(line)
        if legacy:
            month, day, time, rest = legacy.groups()
            date = datetime.fromisoformat(
                f"{now.year}-{MONTHS[month]:02}-{int(day):02}T{time}+00:00"
            )
            if date > now + timedelta(hours=1):
                date = date.replace(year=date.year - 1)
            line = f"{date.isoformat()} {rest}"
        match = AUTH.fullmatch(line)
        if match:
            fields = match.groupdict()
            result = fields.pop("result")
            return Record.model_validate(
                {
                    **fields,
                    "kind": "auth_success" if result == "Accepted" else "auth_failure",
                }
            )
    if kind == "access":
        access = ACCESS.fullmatch(line)
        if access:
            date_parts = ACCESS_DATE.fullmatch(access["date"])
            if date_parts:
                day, month, year, time, offset = date_parts.groups()
                return Record.model_validate(
                    {
                        "timestamp": f"{year}-{MONTHS[month]:02}-{day}T{time}{offset}",
                        "ip": access["ip"],
                        "kind": "http_error"
                        if int(access["code"]) >= 400
                        else "http_ok",
                    }
                )
    raise ValueError("Unrecognized record")


def parse(content: bytes, kind: Format) -> tuple[list[dict], int]:
    if len(content) > BYTE_LIMIT:
        raise ValueError("File exceeds size limit")
    lines = content.decode("utf-8-sig").splitlines()
    if len(lines) > RECORD_LIMIT + (kind == "csv"):
        raise ValueError("File exceeds record limit")
    header: list[str] = []
    if kind == "csv":
        if not lines:
            raise ValueError("Missing CSV header")
        header = next(csv.reader([lines.pop(0)], strict=True))
        if (
            len(header) != len(set(header))
            or not {"timestamp", "kind"} <= set(header)
            or not set(header) <= {*Record.model_fields, "message"}
        ):
            raise ValueError("Invalid CSV header")
    rows = []
    rejected = 0
    now = utcnow()
    for line in lines:
        if not line.strip():
            continue
        try:
            if len(line) > 8_192:
                raise ValueError("Record too long")
            if kind == "csv":
                cells = next(csv.reader(io.StringIO(line), strict=True))
                raw = {
                    k: v
                    for k, v in zip(header, cells, strict=True)
                    if v and k != "message"
                }
                record = Record.model_validate(raw)
            else:
                record = parse_line(line, kind, now)
            if record.timestamp.utcoffset() is None:
                raise ValueError("Timestamp must include an offset")
            record.timestamp = record.timestamp.astimezone(UTC)
            if record.timestamp.year < 1970 or record.timestamp > now + timedelta(
                days=1
            ):
                raise ValueError("Timestamp out of range")
            record.ip = str(ip_address(record.ip)) if record.ip else None
            rows.append(record.model_dump())
        except (
            ValidationError,
            ValueError,
            csv.Error,
            KeyError,
            RecursionError,
            OverflowError,
        ):
            rejected += 1
    return rows, rejected


def persist(
    db: Session, source: int, actor: int, rows: list[dict], malformed: int
) -> Import:
    log = Import(source_id=source, user_id=actor, summary={})
    db.add(log)
    db.flush()
    counts: Counter[str] = Counter()
    for start in range(0, len(rows), 500):
        batch = rows[start : start + 500]
        statement = (
            insert(Event)
            .values(
                [
                    {
                        **row,
                        "import_id": log.id,
                        "source_id": source,
                        "category": KINDS[row["kind"]],
                        "message": row["kind"].replace("_", " ").capitalize(),
                        "fingerprint": digest(
                            json.dumps([source, row], sort_keys=True, default=str)
                        ),
                    }
                    for row in batch
                ]
            )
            .on_conflict_do_nothing(index_elements=["fingerprint"])
            .returning(Event.id)
        )
        inserted = len(db.scalars(statement).all())
        counts.update(inserted=inserted, duplicates=len(batch) - inserted)
    log.summary = {
        "inserted": counts["inserted"],
        "duplicates": counts["duplicates"],
        "malformed": malformed,
    }
    return log
