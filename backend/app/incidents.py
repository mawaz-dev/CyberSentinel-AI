"""Evidence-backed, analyst-reviewed incidents; no automated remediation."""
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator
import psycopg

from app import storage
from app.auth import require_analyst, require_reader
from app.threat_report import FAILURE_THRESHOLD, MAX_EVENTS, MAX_EVIDENCE, RULE_ID

Status = Literal["open", "investigating", "resolved", "dismissed"]
Reason = Literal["triage_started", "confirmed_reviewed", "benign", "insufficient_evidence"]
MAX_ID = 2**63 - 1
router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])


class IncidentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor: str = Field(min_length=1, max_length=128)
    bucket_start: AwareDatetime

    @field_validator("actor")
    @classmethod
    def no_null(cls, actor):
        if "\x00" in actor:
            raise ValueError("Invalid actor")
        return actor

    @field_validator("bucket_start")
    @classmethod
    def complete_bucket(cls, timestamp):
        try:
            start = timestamp.astimezone(timezone.utc)
            end = start + timedelta(minutes=15)
        except (OverflowError, ValueError):
            raise ValueError("Invalid bucket") from None
        if start.minute % 15 or start.second or start.microsecond:
            raise ValueError("Use a UTC quarter-hour boundary")
        if end > datetime.now(timezone.utc):
            raise ValueError("Bucket must be complete")
        return start


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1, le=3, strict=True)
    status: Status
    reason: Reason


class Incident(BaseModel):
    id: int
    rule: Literal["failed-login-burst-v1"]
    actor: str
    bucket_start: datetime
    failed_logins: int
    evidence_event_ids: list[int]
    status: Status
    version: int
    created_at: datetime
    updated_at: datetime


class IncidentPage(BaseModel):
    incidents: list[Incident]
    next_before_id: int | None


class ReviewEntry(BaseModel):
    principal: str
    operation: Literal["create", "transition"]
    from_status: Status | None
    to_status: Status
    version: int
    reason: Reason | None
    recorded_at: datetime


class IncidentNotFound(Exception):
    pass


class NotCandidate(Exception):
    pass


class Conflict(Exception):
    pass


def allowed_transition(current: str, target: str, reason: str) -> bool:
    return (
        (current, target, reason) in {
            ("open", "investigating", "triage_started"),
            ("investigating", "resolved", "confirmed_reviewed"),
        }
        or (current in {"open", "investigating"} and target == "dismissed"
            and reason in {"benign", "insufficient_evidence"})
    )


def audit(conn, principal, operation, incident_id=None, *, old=None, new=None,
          version=None, reason=None):
    conn.execute(
        """INSERT INTO incident_audit
           (principal, operation, incident_id, from_status, to_status, version, reason)
           VALUES (%s,%s,%s,%s,%s,%s,%s)""",
        (principal, operation, incident_id, old, new, version, reason),
    )


def register(request: IncidentRequest, principal: str) -> tuple[dict, bool]:
    """Recheck real stored evidence; freeze the first qualifying snapshot."""
    key = (RULE_ID, request.actor, request.bucket_start)
    with storage.connection() as conn:
        conn.execute("SET LOCAL statement_timeout = '5s'")
        row = conn.execute(
            "SELECT * FROM incidents WHERE rule=%s AND actor=%s AND bucket_start=%s",
            key,
        ).fetchone()
        if row:
            audit(conn, principal, "read", row["id"])
            return row, False
        evidence = conn.execute(
            """SELECT id FROM security_events
               WHERE actor=%s AND created_at >= %s AND created_at < %s
                 AND action='login' AND outcome='failure' LIMIT %s""",
            (request.actor, request.bucket_start,
             request.bucket_start + timedelta(minutes=15), MAX_EVENTS + 1),
        ).fetchall()
        if len(evidence) > MAX_EVENTS:
            raise storage.ReportTooLarge()
        if len(evidence) < FAILURE_THRESHOLD:
            raise NotCandidate()
        ids = sorted(event["id"] for event in evidence)[:MAX_EVIDENCE]
        row = conn.execute(
            """INSERT INTO incidents (rule, actor, bucket_start, failed_logins, evidence_event_ids)
               VALUES (%s,%s,%s,%s,%s)
               ON CONFLICT (rule, actor, bucket_start) DO NOTHING RETURNING *""",
            (*key, len(evidence), ids),
        ).fetchone()
        if row:
            audit(conn, principal, "create", row["id"], new="open", version=1)
            return row, True
        # Concurrent registration won. Read committed sees the committed winner.
        row = conn.execute(
            "SELECT * FROM incidents WHERE rule=%s AND actor=%s AND bucket_start=%s", key,
        ).fetchone()
        if not row:
            raise Conflict()
        audit(conn, principal, "read", row["id"])
        return row, False


def fetch_incident(conn, incident_id: int, *, lock=False):
    query = "SELECT * FROM incidents WHERE id=%s"
    if lock:
        query += " FOR UPDATE"
    row = conn.execute(query, (incident_id,)).fetchone()
    if row is None:
        raise IncidentNotFound()
    return row


def review(incident_id: int, request: ReviewRequest, principal: str) -> dict:
    with storage.connection() as conn:
        conn.execute("SET LOCAL statement_timeout = '5s'")
        current = fetch_incident(conn, incident_id, lock=True)
        if (current["version"] != request.expected_version
                or not allowed_transition(current["status"], request.status, request.reason)):
            raise Conflict()
        row = conn.execute(
            """UPDATE incidents SET status=%s, version=version+1, updated_at=clock_timestamp()
               WHERE id=%s RETURNING *""",
            (request.status, incident_id),
        ).fetchone()
        audit(conn, principal, "transition", incident_id, old=current["status"],
              new=row["status"], version=row["version"], reason=request.reason)
        return row


def get_incident(incident_id: int, principal: str) -> dict:
    with storage.connection() as conn:
        conn.execute("SET LOCAL statement_timeout = '5s'")
        row = fetch_incident(conn, incident_id)
        audit(conn, principal, "read", incident_id)
        return row


def page_incidents(status: Status | None, before_id: int | None, limit: int, principal: str):
    with storage.connection() as conn:
        conn.execute("SET LOCAL statement_timeout = '5s'")
        sql = "SELECT * FROM incidents WHERE TRUE"
        params = []
        if status is not None:
            sql += " AND status=%s"
            params.append(status)
        if before_id is not None:
            sql += " AND id<%s"
            params.append(before_id)
        rows = conn.execute(sql + " ORDER BY id DESC LIMIT %s", (*params, limit+1)).fetchall()
        audit(conn, principal, "list")
        return {"incidents": rows[:limit],
                "next_before_id": rows[limit-1]["id"] if len(rows) > limit else None}


def get_history(incident_id: int, principal: str):
    with storage.connection() as conn:
        conn.execute("SET LOCAL statement_timeout = '5s'")
        fetch_incident(conn, incident_id)
        rows = conn.execute(
            """SELECT principal, operation, from_status, to_status, version, reason, recorded_at
               FROM incident_audit WHERE incident_id=%s AND operation IN ('create','transition')
               ORDER BY id LIMIT 3""",
            (incident_id,),
        ).fetchall()
        audit(conn, principal, "history", incident_id)
        return rows


def call_storage(operation, *args):
    try:
        return operation(*args)
    except IncidentNotFound:
        raise HTTPException(404, "Incident not found") from None
    except NotCandidate:
        raise HTTPException(422, "Stored evidence does not meet the rule threshold") from None
    except Conflict:
        raise HTTPException(409, "Incident changed or transition is not allowed") from None
    except storage.ReportTooLarge:
        raise HTTPException(413, "Incident evidence exceeds the event budget") from None
    except (storage.StorageDisabled, psycopg.Error):
        raise HTTPException(503, "Incident storage unavailable") from None


@router.post("", response_model=Incident, status_code=201,
             responses={200: {"model": Incident, "description": "Existing incident"}})
def create(request: IncidentRequest, response: Response, principal: str = Depends(require_analyst)):
    row, created = call_storage(register, request, principal)
    response.status_code = 201 if created else 200
    response.headers["Cache-Control"] = "no-store"
    return row


@router.get("", response_model=IncidentPage)
def list_incidents(response: Response, status: Status | None = None,
                   before_id: int | None = Query(None, ge=1, le=MAX_ID),
                   limit: int = Query(50, ge=1, le=100),
                   principal: str = Depends(require_reader)):
    response.headers["Cache-Control"] = "no-store"
    return call_storage(page_incidents, status, before_id, limit, principal)


@router.get("/{incident_id}", response_model=Incident)
def get(response: Response, incident_id: int = Path(ge=1, le=MAX_ID),
        principal: str = Depends(require_reader)):
    response.headers["Cache-Control"] = "no-store"
    return call_storage(get_incident, incident_id, principal)


@router.patch("/{incident_id}/status", response_model=Incident)
def transition(request: ReviewRequest, response: Response, incident_id: int = Path(ge=1, le=MAX_ID),
               principal: str = Depends(require_analyst)):
    response.headers["Cache-Control"] = "no-store"
    return call_storage(review, incident_id, request, principal)


@router.get("/{incident_id}/history", response_model=list[ReviewEntry])
def history(response: Response, incident_id: int = Path(ge=1, le=MAX_ID),
            principal: str = Depends(require_reader)):
    response.headers["Cache-Control"] = "no-store"
    return call_storage(get_history, incident_id, principal)
