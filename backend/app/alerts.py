"""Local, persistent review notifications from closed UTC login-failure buckets."""
import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
import sys
import time
from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from pydantic import BaseModel

from app import storage
from app.auth import require_reader, require_analyst
from app.threat_report import FAILURE_THRESHOLD, MAX_EVENTS, MAX_EVIDENCE, RULE_ID, quarter_hour

MAX_ID = 2**63 - 1
MAX_BUCKETS = 96
router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


class Alert(BaseModel):
    id: int
    rule: Literal["failed-login-burst-v1"]
    actor: str
    bucket_start: datetime
    threshold: int
    failed_logins: int
    evidence_event_ids: list[int]
    created_at: datetime
    acknowledged_at: datetime | None
    acknowledged_by: str | None


class AlertPage(BaseModel):
    alerts: list[Alert]
    next_before_id: int | None


class AlertNotFound(Exception):
    pass


def scan_window(now: datetime, buckets: int, threshold: int) -> tuple[datetime, datetime]:
    if (now.tzinfo is None or now.utcoffset() is None or
            type(buckets) is not int or not 1 <= buckets <= MAX_BUCKETS or
            type(threshold) is not int or not FAILURE_THRESHOLD <= threshold <= MAX_EVENTS):
        raise ValueError("Invalid scan configuration")
    end = quarter_hour(now.astimezone(timezone.utc))
    return end - timedelta(minutes=15 * buckets), end


def candidates(rows: list[dict], start: datetime, end: datetime, threshold: int):
    if len(rows) > MAX_EVENTS:
        raise storage.ReportTooLarge()
    grouped = defaultdict(list)
    for row in rows:
        instant = row["created_at"].astimezone(timezone.utc)
        if not start <= instant < end:
            raise ValueError("Event outside scan window")
        grouped[(row["actor"], quarter_hour(instant))].append(row["id"])
    return [
        (RULE_ID, actor, bucket, threshold, len(ids), sorted(ids)[:MAX_EVIDENCE])
        for (actor, bucket), ids in sorted(grouped.items())
        if len(ids) >= threshold
    ]


def scan(*, buckets: int = 4, threshold: int = FAILURE_THRESHOLD,
         now: datetime | None = None) -> dict:
    """Atomically notify once per rule/actor/bucket, irrespective of overlapping scans."""
    start, end = scan_window(now or datetime.now(timezone.utc), buckets, threshold)
    with storage.connection() as conn:
        conn.execute("SET LOCAL statement_timeout = '5s'")
        rows = conn.execute(
            """SELECT id, actor, created_at FROM security_events
               WHERE created_at >= %s AND created_at < %s
                 AND action='login' AND outcome='failure' LIMIT %s""",
            (start, end, MAX_EVENTS + 1),
        ).fetchall()
        matches = candidates(rows, start, end, threshold)
        inserted = 0
        # All locks are acquired in deterministic key order; uniqueness also covers concurrent workers.
        for item in matches:
            inserted += conn.execute(
                """INSERT INTO security_alerts
                   (rule, actor, bucket_start, threshold, failed_logins, evidence_event_ids)
                   VALUES (%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (rule, actor, bucket_start) DO NOTHING""", item,
            ).rowcount
    return {"window_start": start.isoformat(), "window_end": end.isoformat(),
            "events": len(rows), "qualifying_buckets": len(matches), "new_alerts": inserted}


def list_alerts(unacknowledged: bool, before_id: int | None, limit: int, principal: str):
    with storage.connection() as conn:
        conn.execute("SET LOCAL statement_timeout = '5s'")
        sql = "SELECT * FROM security_alerts WHERE TRUE"
        params = []
        if unacknowledged:
            sql += " AND acknowledged_at IS NULL"
        if before_id is not None:
            sql += " AND id < %s"
            params.append(before_id)
        rows = conn.execute(sql + " ORDER BY id DESC LIMIT %s", (*params, limit + 1)).fetchall()
        conn.execute("INSERT INTO alert_access_audit(principal,operation) VALUES(%s,'list')",
                     (principal,))
        return {"alerts": rows[:limit], "next_before_id": rows[limit-1]["id"] if len(rows) > limit else None}


def acknowledge(alert_id: int, principal: str):
    """First acknowledgment wins; retries preserve its original principal and time."""
    with storage.connection() as conn:
        conn.execute("SET LOCAL statement_timeout = '5s'")
        row = conn.execute(
            """UPDATE security_alerts SET acknowledged_at=clock_timestamp(), acknowledged_by=%s
               WHERE id=%s AND acknowledged_at IS NULL RETURNING *""", (principal, alert_id),
        ).fetchone()
        if row:
            conn.execute(
                "INSERT INTO alert_access_audit(principal,operation,alert_id) VALUES(%s,'acknowledge',%s)",
                (principal, alert_id),
            )
        else:
            row = conn.execute("SELECT * FROM security_alerts WHERE id=%s", (alert_id,)).fetchone()
            if row is None:
                raise AlertNotFound()
        return row


def call_storage(operation, *args):
    try:
        return operation(*args)
    except AlertNotFound:
        raise HTTPException(404, "Alert not found") from None
    except (storage.StorageDisabled, psycopg.Error):
        raise HTTPException(503, "Alert storage unavailable") from None


@router.get("", response_model=AlertPage)
def feed(response: Response, unacknowledged: bool = False,
         before_id: int | None = Query(None, ge=1, le=MAX_ID),
         limit: int = Query(50, ge=1, le=100), principal: str = Depends(require_reader)):
    response.headers["Cache-Control"] = "no-store"
    return call_storage(list_alerts, unacknowledged, before_id, limit, principal)


@router.get("/analyst-access")
def analyst_access(response: Response, principal: str = Depends(require_analyst)):
    response.headers["Cache-Control"] = "no-store"
    return {"can_review": True}


@router.post("/{alert_id}/acknowledge", response_model=Alert)
def ack(response: Response, alert_id: int = Path(ge=1, le=MAX_ID),
        principal: str = Depends(require_analyst)):
    response.headers["Cache-Control"] = "no-store"
    return call_storage(acknowledge, alert_id, principal)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--threshold", type=int, default=FAILURE_THRESHOLD)
    parser.add_argument("--buckets", type=int, default=4, help="Number of completed 15-minute buckets (1–96)")
    parser.add_argument("--interval", type=int, default=0, help="Polling seconds (15–3600), or 0 for one scan")
    args = parser.parse_args(argv)
    try:
        scan_window(datetime.now(timezone.utc), args.buckets, args.threshold)
    except ValueError:
        parser.error("threshold must be 5–10000 and buckets must be 1–96")
    if args.interval != 0 and not 15 <= args.interval <= 3600:
        parser.error("interval must be 0 or 15–3600")
    while True:
        try:
            print(json.dumps(scan(buckets=args.buckets, threshold=args.threshold)), flush=True)
        except storage.ReportTooLarge:
            print("Scan refused: event budget exceeded; reduce --buckets.", file=sys.stderr, flush=True)
            if not args.interval:
                return 1
        except (storage.StorageDisabled, psycopg.Error):
            print("Alert storage unavailable.", file=sys.stderr, flush=True)
            if not args.interval:
                return 1
        if not args.interval:
            return 0
        try:
            time.sleep(args.interval)
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
