"""Bounded, deterministic historical threat analytics for human review."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel

MAX_WINDOW_HOURS = 168
MAX_EVENTS = 10_000
MAX_ACTIONS = 10
MAX_CANDIDATES = 20
MAX_EVIDENCE = 10
FAILURE_THRESHOLD = 5
RULE_ID = "failed-login-burst-v1"


class OutcomeCounts(BaseModel):
    total: int
    success: int
    failure: int


class TimeBucket(OutcomeCounts):
    start: datetime
    end: datetime


class ActionCounts(OutcomeCounts):
    action: str


class IncidentCandidate(BaseModel):
    rule: Literal["failed-login-burst-v1"] = RULE_ID
    actor: str
    bucket_start: datetime
    bucket_end: datetime
    failed_logins: int
    evidence_event_ids: list[int]
    evidence_truncated: bool


class ThreatReport(BaseModel):
    time_basis: Literal["ingestion_utc"] = "ingestion_utc"
    window_start: datetime
    window_end: datetime
    totals: OutcomeCounts
    failure_rate: float | None
    hourly: list[TimeBucket]
    actions: list[ActionCounts]
    other_action_events: int
    candidate_count: int
    candidates: list[IncidentCandidate]
    candidates_truncated: bool
    disclaimer: str = "Rule-based review candidates, not confirmed incidents or attack probabilities."


def counts(facts: Counter) -> dict:
    return {
        "total": facts["success"] + facts["failure"],
        "success": facts["success"],
        "failure": facts["failure"],
    }


def quarter_hour(instant: datetime) -> datetime:
    """Align in UTC, independently of the window start."""
    return instant.replace(minute=instant.minute // 15 * 15, second=0, microsecond=0)


def build_report(rows: list[dict], start: datetime, end: datetime) -> ThreatReport:
    """All rows must belong to a complete, half-open ingestion-time window."""
    start = start.astimezone(timezone.utc)
    end = end.astimezone(timezone.utc)
    window_hours, remainder = divmod(end - start, timedelta(hours=1))
    if remainder or not 1 <= window_hours <= MAX_WINDOW_HOURS or len(rows) > MAX_EVENTS:
        raise ValueError("Invalid report window or event count.")

    overall = Counter()
    hourly = [Counter() for _ in range(window_hours)]
    actions = defaultdict(Counter)
    bursts = defaultdict(list)

    for row in rows:
        ts = row["created_at"].astimezone(timezone.utc)
        if not start <= ts < end:
            raise ValueError("Event outside report window.")
        idx = (ts - start) // timedelta(hours=1)
        outcome = row["outcome"]
        if outcome not in ("success", "failure"):
            raise ValueError("Invalid stored outcome.")
        overall[outcome] += 1
        hourly[idx][outcome] += 1
        actions[row["action"]][outcome] += 1
        if row["action"] == "login" and outcome == "failure":
            bursts[(row["actor"], quarter_hour(ts))].append(row["id"])

    action_rows = sorted(
        (ActionCounts(action=action, **counts(facts)) for action, facts in actions.items()),
        key=lambda item: (-item.total, item.action),
    )
    candidates = []
    for (actor, bucket_start), ids in bursts.items():
        if len(ids) >= FAILURE_THRESHOLD:
            candidates.append(IncidentCandidate(
                actor=actor,
                bucket_start=max(start, bucket_start),
                bucket_end=bucket_start + min(end - bucket_start, timedelta(minutes=15)),
                failed_logins=len(ids),
                evidence_event_ids=sorted(ids)[:MAX_EVIDENCE],
                evidence_truncated=len(ids) > MAX_EVIDENCE,
            ))
    candidates.sort(key=lambda item: (-item.failed_logins, item.bucket_start, item.actor))
    total = counts(overall)
    return ThreatReport(
        window_start=start,
        window_end=end,
        totals=OutcomeCounts(**total),
        failure_rate=total["failure"] / total["total"] if total["total"] else None,
        hourly=[
            TimeBucket(start=start + timedelta(hours=i), end=start + timedelta(hours=i+1),
                       **counts(facts))
            for i, facts in enumerate(hourly)
        ],
        actions=action_rows[:MAX_ACTIONS],
        other_action_events=sum(item.total for item in action_rows[MAX_ACTIONS:]),
        candidate_count=len(candidates),
        candidates=candidates[:MAX_CANDIDATES],
        candidates_truncated=len(candidates) > MAX_CANDIDATES,
    )
