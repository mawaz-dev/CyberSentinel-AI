"""Strict offline adapters for bounded security audit JSON records."""
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
import unicodedata
from typing import Literal

SourceFormat = Literal["normalized-json", "auth-json"]
MAX_RECORDS = 100
MAX_RECORD_LENGTH = 4096
_ACTION = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])\Z"
)
_AUTH_ACTIONS = {"sign_in": "login", "sign_out": "logout", "password_change": "password_change"}
_AUTH_OUTCOMES = {"allowed": "success", "denied": "failure"}


class InvalidRecord(ValueError):
    """Invalid record with a generic, non-reflecting explanation."""


@dataclass(frozen=True)
class NormalizedEvent:
    actor: str
    action: str
    outcome: str
    occurred_at: datetime
    source_format: SourceFormat


def _unique_keys(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise InvalidRecord("Duplicate JSON keys are unsupported.")
        record[key] = value
    return record


def _reject_constant(_):
    raise InvalidRecord("Non-finite JSON numbers are unsupported.")


def _timestamp(value: str) -> datetime:
    if not _TIMESTAMP.fullmatch(value) or value.endswith("-00:00"):
        raise InvalidRecord("Timestamp must be RFC3339 with an explicit timezone.")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise InvalidRecord("Invalid timestamp.") from None


def normalize_record(raw: str, source: SourceFormat) -> NormalizedEvent:
    if not isinstance(raw, str) or not 1 <= len(raw) <= MAX_RECORD_LENGTH:
        raise InvalidRecord("Record length must be 1–4096 characters.")
    try:
        record = json.loads(raw, object_pairs_hook=_unique_keys, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        if isinstance(exc, InvalidRecord):
            raise
        raise InvalidRecord("Record must contain a valid JSON object.") from None

    if source == "normalized-json":
        fields = ("actor", "action", "outcome", "occurred_at")
    elif source == "auth-json":
        fields = ("username", "event", "result", "timestamp")
    else:
        raise InvalidRecord("Unsupported source format.")

    if not isinstance(record, dict) or set(record) != set(fields):
        raise InvalidRecord("Record fields must exactly match the selected format.")
    if any(not isinstance(record[key], str) for key in fields):
        raise InvalidRecord("All record fields must be strings.")
    actor, action, outcome, occurred_at = (record[key] for key in fields)
    # Preserve the source actor's spelling/case; reject ambiguous whitespace or controls.
    if not 1 <= len(actor) <= 128 or actor != actor.strip() or any(
        unicodedata.category(c).startswith("C") for c in actor
    ):
        raise InvalidRecord("Actor must be a nonblank identifier of at most 128 characters.")
    if source == "auth-json":
        action = _AUTH_ACTIONS.get(action, "")
        outcome = _AUTH_OUTCOMES.get(outcome, "")
    if not _ACTION.fullmatch(action) or outcome not in {"success", "failure"}:
        raise InvalidRecord("Unsupported action or outcome.")
    return NormalizedEvent(actor, action, outcome, _timestamp(occurred_at), source)
