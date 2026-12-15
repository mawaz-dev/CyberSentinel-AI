from datetime import datetime, timedelta, timezone
from typing import Annotated
import psycopg
from fastapi import FastAPI, HTTPException, Query, Depends, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.request_limits import RequestLimits
from app import storage, readiness
from app.version import VERSION
from app.incidents import router as incident_router
from app.alerts import router as alert_router
from app.auth import require_reader, require_writer
from pydantic import AwareDatetime, BaseModel, Field, SecretStr
from app.threat_report import MAX_WINDOW_HOURS, ThreatReport, build_report
from app.phishing import InvalidURL, URLAssessment, assess_url
from app.ingestion import (InvalidRecord, MAX_RECORDS, MAX_RECORD_LENGTH, SourceFormat, normalize_record)

app = FastAPI(title='CyberSentinel AI', version=VERSION)
app.include_router(incident_router)
app.include_router(alert_router)
app.add_middleware(RequestLimits)


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    # Do not echo raw invalid bodies, sensitive values or attacker-controlled field names.
    return JSONResponse({"detail": "Request validation failed"}, status_code=422)


class Health(BaseModel):
    status: str = 'ok'
    version: str = VERSION

class SecurityEvent(BaseModel):
    actor: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=64)
    outcome: str = Field(pattern='^(success|failure)$')

@app.get('/health', response_model=Health)
def health():
    return Health()

@app.post('/api/v1/events/validate')
def validate_event(event: SecurityEvent):
    return {'valid': True, 'persisted': False, 'event': event.model_dump()}

@app.get('/ready')
def ready(response: Response):
    response.headers['Cache-Control'] = 'no-store'
    if not readiness.ready():
        response.status_code = 503
        return {'status': 'not_ready'}
    return {'status': 'ready'}


class StoredEvent(SecurityEvent):
    id: int
    created_at: datetime


@app.post('/api/v1/events', response_model=StoredEvent, status_code=201)
def create_event(event: SecurityEvent, principal: str = Depends(require_writer)):
    try:
        return storage.insert_event(**event.model_dump(), principal=principal)
    except (storage.StorageDisabled, psycopg.Error):
        raise HTTPException(status_code=503, detail="Event storage unavailable") from None


@app.get('/api/v1/events', response_model=list[StoredEvent])
def list_events(limit: int = Query(50, ge=1, le=100), principal: str = Depends(require_reader)):
    try:
        return storage.recent_events(limit, principal)
    except (storage.StorageDisabled, psycopg.Error):
        raise HTTPException(status_code=503, detail="Event storage unavailable") from None


@app.get('/api/v1/analytics/anomalies')
def analyze_events(
    baseline_limit: int = Query(500, ge=10, le=2000),
    evaluation_limit: int = Query(50, ge=3, le=100),
    principal: str = Depends(require_reader),
):
    from app.anomaly import analyze

    try:
        baseline, recent = storage.analysis_sample(baseline_limit, evaluation_limit, principal)
    except (storage.StorageDisabled, psycopg.Error):
        raise HTTPException(status_code=503, detail="Event storage unavailable") from None
    return analyze(baseline, recent)


class URLInput(BaseModel):
    url: SecretStr


@app.post('/api/v1/analytics/phishing-url', response_model=URLAssessment)
def assess_phishing_url(payload: URLInput, principal: str = Depends(require_reader)):
    # Never fetch the URL, log it explicitly, echo it back, or persist the assessment.
    try:
        return assess_url(payload.url.get_secret_value())
    except InvalidURL as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


class LogBatch(BaseModel):
    source_format: SourceFormat
    records: list[Annotated[str, Field(min_length=1, max_length=MAX_RECORD_LENGTH)]] = Field(
        min_length=1, max_length=MAX_RECORDS
    )


class StoredLogEvent(StoredEvent):
    occurred_at: datetime
    source_format: SourceFormat


@app.post('/api/v1/events/ingest', response_model=list[StoredLogEvent], status_code=201)
def ingest_logs(batch: LogBatch, principal: str = Depends(require_writer)):
    events = []
    for index, raw in enumerate(batch.records):
        try:
            events.append(normalize_record(raw, batch.source_format))
        except InvalidRecord as exc:
            raise HTTPException(status_code=422, detail={"record_index": index, "reason": str(exc)}) from None
    try:
        return storage.insert_event_batch(events, principal)
    except (storage.StorageDisabled, psycopg.Error):
        raise HTTPException(status_code=503, detail="Event storage unavailable") from None


@app.get("/dashboard", include_in_schema=False)
@app.get("/dashboard/{asset}", include_in_schema=False)
def dashboard(asset: str = "index.html"):
    """Serve only explicitly allowed same-origin console resources."""
    from pathlib import Path
    from fastapi.responses import FileResponse

    media_types = {
        "index.html": "text/html",
        "styles.css": "text/css",
        "console.mjs": "text/javascript",
        "client.mjs": "text/javascript",
        "workflow.mjs": "text/javascript",
    }
    if asset not in media_types:
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(
        Path(__file__).parent / "dashboard" / asset,
        media_type=media_types[asset],
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/api/v1/analytics/threat-report", response_model=ThreatReport)
def threat_report(
    response: Response,
    hours: int = Query(24, ge=1, le=MAX_WINDOW_HOURS),
    end: AwareDatetime | None = Query(None),
    principal: str = Depends(require_reader),
):
    """Summarize a complete ingestion-time window and rank rule-based candidates."""
    try:
        window_end = (end or datetime.now(timezone.utc)).astimezone(timezone.utc)
        window_start = window_end - timedelta(hours=hours)
    except (OverflowError, ValueError):
        raise HTTPException(status_code=422, detail="Invalid report time range") from None
    try:
        rows = storage.historical_events(window_start, window_end, principal)
    except storage.ReportTooLarge:
        raise HTTPException(status_code=413, detail="Report exceeds event budget; request a shorter window") from None
    except (storage.StorageDisabled, psycopg.Error):
        raise HTTPException(status_code=503, detail="Event storage unavailable") from None
    response.headers["Cache-Control"] = "no-store"
    return build_report(rows, window_start, window_end)
