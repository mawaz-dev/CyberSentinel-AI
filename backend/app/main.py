from datetime import datetime
import psycopg
from fastapi import FastAPI, HTTPException, Query, Depends
from app import storage
from app.auth import require_reader, require_writer
from pydantic import BaseModel, Field, SecretStr
from app.phishing import InvalidURL, URLAssessment, assess_url

app = FastAPI(title='CyberSentinel AI', version='0.5.0')

class Health(BaseModel):
    status: str = 'ok'
    version: str = '0.5.0'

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
