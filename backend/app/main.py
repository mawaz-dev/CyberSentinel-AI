from datetime import datetime
import psycopg
from fastapi import FastAPI, HTTPException, Query, Depends
from app import storage
from app.auth import require_reader, require_writer
from pydantic import BaseModel, Field

app = FastAPI(title='CyberSentinel AI', version='0.3.0')

class Health(BaseModel):
    status: str = 'ok'
    version: str = '0.3.0'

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


@app.post('/api/v1/events', response_model=StoredEvent, status_code=201, dependencies=[Depends(require_writer)])
def create_event(event: SecurityEvent):
    try:
        return storage.insert_event(**event.model_dump())
    except (storage.StorageDisabled, psycopg.Error):
        raise HTTPException(status_code=503, detail="Event storage unavailable") from None


@app.get('/api/v1/events', response_model=list[StoredEvent], dependencies=[Depends(require_reader)])
def list_events(limit: int = Query(50, ge=1, le=100)):
    try:
        return storage.recent_events(limit)
    except (storage.StorageDisabled, psycopg.Error):
        raise HTTPException(status_code=503, detail="Event storage unavailable") from None
