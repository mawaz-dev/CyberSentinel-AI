from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title='CyberSentinel AI', version='0.1.0')

class Health(BaseModel):
    status: str = 'ok'
    version: str = '0.1.0'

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
