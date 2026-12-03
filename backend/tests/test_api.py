from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_health():
    assert client.get('/health').json()['status'] == 'ok'

def test_valid_event():
    r = client.post('/api/v1/events/validate', json={'actor':'demo','action':'login','outcome':'failure'})
    assert r.status_code == 200 and r.json()['persisted'] is False

def test_invalid_event():
    assert client.post('/api/v1/events/validate', json={'actor':'','action':'login','outcome':'unknown'}).status_code == 422
