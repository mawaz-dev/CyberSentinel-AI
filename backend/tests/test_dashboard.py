"""The shell is public, but data APIs retain the existing reader boundary."""
import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


@pytest.mark.parametrize("path,mime", [
    ("/dashboard", "text/html"),
    ("/dashboard/index.html", "text/html"),
    ("/dashboard/styles.css", "text/css"),
    ("/dashboard/client.mjs", "text/javascript"),
    ("/dashboard/console.mjs", "text/javascript"),
    ("/dashboard/workflow.mjs", "text/javascript"),
])
def test_dashboard_assets(path, mime):
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith(mime)
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-content-type-options"] == "nosniff"
    csp = response.headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "connect-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "'unsafe-inline'" not in csp


def test_dashboard_shell_no_inline_script_or_embedded_credential(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "secret-reader-value" * 3)
    body = client.get("/dashboard").text
    assert "secret-reader-value" not in body
    assert '<script type="module" src="/dashboard/console.mjs">' in body
    assert 'type="password"' in body
    assert 'name="token"' not in body


@pytest.mark.parametrize("path", ["/dashboard/main.py", "/dashboard/.env", "/dashboard/unknown"])
def test_dashboard_asset_allowlist(path):
    assert client.get(path).status_code == 404


def test_dashboard_does_not_bypass_reader_authorization(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "r" * 40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "w" * 40)
    assert client.get("/dashboard").status_code == 200
    for path in ["/api/v1/events?limit=100", "/api/v1/analytics/anomalies", "/api/v1/alerts", "/api/v1/incidents"]:
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer " + "w" * 40}).status_code == 403
    assert client.post("/api/v1/analytics/phishing-url", json={"url": "https://example.test/"}).status_code == 401
