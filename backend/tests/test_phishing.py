import socket
from dataclasses import asdict

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.phishing import InvalidURL, assess_url

client = TestClient(app)
ENDPOINT = "/api/v1/analytics/phishing-url"


@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setenv("SENTINEL_READER_TOKEN", "r" * 40)
    monkeypatch.setenv("SENTINEL_WRITER_TOKEN", "w" * 40)


@pytest.mark.parametrize("url", [
    "https://example.test/",
    "https://example.test:443/path?next=other%40example.test",
    "https://example.test./",
])
def test_ordinary_https_has_no_lexical_indicators(url):
    result = assess_url(url)
    assert result.score == 0 and result.risk == "low" and not result.signals
    assert "does not establish safety" in result.disclaimer


def test_explainable_additive_score_and_no_echo():
    url = "http://secret-user:secret-password@192.0.2.5:8080/" + "a" * 150
    result = assess_url(url)
    assert result.risk == "high" and result.score == 95
    assert result.score == sum(s.points for s in result.signals)
    assert {s.code for s in result.signals} == {
        "plain_http", "userinfo", "ip_literal", "nondefault_port", "long_url"
    }
    assert "secret-password" not in str(asdict(result))
    assert result == assess_url(url)


@pytest.mark.parametrize(("url", "indicator"), [
    ("https://[2001:db8::1]/", "ip_literal"),
    ("https://127.1/", "numeric_host"),
    ("https://0x7f000001/", "numeric_host"),
    ("https://xn--bcher-kva.example/", "internationalized_host"),
    ("https://bücher.example/", "internationalized_host"),
    ("https://a.b.c.d.example.test/", "many_host_labels"),
])
def test_indicators(url, indicator):
    assert indicator in {s.code for s in assess_url(url).signals}


@pytest.mark.parametrize("url", [
    "", "example.test", "//example.test/", "file:///tmp/demo", "https:///x",
    "https://example.test:", "https://example.test:65536",
    "https://example.test:0", "https://example.test:abc",
    "https://example.test..", "https://ex..test", "https://-bad.test",
    "https://bad%2etest/", "https://[2001:db8::1]extra/",
    "https://[fe80::1%25eth0]/", "https://[invalid]/",
    "https://example.test\\other.test/", "https://example.test/\n",
    "https://example.test/\x00", " https://example.test/",
    "https://example.test/" + "x" * 2048,
])
def test_reject_ambiguous_or_invalid_input(url):
    with pytest.raises(InvalidURL):
        assess_url(url)


def test_no_network_or_live_storage(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("offline assessment must not access network/storage")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(socket, "create_connection", fail)
    monkeypatch.setattr("app.storage.insert_event", fail)
    assert assess_url("https://example.test").risk == "low"
    response = client.post(ENDPOINT, json={"url": "https://example.test/?secret=private-value"},
                           headers={"Authorization": "Bearer " + "r" * 40})
    assert response.status_code == 200
    assert response.json()["method"] == "lexical-heuristic-v1"
    assert "private-value" not in response.text


def test_endpoint_authorization_and_validation():
    payload = {"url": "https://example.test"}
    assert client.post(ENDPOINT, json=payload).status_code == 401
    assert client.post(ENDPOINT, json=payload, headers={"Authorization": "Bearer " + "w"*40}).status_code == 403
    response = client.post(ENDPOINT, json={"url": "invalid-secret"},
                           headers={"Authorization": "Bearer " + "r"*40})
    assert response.status_code == 422
    assert "invalid-secret" not in response.text


def test_risk_thresholds_and_capped_score():
    assert assess_url("http://example.test").score == 15
    assert assess_url("https://192.0.2.1").risk == "medium"
    assert assess_url("http://user@192.0.2.1").risk == "high"
    long_host = "xn--bcher-kva." + "a" * 50 + ".b.c.d.example.test"
    result = assess_url("http://user@" + long_host + ":8080/" + "x" * 150)
    assert sum(s.points for s in result.signals) > 100
    assert result.score == 100 and result.risk == "high"


def test_endpoint_fails_closed_without_config(monkeypatch):
    monkeypatch.delenv("SENTINEL_WRITER_TOKEN")
    result = client.post(ENDPOINT, json={"url": "https://example.test"},
                         headers={"Authorization": "Bearer " + "r"*40})
    assert result.status_code == 503
