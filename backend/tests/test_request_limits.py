import asyncio
from fastapi.testclient import TestClient
from app.main import app
from app.request_limits import RequestLimits, DEFAULT_BODY_LIMIT, INGEST_BODY_LIMIT

client = TestClient(app)


def test_oversized_request_rejected_before_validation():
    r = client.post("/api/v1/events/validate", content=b"x"*(DEFAULT_BODY_LIMIT+1))
    assert r.status_code == 413
    assert r.headers["cache-control"] == "no-store"


def test_validation_response_does_not_echo_private_input():
    r = client.post("/api/v1/events/validate",json={"actor":{"private-token":"sensitive"},"action":"login","outcome":"failure"})
    assert r.status_code == 422
    assert "sensitive" not in r.text and "private-token" not in r.text
    assert client.get("/health").headers["cache-control"] == "no-store"


def test_streaming_body_cap_without_content_length():
    async def drive():
        messages = iter([{"type":"http.request","body":b"a"*DEFAULT_BODY_LIMIT,"more_body":True},
                         {"type":"http.request","body":b"b","more_body":False}])
        output = []
        async def receive(): return next(messages)
        async def send(message): output.append(message)
        async def downstream(*args): raise AssertionError("oversized body reached application")
        await RequestLimits(downstream)({"type":"http","path":"/api/v1/events/validate","headers":[]},receive,send)
        assert output[0]["status"] == 413
    asyncio.run(drive())


def test_bounded_chunk_replay_and_ingest_budget():
    async def drive():
        chunks = [b"x"*DEFAULT_BODY_LIMIT,b"y"]
        messages = iter([{"type":"http.request","body":chunks[0],"more_body":True},
                         {"type":"http.request","body":chunks[1],"more_body":False}])
        output = []
        async def receive(): return next(messages)
        async def send(message): output.append(message)
        async def downstream(scope,receive,send):
            message = await receive()
            assert message["body"] == b"".join(chunks) and not message["more_body"]
            await send({"type":"http.response.start","status":200,"headers":[]})
            await send({"type":"http.response.body","body":b""})
        await RequestLimits(downstream)({"type":"http","path":"/api/v1/events/ingest","headers":[]},receive,send)
        assert output[0]["status"] == 200 and INGEST_BODY_LIMIT > DEFAULT_BODY_LIMIT
    asyncio.run(drive())
