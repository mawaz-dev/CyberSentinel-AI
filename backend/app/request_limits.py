"""Bound request bodies before parsing and omit sensitive details from responses."""
from starlette.responses import JSONResponse

DEFAULT_BODY_LIMIT = 64 * 1024
INGEST_BODY_LIMIT = 6 * 1024 * 1024


class RequestLimits:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def safe_send(message):
            if message["type"] == "http.response.start":
                headers = [(k,v) for k,v in message.get("headers",[])
                           if k.lower() not in {b"cache-control",b"x-content-type-options",b"referrer-policy"}]
                headers.extend([(b"cache-control",b"no-store"),(b"x-content-type-options",b"nosniff"),
                                (b"referrer-policy",b"no-referrer")])
                message = {**message,"headers":headers}
            await send(message)

        limit = INGEST_BODY_LIMIT if scope.get("path") == "/api/v1/events/ingest" else DEFAULT_BODY_LIMIT
        lengths = [v for k,v in scope.get("headers",[]) if k.lower() == b"content-length"]
        if lengths and (len(lengths) != 1 or not lengths[0].isdigit() or len(lengths[0]) > 12):
            return await JSONResponse({"detail":"Invalid Content-Length"},status_code=400)(scope,receive,safe_send)
        if lengths and int(lengths[0]) > limit:
            return await JSONResponse({"detail":"Request body too large"},status_code=413)(scope,receive,safe_send)
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body",b"")
            if len(body) + len(chunk) > limit:
                return await JSONResponse({"detail":"Request body too large"},status_code=413)(scope,receive,safe_send)
            body.extend(chunk)
            if not message.get("more_body",False):
                break
        if lengths and int(lengths[0]) != len(body):
            return await JSONResponse({"detail":"Invalid Content-Length"},status_code=400)(scope,receive,safe_send)

        delivered = False
        async def replay():
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type":"http.request","body":bytes(body),"more_body":False}

        await self.app(scope,replay,safe_send)
