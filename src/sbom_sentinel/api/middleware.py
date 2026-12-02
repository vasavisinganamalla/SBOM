"""Limit requests before the multipart parser buffers an upload."""
from fastapi import HTTPException
from starlette.datastructures import Headers
from starlette.responses import JSONResponse

from ..ingestion import MAX_UPLOAD

MAX_API_BODY = MAX_UPLOAD + 1024 * 1024
TOO_LARGE = "Request body exceeds 21 MiB"


class RequestBodyLimit:
    def __init__(self, app, max_bytes=MAX_API_BODY):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return

        length = Headers(scope=scope).get("content-length")
        if length is not None:
            if not length.isascii() or not length.isdecimal():
                await JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)(scope, receive, send)
                return
            if len(length) > 19 or int(length) > self.max_bytes:
                await JSONResponse({"detail": TOO_LARGE}, status_code=413)(scope, receive, send)
                return

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise HTTPException(status_code=413, detail=TOO_LARGE)
            return message

        await self.app(scope, limited_receive, send)
