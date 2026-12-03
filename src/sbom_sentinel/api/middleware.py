"""Limit requests before the multipart parser buffers an upload."""
from fastapi import HTTPException
from starlette.datastructures import Headers
from starlette.responses import JSONResponse

from ..ingestion import MAX_UPLOAD
from ..project_upload import MAX_PROJECT_ARCHIVE

MAX_API_BODY = MAX_UPLOAD + 1024 * 1024
MAX_PROJECT_BODY = MAX_PROJECT_ARCHIVE + 1024 * 1024


class RequestBodyLimit:
    def __init__(self, app, max_bytes=MAX_API_BODY, project_max_bytes=MAX_PROJECT_BODY):
        self.app = app
        self.max_bytes = max_bytes
        self.project_max_bytes = project_max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return
        limit = self.project_max_bytes if scope["path"].rstrip("/") == "/api/v1/project-scans" else self.max_bytes
        size = f"{limit // (1024 * 1024)} MiB" if limit >= 1024 * 1024 else f"{limit} bytes"
        too_large = f"Request body exceeds {size}"

        length = Headers(scope=scope).get("content-length")
        if length is not None:
            if not length.isascii() or not length.isdecimal():
                await JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)(scope, receive, send)
                return
            if len(length) > 19 or int(length) > limit:
                await JSONResponse({"detail": too_large}, status_code=413)(scope, receive, send)
                return

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise HTTPException(status_code=413, detail=too_large)
            return message

        await self.app(scope, limited_receive, send)
