"""Verify oversized requests are rejected with and without a length header."""
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sbom_sentinel.api.middleware import RequestBodyLimit


def test_request_limit_rejects_known_and_streamed_lengths():
    app = FastAPI()
    app.add_middleware(RequestBodyLimit, max_bytes=20)

    @app.post("/json")
    def receive_json(body: dict):
        return body

    client = TestClient(app)
    assert client.post("/json", json={"name": "small"}).status_code == 200
    assert client.post("/json", json={"name": "too long for this request"}).status_code == 413
    response = client.post("/json", content=iter([b'{"name":"', b'long' * 10, b'"}']),
                           headers={"Content-Type": "application/json"})
    assert response.status_code == 413
